<script lang="ts">
  import { onDestroy } from 'svelte';
  import Field from '../../components/Field.svelte';
  import FolderPicker from '../../components/FolderPicker.svelte';
  import Modal from '../../components/Modal.svelte';
  import { api } from '../../lib/api';
  import { toast } from '../../lib/dialogs.svelte';
  import { opSign, type ConfigPlan } from '../../lib/domains';
  import type { ConfigDraft } from '../../lib/draft.svelte';
  import { appLabels, apps, presetRequest, rootHint, routeUpstreams, runsPhp, servesFiles, type AppKind } from '../../lib/presets';
  import { Preview } from '../../lib/preview.svelte';
  import { session } from '../../lib/session.svelte';

  // "Set up for an application": the server's preset engine sets the route's action, cache
  // and guards; this shows its plan and applies it with the version it was built from.
  let { open = $bindable(false), draft, route }: { open: boolean; draft: ConfigDraft; route: string } = $props();

  const upstreams = $derived(routeUpstreams(draft.saved, route));
  let app = $state<AppKind>('wordpress');
  let root = $state('');
  let fpm = $state('');
  let fpmRoot = $state('');
  // Empty keeps the route's own upstream.
  let upstream = $state('');
  // Which sockets, addresses of this machine and other folders are used is the owner's to say (the server checks this too).
  const owner = $derived(session.me?.user.role === 'owner');
  const preview = new Preview<ConfigPlan>(onDestroy);
  const plan = $derived(preview.plan);

  function ask(e: SubmitEvent) {
    e.preventDefault();
    const r = presetRequest({ route, app, root, fpm, fpmRoot, upstream });
    void preview.ask(typeof r === 'string' ? r : () => api.presetPlan(r));
  }

  function apply() {
    const label = appLabels[app];
    const on = route;
    void preview.apply(`app ${app} on ${on}`, draft, (version) => {
      if (!preview.left) open = false;
      toast(`Route ${on} set up as ${label} in version ${version}.`);
    });
  }
</script>

<Modal bind:open dirty={preview.touched} dismissable={!preview.applying} title="Set up route {route} for an application" description="Sets the route's action, compression, browser cache and, for WordPress, the login guard and page cache. Hosts, listeners and other settings stay. Nothing changes until you apply.">
  {#if draft.dirty}
    <p class="text-sm text-warn" role="alert">The configuration has unapplied edits. Apply or discard them first: a preset is applied to the running version.</p>
  {:else}
    <form class="flex flex-col gap-3.5" onsubmit={ask} oninput={() => preview.changed()} novalidate>
      <Field id="pre-app" label="Application">
        <select id="pre-app" class="input" bind:value={app}>
          {#each apps as a (a)}<option value={a}>{appLabels[a]}</option>{/each}
        </select>
      </Field>
      {#if servesFiles(app)}
        <Field id="pre-root" label="Document root" hint={rootHint(app, owner)}><input id="pre-root" class="input mono" bind:value={root} autocomplete="off" spellcheck="false" autocapitalize="off" /></Field>
        <FolderPicker onpick={(p) => { root = p; preview.changed(); }} />
      {/if}
      {#if runsPhp(app)}
        <Field id="pre-fpm" label="PHP-FPM" hint={owner ? 'unix:/run/php/php-fpm.sock or host:9000.' : "For example 10.0.0.5:9000. Only an owner can name a socket or an address on the gateway's own machine."}><input id="pre-fpm" class="input mono" bind:value={fpm} autocomplete="off" spellcheck="false" autocapitalize="off" /></Field>
        <Field id="pre-fpmroot" label="PHP-FPM's document root" hint="Only when PHP runs elsewhere (another container) and sees the files at another path."><input id="pre-fpmroot" class="input mono" bind:value={fpmRoot} autocomplete="off" spellcheck="false" autocapitalize="off" /></Field>
      {/if}
      {#if app === 'node'}
        <Field id="pre-upstream" label="Upstream" hint="Where the app listens.">
          <select id="pre-upstream" class="input mono" bind:value={upstream}>
            <option value="">The route's current upstream</option>
            {#each upstreams as u (u)}<option value={u}>{u}</option>{/each}
          </select>
        </Field>
      {/if}
      {#if preview.problem}<p class="text-sm text-bad" role="alert">{preview.problem}</p>{/if}
      {#if plan}
        <div class="rounded-[10px] border border-line bg-sunken p-3 text-sm" aria-label="Plan">
          <ul class="mb-2 list-disc pl-5">{#each plan.notes as n, i (i)}<li>{n}</li>{/each}</ul>
          <ul class="mono text-xs text-muted">{#each plan.changes.slice(0, 50) as c, i (i)}<li>{opSign[c.op] ?? '~'} {c.path}</li>{/each}</ul>
          {#if plan.changes.length > 50}<p class="text-xs text-muted">… and {plan.changes.length - 50} more</p>{/if}
        </div>
      {/if}
      <div class="flex justify-end gap-2">
        <button type="button" class="btn" disabled={preview.applying} onclick={() => (open = false)}>Cancel</button>
        <button type="submit" class="btn" aria-disabled={preview.busy}>Preview</button>
        <button type="button" class="btn btn-primary" aria-disabled={!preview.ready} onclick={apply}>Apply</button>
      </div>
    </form>
  {/if}
</Modal>
