<script lang="ts">
  import Field from '../../components/Field.svelte';
  import FolderPicker from '../../components/FolderPicker.svelte';
  import Modal from '../../components/Modal.svelte';
  import { api, errorMessage } from '../../lib/api';
  import { toast } from '../../lib/dialogs.svelte';
  import { opSign, type DomainPlan } from '../../lib/domains';
  import type { ConfigDraft } from '../../lib/draft.svelte';
  import { list, str } from '../../lib/gwconfig';
  import { appLabels, apps, presetRequest, runsPhp, servesFiles, type AppKind } from '../../lib/presets';

  // "Set up for an application": the server's preset engine sets the route's action, cache
  // and guards; this shows its plan and applies it with the version it was built from.
  let { open = $bindable(false), draft, route }: { open: boolean; draft: ConfigDraft; route: string } = $props();

  const upstreams = $derived(list(draft.saved ?? {}, 'upstreams').map((u) => str(u, 'id')));
  let app = $state<AppKind>('wordpress');
  let root = $state('');
  let fpm = $state('');
  let fpmRoot = $state('');
  // Empty keeps the route's own upstream.
  let upstream = $state('');
  let plan = $state.raw<DomainPlan | null>(null);
  let problem = $state('');
  let busy = $state(false);

  async function preview(e: SubmitEvent) {
    e.preventDefault();
    plan = null;
    const r = presetRequest({ route, app, root, fpm, fpmRoot, upstream });
    if (typeof r === 'string') {
      problem = r;
      return;
    }
    busy = true;
    problem = '';
    try {
      plan = await api.presetPlan(r);
      if (!plan.valid) problem = plan.error ?? 'The result is not a valid configuration.';
    } catch (err) {
      problem = errorMessage(err);
    } finally {
      busy = false;
    }
  }

  async function apply() {
    if (!plan?.valid || busy) return;
    busy = true;
    try {
      const r = await api.apply(plan.document as never, plan.version, `app ${app} on ${route}`);
      await draft.load();
      open = false;
      toast(`Route ${route} set up as ${appLabels[app]} in version ${r.version}.`);
    } catch (err) {
      problem = errorMessage(err);
      plan = null;
    } finally {
      busy = false;
    }
  }
</script>

<Modal bind:open dirty={!!plan} title="Set up route {route} for an application" description="Sets the route's action, compression, browser cache and, for WordPress, the login guard and page cache. Hosts, listeners and other settings stay. Nothing changes until you apply.">
  {#if draft.dirty}
    <p class="text-sm text-warn" role="alert">The configuration has unapplied edits. Apply or discard them first: a preset is applied to the running version.</p>
  {:else}
    <form class="flex flex-col gap-3.5" onsubmit={preview} novalidate>
      <Field id="pre-app" label="Application">
        <select id="pre-app" class="input" bind:value={app} onchange={() => (plan = null)}>
          {#each apps as a (a)}<option value={a}>{appLabels[a]}</option>{/each}
        </select>
      </Field>
      {#if servesFiles(app)}
        <Field id="pre-root" label="Document root" hint={app === 'laravel' ? 'Laravel serves its public/ folder, for example /var/www/app/public.' : 'Absolute path as the gateway sees it.'}><input id="pre-root" class="input mono" bind:value={root} autocomplete="off" spellcheck="false" autocapitalize="off" /></Field>
        <FolderPicker onpick={(p) => (root = p)} />
      {/if}
      {#if runsPhp(app)}
        <Field id="pre-fpm" label="PHP-FPM" hint="unix:/run/php/php-fpm.sock or host:9000."><input id="pre-fpm" class="input mono" bind:value={fpm} autocomplete="off" spellcheck="false" autocapitalize="off" /></Field>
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
      {#if problem}<p class="text-sm text-bad" role="alert">{problem}</p>{/if}
      {#if plan?.valid}
        <div class="rounded-[10px] border border-line bg-sunken p-3 text-sm" aria-label="Plan">
          <ul class="mb-2 list-disc pl-5">{#each plan.notes as n, i (i)}<li>{n}</li>{/each}</ul>
          <ul class="mono text-xs text-muted">{#each plan.changes.slice(0, 50) as c, i (i)}<li>{opSign[c.op] ?? '~'} {c.path}</li>{/each}</ul>
          {#if plan.changes.length > 50}<p class="text-xs text-muted">… and {plan.changes.length - 50} more</p>{/if}
        </div>
      {/if}
      <div class="flex justify-end gap-2">
        <button type="button" class="btn" onclick={() => (open = false)}>Cancel</button>
        <button type="submit" class="btn" disabled={busy}>Preview</button>
        <button type="button" class="btn btn-primary" disabled={busy || !plan?.valid} onclick={apply}>Apply</button>
      </div>
    </form>
  {/if}
</Modal>
