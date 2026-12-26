<script lang="ts">
  import { onDestroy } from 'svelte';
  import Field from '../../components/Field.svelte';
  import Modal from '../../components/Modal.svelte';
  import { api, type MigratePlan, type MigrateSource } from '../../lib/api';
  import { toast } from '../../lib/dialogs.svelte';
  import { opSign } from '../../lib/domains';
  import type { ConfigDraft } from '../../lib/draft.svelte';
  import { chosenText } from '../../lib/files';
  import { isObject } from '../../lib/gwconfig';
  import { MAX_TEXT, migrateProblem, SOURCES, splitReport } from '../../lib/migrate';
  import { Preview } from '../../lib/preview.svelte';
  import { session } from '../../lib/session.svelte';
  import AgreeToTerms from './AgreeToTerms.svelte';

  // "Import from another proxy": the server reads the configuration (never executes or follows
  // it), plans upstreams and routes, and reports what it did not convert. Applied as one version.
  let { open = $bindable(false), draft }: { open: boolean; draft: ConfigDraft } = $props();

  let source = $state<MigrateSource>('nginx');
  let text = $state('');
  let tenant = $state('');
  let agreed = $state(false);
  const preview = new Preview<MigratePlan>(onDestroy);
  const plan = $derived(preview.plan);

  const hint = $derived(SOURCES.find((s) => s.value === source)?.hint ?? '');
  const report = $derived(plan ? splitReport(plan.report.not_converted) : null);
  /** Sites with HTTPS need certificates, which nobody has set up yet. */
  const first = $derived(draft.saved !== null && !isObject(draft.saved.acme));
  // Only owners may set them up, or import what is on this machine (the server checks both).
  const owner = $derived(session.me?.user.role === 'owner');

  async function choose(e: Event & { currentTarget: HTMLInputElement }) {
    const chosen = await chosenText(e.currentTarget, MAX_TEXT);
    if (chosen === null) return;
    preview.changed();
    if (typeof chosen === 'string') void preview.ask(chosen);
    else text = chosen.text;
  }

  function ask(e: SubmitEvent) {
    e.preventDefault();
    const r = { source, text, ...(tenant.trim() ? { tenant: tenant.trim() } : {}), ...(first && agreed ? { acme: { agree_to_terms: true, email: '', staging: false } } : {}) };
    void preview.ask(migrateProblem(text) ?? (() => api.migratePlan(r)));
  }

  function apply() {
    const label = SOURCES.find((s) => s.value === source)?.label ?? source;
    const routes = plan?.report.routes ?? 0;
    void preview.apply(`import from ${label}`, draft, (version) => {
      if (!preview.left) open = false;
      toast(`Imported ${routes} route(s) as version ${version}. If needed, go back under History and rollback.`);
    });
  }
</script>

<Modal bind:open size="lg" dirty={preview.touched} dismissable={!preview.applying} title="Import from another proxy" description="Reads an NGINX, Traefik or Caddy configuration and plans the same upstreams and routes. Nothing changes until you apply; routes you made are never changed.">
  {#if draft.dirty}
    <p class="text-sm text-warn" role="alert">The configuration has unapplied edits. Apply or discard them first: an import is applied to the running version.</p>
  {:else}
    <form class="flex flex-col gap-3.5" onsubmit={ask} oninput={() => preview.changed()} novalidate>
      <div class="grid gap-3.5 sm:grid-cols-[12rem_1fr]">
        <Field id="mg-src" label="From">
          <select id="mg-src" class="input" bind:value={source}>
            {#each SOURCES as s (s.value)}<option value={s.value}>{s.label}</option>{/each}
          </select>
        </Field>
        <Field id="mg-tenant" label="Tenant (optional)" hint="Owner of the imported upstreams and routes; empty: the first upstream's.">
          <input id="mg-tenant" class="input mono" bind:value={tenant} autocomplete="off" spellcheck="false" autocapitalize="off" />
        </Field>
      </div>
      <Field id="mg-text" label="Configuration" {hint}>
        <textarea id="mg-text" class="input mono h-56 text-xs" bind:value={text} spellcheck="false" autocapitalize="off" autocomplete="off"></textarea>
      </Field>
      <label class="text-sm">
        <span class="text-muted">or read a file:</span>
        <input type="file" class="ml-2 text-sm" accept=".conf,.json,.txt,text/plain,application/json" onchange={choose} />
      </label>
      {#if !owner}
        <p class="text-sm text-muted">Only an owner can import sites that run on the gateway's own machine, or whose files are outside /srv and /var/www.</p>
        {#if first}<p class="text-sm text-muted">Automatic certificates are off, and only an owner can turn them on. Until then only plain HTTP is imported, except for names that have a certificate.</p>{/if}
      {:else if first}
        <div class="flex flex-col gap-1">
          <AgreeToTerms bind:agreed />
          <p class="pl-6 text-xs text-muted">Sites with HTTPS need this: without it only plain HTTP is imported.</p>
        </div>
      {/if}
      {#if preview.problem}<p class="text-sm text-bad" role="alert">{preview.problem}</p>{/if}
      {#if plan && report}
        <div class="flex flex-col gap-2 rounded-[10px] border border-line bg-sunken p-3 text-sm" aria-label="Import plan">
          <p><strong>{plan.report.routes}</strong> route(s) and <strong>{plan.report.upstreams}</strong> upstream(s) converted.</p>
          <ul class="list-disc pl-5">{#each plan.notes as n, i (i)}<li class="mono text-xs">{n}</li>{/each}</ul>
          {#if report.review.length}
            <div>
              <p class="font-medium text-warn">Not converted: review these ({report.review.length})</p>
              <table class="mt-1 w-full text-xs">
                <thead><tr class="text-left text-muted"><th class="pr-2 font-normal">Where</th><th class="pr-2 font-normal">What</th><th class="font-normal">Why</th></tr></thead>
                <tbody>
                  {#each report.review as s, i (i)}
                    <tr class="border-t border-line align-top"><td class="whitespace-nowrap pr-2 text-muted">{s.at}</td><td class="mono break-all pr-2">{s.what}</td><td>{s.reason}</td></tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {/if}
          {#if report.defaults.length}
            <details>
              <summary class="cursor-pointer text-muted">{report.defaults.length} setting(s) covered by the gateway's own defaults</summary>
              <ul class="mono mt-1 text-xs text-muted">{#each report.defaults as s, i (i)}<li>{s.at}: {s.what}</li>{/each}</ul>
            </details>
          {/if}
          <details>
            <summary class="cursor-pointer text-muted">{plan.changes.length} change(s) to the configuration</summary>
            <ul class="mono mt-1 text-xs text-muted">{#each plan.changes.slice(0, 200) as c, i (i)}<li>{opSign[c.op] ?? '~'} {c.path}</li>{/each}</ul>
          </details>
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
