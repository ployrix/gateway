<script lang="ts">
  import Field from '../../components/Field.svelte';
  import Modal from '../../components/Modal.svelte';
  import { api, errorMessage, type MigratePlan, type MigrateSource } from '../../lib/api';
  import { toast } from '../../lib/dialogs.svelte';
  import { opSign } from '../../lib/domains';
  import type { ConfigDraft } from '../../lib/draft.svelte';
  import { MAX_TEXT, migrateProblem, SOURCES, splitReport } from '../../lib/migrate';

  // "Import from another proxy": the server reads the configuration (never executes or follows
  // it), plans upstreams and routes, and reports what it did not convert. Applied as one version.
  let { open = $bindable(false), draft }: { open: boolean; draft: ConfigDraft } = $props();

  let source = $state<MigrateSource>('nginx');
  let text = $state('');
  let tenant = $state('');
  let plan = $state.raw<MigratePlan | null>(null);
  let problem = $state('');
  let busy = $state(false);

  const hint = $derived(SOURCES.find((s) => s.value === source)?.hint ?? '');
  const report = $derived(plan ? splitReport(plan.report.not_converted) : null);

  function changed() {
    plan = null;
    problem = '';
  }

  async function choose(e: Event & { currentTarget: HTMLInputElement }) {
    const file = e.currentTarget.files?.[0];
    e.currentTarget.value = '';
    if (!file) return;
    changed();
    if (file.size > MAX_TEXT) {
      problem = `${file.name} is larger than 256 KiB.`;
      return;
    }
    text = await file.text();
  }

  async function preview(e: SubmitEvent) {
    e.preventDefault();
    changed();
    const p = migrateProblem(text);
    if (p) {
      problem = p;
      return;
    }
    busy = true;
    try {
      plan = await api.migratePlan({ source, text, ...(tenant.trim() ? { tenant: tenant.trim() } : {}) });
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
      const label = SOURCES.find((s) => s.value === source)?.label ?? source;
      const r = await api.apply(plan.document as never, plan.version, `import from ${label}`);
      await draft.load();
      open = false;
      toast(`Imported ${plan.report.routes} route(s) as version ${r.version}. Roll back from Versions if needed.`);
    } catch (err) {
      problem = errorMessage(err);
      plan = null;
    } finally {
      busy = false;
    }
  }
</script>

<Modal bind:open size="lg" dirty={!!text.trim()} title="Import from another proxy" description="Reads an NGINX, Traefik or Caddy configuration and plans the same upstreams and routes. Nothing changes until you apply; routes you made are never changed.">
  {#if draft.dirty}
    <p class="text-sm text-warn" role="alert">The configuration has unapplied edits. Apply or discard them first: an import is applied to the running version.</p>
  {:else}
    <form class="flex flex-col gap-3.5" onsubmit={preview} novalidate>
      <div class="grid gap-3.5 sm:grid-cols-[12rem_1fr]">
        <Field id="mg-src" label="From">
          <select id="mg-src" class="input" bind:value={source} onchange={changed}>
            {#each SOURCES as s (s.value)}<option value={s.value}>{s.label}</option>{/each}
          </select>
        </Field>
        <Field id="mg-tenant" label="Tenant (optional)" hint="Owner of the imported upstreams and routes; empty: the first upstream's.">
          <input id="mg-tenant" class="input mono" bind:value={tenant} oninput={changed} autocomplete="off" spellcheck="false" autocapitalize="off" />
        </Field>
      </div>
      <Field id="mg-text" label="Configuration" {hint}>
        <textarea id="mg-text" class="input mono h-56 text-xs" bind:value={text} oninput={changed} spellcheck="false" autocapitalize="off" autocomplete="off"></textarea>
      </Field>
      <label class="text-sm">
        <span class="text-muted">or read a file:</span>
        <input type="file" class="ml-2 text-sm" accept=".conf,.json,.txt,text/plain,application/json" onchange={choose} />
      </label>
      {#if problem}<p class="text-sm text-bad" role="alert">{problem}</p>{/if}
      {#if plan?.valid && report}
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
        <button type="button" class="btn" onclick={() => (open = false)}>Cancel</button>
        <button type="submit" class="btn" disabled={busy}>Preview</button>
        <button type="button" class="btn btn-primary" disabled={busy || !plan?.valid} onclick={apply}>Apply</button>
      </div>
    </form>
  {/if}
</Modal>
