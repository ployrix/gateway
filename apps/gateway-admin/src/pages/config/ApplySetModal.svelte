<script lang="ts">
  import Modal from '../../components/Modal.svelte';
  import { api, errorMessage } from '../../lib/api';
  import { toast } from '../../lib/dialogs.svelte';
  import { opSign, type DomainPlan } from '../../lib/domains';
  import type { ConfigDraft } from '../../lib/draft.svelte';
  import { applicableRoutes, type MiddlewareSet } from '../../lib/middlewareSets';

  // Applies a set to chosen routes: the server writes the set's fields into each route of the
  // running version (other middlewares stay), this shows its plan and applies it with that version.
  let { open = $bindable(false), draft, set, onapplied }: { open: boolean; draft: ConfigDraft; set: MiddlewareSet; onapplied: () => void } = $props();

  const routes = $derived(applicableRoutes(draft.saved));
  let chosen = $state<string[]>([]);
  let plan = $state.raw<DomainPlan | null>(null);
  let problem = $state('');
  let busy = $state(false);

  function toggle(id: string, on: boolean) {
    chosen = on ? [...chosen, id] : chosen.filter((r) => r !== id);
    plan = null;
  }

  async function preview(e: SubmitEvent) {
    e.preventDefault();
    plan = null;
    if (chosen.length === 0) {
      problem = 'Choose at least one route.';
      return;
    }
    busy = true;
    problem = '';
    try {
      plan = await api.middlewareSetPlan(set.name, chosen);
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
      const r = await api.apply(plan.document as never, plan.version, `middleware set ${set.name} on ${chosen.join(', ')}`);
      await draft.load();
      open = false;
      toast(`Set ${set.name} applied to ${chosen.length} route(s) in version ${r.version}.`);
      onapplied();
    } catch (err) {
      problem = errorMessage(err);
      plan = null;
    } finally {
      busy = false;
    }
  }
</script>

<Modal bind:open dirty={!!plan} title="Apply set {set.name}" description="Writes the set's middlewares into the chosen routes; their other middlewares stay. Nothing changes until you apply.">
  {#if draft.dirty}
    <p class="text-sm text-warn" role="alert">The configuration has unapplied edits. Apply or discard them first: a set is applied to the running version.</p>
  {:else}
    <form class="flex flex-col gap-3.5" onsubmit={preview} novalidate>
      <fieldset class="flex flex-col gap-1.5">
        <legend class="mb-1 text-sm font-medium">Routes</legend>
        {#each routes as id (id)}
          <label class="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={chosen.includes(id)} onchange={(e) => toggle(id, e.currentTarget.checked)} />
            <span class="mono">{id}</span>
            {#if set.used_by?.includes(id)}<span class="chip">carries it</span>{/if}
          </label>
        {:else}
          <p class="text-sm text-muted">No route can take middlewares.</p>
        {/each}
      </fieldset>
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
