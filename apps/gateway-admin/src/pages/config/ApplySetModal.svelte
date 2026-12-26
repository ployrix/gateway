<script lang="ts">
  import { onDestroy } from 'svelte';
  import Modal from '../../components/Modal.svelte';
  import { api } from '../../lib/api';
  import { toast } from '../../lib/dialogs.svelte';
  import { opSign, type ConfigPlan } from '../../lib/domains';
  import type { ConfigDraft } from '../../lib/draft.svelte';
  import { applicableRoutes, type MiddlewareSet } from '../../lib/middlewareSets';
  import { Preview } from '../../lib/preview.svelte';
  import { session } from '../../lib/session.svelte';

  // Applies a set to chosen routes: the server writes the set's fields into each route of the
  // running version (other middlewares stay), this shows its plan and applies it with that version.
  let { open = $bindable(false), draft, set, onapplied }: { open: boolean; draft: ConfigDraft; set: MiddlewareSet; onapplied: () => void } = $props();

  const routes = $derived(applicableRoutes(draft.saved, session.me?.user.role === 'owner'));
  const kept = $derived(applicableRoutes(draft.saved, true).length > routes.length);
  let chosen = $state<string[]>([]);
  const preview = new Preview<ConfigPlan>(onDestroy);
  const plan = $derived(preview.plan);

  const toggle = (id: string, on: boolean) => (chosen = on ? [...chosen, id] : chosen.filter((r) => r !== id));

  function ask(e: SubmitEvent) {
    e.preventDefault();
    void preview.ask(chosen.length === 0 ? 'Choose at least one route.' : () => api.middlewareSetPlan(set.name, chosen));
  }

  function apply() {
    const name = set.name;
    const count = chosen.length;
    void preview.apply(`middleware set ${name} on ${chosen.join(', ')}`, draft, (version) => {
      if (!preview.left) open = false;
      toast(`Set ${name} applied to ${count} route(s) in version ${version}.`);
      onapplied();
    });
  }
</script>

<Modal bind:open dirty={preview.touched} dismissable={!preview.applying} title="Apply set {set.name}" description="Writes the set's middlewares into the chosen routes; their other middlewares stay. Nothing changes until you apply.">
  {#if draft.dirty}
    <p class="text-sm text-warn" role="alert">The configuration has unapplied edits. Apply or discard them first: a set is applied to the running version.</p>
  {:else}
    <form class="flex flex-col gap-3.5" onsubmit={ask} oninput={() => preview.changed()} novalidate>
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
        {#if kept}<p class="text-[13px] text-muted">Only an owner can change the panel's own routes.</p>{/if}
      </fieldset>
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
