<script lang="ts">
  import DataTable from '../../components/DataTable.svelte';
  import { onMount } from 'svelte';
  import { api, errorMessage } from '../../lib/api';
  import { confirmAction, toast } from '../../lib/dialogs.svelte';
  import type { ConfigDraft } from '../../lib/draft.svelte';
  import { relative } from '../../lib/format';
  import { Loader } from '../../lib/loader.svelte';
  import { setSummary, type MiddlewareSet, type SetList } from '../../lib/middlewareSets';
  import type { Column } from '../../lib/table';
  import ApplySetModal from './ApplySetModal.svelte';
  import SetModal from './SetModal.svelte';

  // Middleware sets: kept by the panel, copied onto routes through the server's plan. The
  // gateway itself has no shared middlewares, so a route keeps what it got when a set changes.
  let { draft, canWrite }: { draft: ConfigDraft; canWrite: boolean } = $props();

  const sets = new Loader<SetList>(() => api.middlewareSets());
  onMount(() => void sets.run(true));
  const fields = $derived(sets.data?.fields ?? []);

  let editOpen = $state(false);
  let editing = $state<MiddlewareSet | null>(null);
  let applyOpen = $state(false);
  let applying = $state<MiddlewareSet | null>(null);

  function edit(s: MiddlewareSet | null) {
    editing = s;
    editOpen = true;
  }
  function apply(s: MiddlewareSet) {
    applying = s;
    applyOpen = true;
  }
  async function remove(s: MiddlewareSet) {
    const ok = await confirmAction({
      title: `Delete set ${s.name}?`,
      message: 'Routes keep the middlewares they got from it; only the set is removed.',
      confirmLabel: 'Delete set',
      danger: true,
    });
    if (!ok) return;
    try {
      await api.middlewareSetDelete(s.name);
      toast(`Set ${s.name} deleted.`);
      void sets.run(true);
    } catch (err) {
      toast(errorMessage(err), 'error');
    }
  }

  const cols: Column<MiddlewareSet>[] = [
    { id: 'name', label: 'Set', sort: (s) => s.name },
    { id: 'fields', label: 'Middlewares' },
    { id: 'used', label: 'Carried by' },
    { id: 'updated', label: 'Changed', class: 'hidden lg:table-cell whitespace-nowrap', sort: (s) => s.updated_at },
    { id: 'actions', label: '', end: true },
  ];
</script>

<div class="flex flex-col gap-3">
  <div class="flex flex-wrap items-center justify-between gap-2">
    <p class="max-w-prose text-sm text-muted">
      A set copies the same middlewares (headers, limits, caches, security headers…) onto several routes. The gateway runs every route's middlewares in its own fixed order, access checks first; a set cannot change that order. Credentials and redirects stay per route.
    </p>
    {#if canWrite}<button class="btn btn-sm btn-primary" onclick={() => edit(null)}>New set</button>{/if}
  </div>
  {#if sets.error}<p class="text-sm text-bad" role="alert">{errorMessage(sets.error)}</p>{/if}
  <DataTable label="Middleware sets" rows={sets.data?.sets ?? []} columns={cols} key={(s) => s.name} empty={{ title: sets.loading ? 'Loading…' : 'No middleware sets', text: 'Make one from a route whose middlewares you want to reuse.' }}>
    {#snippet cell(s, c)}
      {#if c.id === 'name'}<span class="mono">{s.name}</span>{#if s.description}<p class="text-[13px] text-muted break-words">{s.description}</p>{/if}
      {:else if c.id === 'fields'}<span class="break-words">{setSummary(s, fields)}</span>
      {:else if c.id === 'used'}
        {#if s.used_by === null}<span class="text-muted">gateway unreachable</span>
        {:else if s.used_by.length === 0}<span class="text-muted">no route</span>
        {:else}<span class="mono break-words">{s.used_by.join(', ')}</span>{/if}
      {:else if c.id === 'updated'}<span class="text-muted">{relative(s.updated_at)} by {s.updated_by}</span>
      {:else if canWrite}
        <span class="inline-flex gap-1.5">
          <button class="btn btn-sm" onclick={() => apply(s)} aria-label="Apply set {s.name} to routes">Apply…</button>
          <button class="btn btn-sm" onclick={() => edit(s)} aria-label="Edit set {s.name}">Edit</button>
          <button class="btn btn-sm btn-danger" onclick={() => remove(s)} aria-label="Delete set {s.name}">Delete</button>
        </span>
      {/if}
    {/snippet}
  </DataTable>
</div>

{#if canWrite}
  <!-- Mounted only while open, so each opening starts from the chosen set. -->
  {#if editOpen}<SetModal bind:open={editOpen} {draft} {fields} set={editing} onsaved={() => void sets.run(true)} />{/if}
  {#if applyOpen && applying}<ApplySetModal bind:open={applyOpen} {draft} set={applying} onapplied={() => void sets.run(true)} />{/if}
{/if}
