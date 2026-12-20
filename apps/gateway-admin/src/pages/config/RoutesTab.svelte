<script lang="ts">
  import ConfirmDelete from '../../components/ConfirmDelete.svelte';
  import DataTable from '../../components/DataTable.svelte';
  import type { ConfigDraft } from '../../lib/draft.svelte';
  import { describeAction } from '../../lib/forms';
  import { list, removeAt, str, strs, type Item } from '../../lib/gwconfig';
  import { middlewareSummary } from '../../lib/middleware';
  import { trafficSummary } from '../../lib/routeTraffic';
  import type { Column } from '../../lib/table';
  import Blocked from './Blocked.svelte';

  let { draft, canWrite }: { draft: ConfigDraft; canWrite: boolean } = $props();

  interface Row {
    index: number;
    item: Item;
  }
  const doc = $derived(draft.doc ?? {});
  const rows = $derived<Row[]>(list(doc, 'routes').map((item, index) => ({ index, item })));

  let open = $state(false);
  let siteOpen = $state(false);
  let domainOpen = $state(false);
  let migrateOpen = $state(false);
  let presetFor = $state<string | null>(null);
  let presetOpen = $state(false);
  let deleteOpen = $state(false);
  let editing = $state<Row | null>(null);
  let removing = $state<Row | null>(null);

  function openForm(row: Row | null) {
    editing = row;
    open = true;
  }

  const cols: Column<Row>[] = [
    { id: 'id', label: 'Route', sort: (r) => str(r.item, 'id') },
    { id: 'hosts', label: 'Hosts', sort: (r) => strs(r.item, 'hosts')[0] ?? '' },
    { id: 'path', label: 'Path', sort: (r) => str(r.item, 'path_prefix'), class: 'hidden md:table-cell' },
    { id: 'action', label: 'Action', sort: (r) => describeAction(r.item.action), class: 'hidden sm:table-cell' },
    { id: 'mw', label: 'Middlewares', class: 'hidden lg:table-cell' },
    { id: 'listeners', label: 'Listeners', class: 'hidden whitespace-nowrap 2xl:table-cell' },
    { id: 'actions', label: '', end: true },
  ];
</script>

{#if !draft.usable}
  <Blocked {draft} />
{:else}
  <div class="mb-2 flex flex-wrap items-center justify-between gap-2">
    <h2 class="h2">Routes</h2>
    {#if canWrite}
      <div class="flex flex-wrap gap-2">
        <button class="btn btn-sm" onclick={() => (domainOpen = true)}>Add a domain</button>
        <button class="btn btn-sm" onclick={() => (siteOpen = true)}>Add a site</button>
        <button class="btn btn-sm" onclick={() => (migrateOpen = true)} title="Import an NGINX, Traefik or Caddy configuration">Import…</button>
        <button class="btn btn-sm btn-primary" onclick={() => openForm(null)}>Add route</button>
      </div>
    {/if}
  </div>
  <DataTable label="Routes" {rows} columns={cols} key={(r) => `${r.index}:${str(r.item, 'id')}`} text={(r) => `${str(r.item, 'id')} ${strs(r.item, 'hosts').join(' ')} ${describeAction(r.item.action)}`} empty={{ title: 'No routes', text: 'A route sends the requests for a host and path to an upstream, a redirect or files.' }}>
    {#snippet cell(r, c)}
      {#if c.id === 'id'}<span class="mono inline-block min-w-[8rem] [overflow-wrap:anywhere]">{str(r.item, 'id')}</span>
      {:else if c.id === 'hosts'}<span class="mono inline-block min-w-[10rem] [overflow-wrap:anywhere]">{strs(r.item, 'hosts').join(', ') || '—'}</span>
      {:else if c.id === 'path'}<span class="mono inline-block min-w-[5rem] [overflow-wrap:anywhere]">{str(r.item, 'path_prefix') || '/'}{r.item.path_exact === true ? ' (exact)' : ''}</span>
      {:else if c.id === 'action'}<span class="inline-block min-w-[9rem]">{describeAction(r.item.action)}</span>
      {:else if c.id === 'mw'}{@const extra = [middlewareSummary(r.item.middlewares), trafficSummary(r.item)].filter(Boolean).join(', ')}<span class={extra ? '' : 'text-muted'}>{extra || 'none'}</span>
      {:else if c.id === 'listeners'}<span class="mono">{strs(r.item, 'listeners').join(', ') || '—'}</span>
      {:else if canWrite}
        <span class="inline-flex gap-1.5">
          <button class="btn btn-sm" onclick={() => openForm(r)} aria-label="Edit route {str(r.item, 'id')}">Edit</button>
          {#if !draft.dirty}<button class="btn btn-sm" onclick={() => { presetFor = str(r.item, 'id'); presetOpen = true; }} aria-label="Set up route {str(r.item, 'id')} for an application" title="Set up for an application (WordPress, Laravel, Node, SPA, static)">App</button>{/if}
          <button class="btn btn-sm btn-danger" onclick={() => { removing = r; deleteOpen = true; }} aria-label="Delete route {str(r.item, 'id')}">Delete</button>
        </span>
      {/if}
    {/snippet}
  </DataTable>
{/if}

{#if open}{#await import('./RouteModal.svelte') then m}<m.default bind:open {draft} {editing} />{/await}{/if}
{#if domainOpen}{#await import('./DomainModal.svelte') then m}<m.default bind:open={domainOpen} {draft} />{/await}{/if}
{#if migrateOpen}{#await import('./MigrateModal.svelte') then m}<m.default bind:open={migrateOpen} {draft} />{/await}{/if}
{#if presetOpen && presetFor}{#await import('./PresetModal.svelte') then m}<m.default bind:open={presetOpen} {draft} route={presetFor} />{/await}{/if}

{#if removing}
  <ConfirmDelete bind:open={deleteOpen} what="route" name={str(removing.item, 'id')} undoable consequence="Removes the route from the draft. Nothing changes on the gateway until you apply." onconfirm={async () => { if (removing) draft.setDoc(removeAt(doc, 'routes', removing.index)); }} />
{/if}

{#if siteOpen}{#await import('./SiteModal.svelte') then m}<m.default bind:open={siteOpen} {draft} />{/await}{/if}
