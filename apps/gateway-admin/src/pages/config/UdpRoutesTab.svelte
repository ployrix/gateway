<script lang="ts">
  import { otherRows } from '../../lib/rows';
  import ConfirmDelete from '../../components/ConfirmDelete.svelte';
  import CheckGroup from '../../components/CheckGroup.svelte';
  import DataTable from '../../components/DataTable.svelte';
  import Field from '../../components/Field.svelte';
  import Modal from '../../components/Modal.svelte';
  import type { ConfigDraft } from '../../lib/draft.svelte';
  import { commonTenant, list, removeAt, str, strs, upsert, type Item } from '../../lib/gwconfig';
  import { formToUdpRoute, UDP_IDLE_DEFAULT, UDP_IDLE_MAX, udpRouteToForm, validateUdpRoute, type UdpRouteForm } from '../../lib/udp';
  import type { Column } from '../../lib/table';
  import { hasErrors } from '../../lib/validation';
  import Blocked from './Blocked.svelte';

  // Datagrams of `udp` listeners: each listener has one route, which leads to one upstream.
  let { draft, canWrite }: { draft: ConfigDraft; canWrite: boolean } = $props();

  interface Row {
    index: number;
    item: Item;
  }
  const doc = $derived(draft.doc ?? {});
  const rows = $derived<Row[]>(list(doc, 'udp_routes').map((item, index) => ({ index, item })));
  const listeners = $derived(list(doc, 'listeners'));
  const udpListeners = $derived(listeners.filter((l) => str(l, 'protocol') === 'udp').map((l) => str(l, 'name')));
  const upstreams = $derived(list(doc, 'upstreams'));

  let open = $state(false);
  let deleteOpen = $state(false);
  let editing = $state<Row | null>(null);
  let removing = $state<Row | null>(null);
  let f = $state<UdpRouteForm>(udpRouteToForm(null, { tenant: '', listeners: [] }));
  let tried = $state(false);

  /** The form as it was opened, to tell whether there are unsaved edits. */
  let opened = $state('');
  const snapshot = () => JSON.stringify(f);
  const dirty = $derived(open && opened !== '' && snapshot() !== opened);

  const errors = $derived(
    validateUdpRoute(f, { others: otherRows(rows, editing).map((r) => r.item), listeners: new Map(listeners.map((l) => [str(l, 'name'), str(l, 'protocol')])), upstreams }),
  );
  const shown = $derived(tried ? errors : {});
  // Upstreams of the chosen tenant (a UDP route may only use its own tenant's).
  const upstreamIds = $derived(upstreams.filter((u) => !f.tenant.trim() || str(u, 'tenant') === f.tenant.trim()).map((u) => str(u, 'id')));

  function openForm(row: Row | null) {
    editing = row;
    const free = udpListeners.filter((l) => !rows.some((r) => strs(r.item, 'listeners').includes(l)));
    f = udpRouteToForm(row?.item ?? null, { tenant: commonTenant(doc), listeners: free.length === 1 ? free : [] });
    tried = false;
    opened = snapshot();
    open = true;
  }
  function save(e: SubmitEvent) {
    e.preventDefault();
    tried = true;
    if (hasErrors(errors)) return;
    draft.setDoc(upsert(doc, 'udp_routes', formToUdpRoute(editing?.item ?? null, f), editing?.index ?? null));
    open = false;
  }

  const cols: Column<Row>[] = [
    { id: 'id', label: 'Route', sort: (r) => str(r.item, 'id') },
    { id: 'listeners', label: 'Listeners' },
    { id: 'upstream', label: 'Upstream', sort: (r) => str(r.item, 'upstream') },
    { id: 'idle', label: 'Idle timeout', class: 'hidden sm:table-cell' },
    { id: 'actions', label: '', end: true },
  ];
</script>

{#if !draft.usable}
  <Blocked {draft} />
{:else}
  <div class="mb-3 flex flex-wrap items-center justify-between gap-2">
    <p class="text-[13px] text-muted tabular-nums">{rows.length === 1 ? '1 UDP route' : `${rows.length} UDP routes`}</p>
    {#if canWrite}<button class="btn btn-sm btn-primary" onclick={() => openForm(null)}>Add UDP route</button>{/if}
  </div>
  {#if udpListeners.length === 0}
    <p class="mb-2 text-xs text-muted">No listener uses the UDP protocol yet. Add one in the <a class="link" href="#/config/listeners">Listeners tab</a>, then route it here.</p>
  {/if}
  <DataTable label="UDP routes" {rows} columns={cols} key={(r) => `${r.index}:${str(r.item, 'id')}`} text={(r) => `${str(r.item, 'id')} ${strs(r.item, 'listeners').join(' ')} ${str(r.item, 'upstream')}`} empty={{ title: 'No UDP routes', text: 'A UDP route sends the datagrams of a UDP listener to an upstream, and its answers back.' }}>
    {#snippet cell(r, c)}
      {#if c.id === 'id'}<span class="mono inline-block min-w-[5rem] break-words">{str(r.item, 'id')}</span>
      {:else if c.id === 'listeners'}<span class="mono break-all">{strs(r.item, 'listeners').join(', ') || '—'}</span>
      {:else if c.id === 'upstream'}<span class="mono">{str(r.item, 'upstream') || '—'}</span>
      {:else if c.id === 'idle'}<span class="mono">{typeof r.item.idle_timeout_seconds === 'number' ? r.item.idle_timeout_seconds : UDP_IDLE_DEFAULT} s</span>
      {:else if canWrite}
        <span class="inline-flex gap-1.5">
          <button class="btn btn-sm" onclick={() => openForm(r)} aria-label="Edit UDP route {str(r.item, 'id')}">Edit</button>
          <button class="btn btn-sm btn-danger" onclick={() => { removing = r; deleteOpen = true; }} aria-label="Delete UDP route {str(r.item, 'id')}">Delete</button>
        </span>
      {/if}
    {/snippet}
  </DataTable>
{/if}

<Modal bind:open {dirty} size="lg" title={editing ? `Edit UDP route ${str(editing.item, 'id')}` : 'Add UDP route'} description="Changes go to the draft. Nothing reaches the gateway until you apply.">
  <form class="flex flex-col gap-3.5" onsubmit={save} novalidate>
    <div class="grid gap-3.5 sm:grid-cols-2">
      <Field id="ur-id" label="Id" error={shown.id}><input id="ur-id" class="input mono" bind:value={f.id} autocomplete="off" aria-invalid={!!shown.id} /></Field>
      <Field id="ur-tenant" label="Tenant" error={shown.tenant} hint="Owner of the route. Its upstream must have the same tenant."><input id="ur-tenant" class="input mono" bind:value={f.tenant} autocomplete="off" aria-invalid={!!shown.tenant} /></Field>
    </div>
    <CheckGroup legend="Listeners" options={udpListeners} bind:selected={f.listeners} error={shown.listeners} hint="Only listeners with the UDP protocol. Each has one route." empty="Add a listener with the UDP protocol first (Listeners tab)." />
    <Field id="ur-up" label="Upstream" error={shown.upstream} hint="An upstream of the same tenant with ip or host targets. The application sees the gateway's address, not the client's.">
      <select id="ur-up" class="input" bind:value={f.upstream} aria-invalid={!!shown.upstream}>
        <option value="">Choose…</option>
        {#each upstreamIds as u (u)}<option value={u}>{u}</option>{/each}
        {#if f.upstream && !upstreamIds.includes(f.upstream)}<option value={f.upstream}>{f.upstream} (not available)</option>{/if}
      </select>
    </Field>
    <Field id="ur-idle" label="Idle timeout (s)" error={shown.idle} hint="A client is forgotten after this long without a datagram either way. 1 to {UDP_IDLE_MAX}. Empty: {UDP_IDLE_DEFAULT}."><input id="ur-idle" class="input mono" inputmode="numeric" bind:value={f.idle} placeholder={String(UDP_IDLE_DEFAULT)} autocomplete="off" aria-invalid={!!shown.idle} /></Field>
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (open = false)}>Cancel</button>
      <button type="submit" class="btn btn-primary">{editing ? 'Save to draft' : 'Add to draft'}</button>
    </div>
  </form>
</Modal>

{#if removing}
  <ConfirmDelete bind:open={deleteOpen} what="UDP route" name={str(removing.item, 'id')} undoable consequence="Removes the route from the draft. Datagrams on its listeners are dropped once you apply." onconfirm={async () => { if (removing) draft.setDoc(removeAt(doc, 'udp_routes', removing.index)); }} />
{/if}
