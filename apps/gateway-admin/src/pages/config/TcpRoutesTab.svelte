<script lang="ts">
  import { otherRows } from '../../lib/rows';
  import ConfirmDelete from '../../components/ConfirmDelete.svelte';
  import CheckGroup from '../../components/CheckGroup.svelte';
  import DataTable from '../../components/DataTable.svelte';
  import Field from '../../components/Field.svelte';
  import Modal from '../../components/Modal.svelte';
  import type { ConfigDraft } from '../../lib/draft.svelte';
  import { commonTenant, list, removeAt, str, strs, upsert, type Item } from '../../lib/gwconfig';
  import { endsTls, formToTcpRoute, PROXY_PROTOCOLS, sniSummary, tcpRouteToForm, TCP_IDLE_DEFAULT, TCP_IDLE_MAX, validateTcpRoute, type TcpRouteForm } from '../../lib/tcp';
  import type { Column } from '../../lib/table';
  import { hasErrors, splitList } from '../../lib/validation';
  import Blocked from './Blocked.svelte';

  // Routes for `tcp` listeners: raw TCP, TLS passed through (only the server name is read from the
  // ClientHello), and TLS that ends at the gateway.
  let { draft, canWrite }: { draft: ConfigDraft; canWrite: boolean } = $props();

  interface Row {
    index: number;
    item: Item;
  }
  const doc = $derived(draft.doc ?? {});
  const rows = $derived<Row[]>(list(doc, 'tcp_routes').map((item, index) => ({ index, item })));
  const listeners = $derived(list(doc, 'listeners'));
  const tcpListeners = $derived(listeners.filter((l) => str(l, 'protocol') === 'tcp').map((l) => str(l, 'name')));
  const upstreams = $derived(list(doc, 'upstreams'));

  let open = $state(false);
  let deleteOpen = $state(false);
  let editing = $state<Row | null>(null);
  let removing = $state<Row | null>(null);
  let f = $state<TcpRouteForm>(tcpRouteToForm(null, { tenant: '', listeners: [] }));
  let sniText = $state('');
  let tried = $state(false);

  /** The form as it was opened, to tell whether there are unsaved edits. */
  let opened = $state('');
  const snapshot = () => JSON.stringify([f, sniText]);
  const dirty = $derived(open && opened !== '' && snapshot() !== opened);

  const sni = $derived(splitList(sniText));
  const errors = $derived(
    validateTcpRoute(
      { ...f, sni },
      { others: otherRows(rows, editing).map((r) => r.item), listeners: new Map(listeners.map((l) => [str(l, 'name'), str(l, 'protocol')])), upstreams },
    ),
  );
  const shown = $derived(tried ? errors : {});
  // Upstreams of the chosen tenant (a TCP route may only use its own tenant's).
  const upstreamIds = $derived(upstreams.filter((u) => !f.tenant.trim() || str(u, 'tenant') === f.tenant.trim()).map((u) => str(u, 'id')));

  function openForm(row: Row | null) {
    editing = row;
    f = tcpRouteToForm(row?.item ?? null, { tenant: commonTenant(doc), listeners: tcpListeners.length === 1 ? [...tcpListeners] : [] });
    sniText = f.sni.join('\n');
    tried = false;
    opened = snapshot();
    open = true;
  }
  function save(e: SubmitEvent) {
    e.preventDefault();
    tried = true;
    if (hasErrors(errors)) return;
    draft.setDoc(upsert(doc, 'tcp_routes', formToTcpRoute(editing?.item ?? null, { ...f, sni }), editing?.index ?? null));
    open = false;
  }

  const cols: Column<Row>[] = [
    { id: 'id', label: 'Route', sort: (r) => str(r.item, 'id') },
    { id: 'sni', label: 'Server names', sort: (r) => strs(r.item, 'sni')[0] ?? '' },
    { id: 'listeners', label: 'Listeners', class: 'hidden md:table-cell' },
    { id: 'upstream', label: 'Upstream', sort: (r) => str(r.item, 'upstream'), class: 'hidden sm:table-cell' },
    { id: 'tls', label: 'TLS', class: 'hidden lg:table-cell' },
    { id: 'proxy', label: 'PROXY', class: 'hidden lg:table-cell' },
    { id: 'idle', label: 'Idle timeout', class: 'hidden xl:table-cell' },
    { id: 'actions', label: '', end: true },
  ];
</script>

{#if !draft.usable}
  <Blocked {draft} />
{:else}
  <div class="mb-3 flex flex-wrap items-center justify-between gap-2">
    <p class="text-[13px] text-muted tabular-nums">{rows.length === 1 ? '1 TCP route' : `${rows.length} TCP routes`}</p>
    {#if canWrite}<button class="btn btn-sm btn-primary" onclick={() => openForm(null)}>Add TCP route</button>{/if}
  </div>
  {#if tcpListeners.length === 0}
    <p class="mb-2 text-xs text-muted">No listener uses the TCP protocol yet. Add one in the <a class="link" href="#/config/listeners">Listeners tab</a>, then route it here.</p>
  {/if}
  <DataTable label="TCP routes" {rows} columns={cols} key={(r) => `${r.index}:${str(r.item, 'id')}`} text={(r) => `${str(r.item, 'id')} ${sniSummary(r.item)} ${str(r.item, 'upstream')}`} empty={{ title: 'No TCP routes', text: 'A TCP route sends the bytes of a connection on a TCP listener to an upstream, picked by the TLS server name when there is one.' }}>
    {#snippet cell(r, c)}
      {#if c.id === 'id'}<span class="mono inline-block min-w-[5rem] break-words">{str(r.item, 'id')}</span>
      {:else if c.id === 'sni'}<span class="mono inline-block min-w-[7.5rem] break-words {strs(r.item, 'sni').length ? '' : 'text-muted'}">{sniSummary(r.item)}</span>
      {:else if c.id === 'listeners'}<span class="mono break-all">{strs(r.item, 'listeners').join(', ') || '—'}</span>
      {:else if c.id === 'upstream'}<span class="mono">{str(r.item, 'upstream') || '—'}</span>
      {:else if c.id === 'tls'}{endsTls(r.item) ? 'ends here' : 'passed on'}
      {:else if c.id === 'proxy'}{str(r.item, 'send_proxy_protocol') || 'off'}
      {:else if c.id === 'idle'}<span class="mono">{typeof r.item.idle_timeout_seconds === 'number' ? r.item.idle_timeout_seconds : TCP_IDLE_DEFAULT} s</span>
      {:else if canWrite}
        <span class="inline-flex gap-1.5">
          <button class="btn btn-sm" onclick={() => openForm(r)} aria-label="Edit TCP route {str(r.item, 'id')}">Edit</button>
          <button class="btn btn-sm btn-danger" onclick={() => { removing = r; deleteOpen = true; }} aria-label="Delete TCP route {str(r.item, 'id')}">Delete</button>
        </span>
      {/if}
    {/snippet}
  </DataTable>
{/if}

<Modal bind:open {dirty} size="lg" title={editing ? `Edit TCP route ${str(editing.item, 'id')}` : 'Add TCP route'} description="Changes go to the draft. Nothing reaches the gateway until you apply.">
  <form class="flex flex-col gap-3.5" onsubmit={save} novalidate>
    <div class="grid gap-3.5 sm:grid-cols-2">
      <Field id="tr-id" label="Id" error={shown.id}><input id="tr-id" class="input mono" bind:value={f.id} autocomplete="off" aria-invalid={!!shown.id} /></Field>
      <Field id="tr-tenant" label="Tenant" error={shown.tenant} hint="Owner of the route. Its upstream must have the same tenant."><input id="tr-tenant" class="input mono" bind:value={f.tenant} autocomplete="off" aria-invalid={!!shown.tenant} /></Field>
    </div>
    <CheckGroup legend="Listeners" options={tcpListeners} bind:selected={f.listeners} error={shown.listeners} hint="Only listeners with the TCP protocol." empty="Add a listener with the TCP protocol first (Listeners tab)." />
    <Field id="tr-sni" label="TLS server names (SNI)" error={shown.sni} hint="One per line: exact names or *.example.com. The name comes from the TLS ClientHello. Empty: this route takes every connection that no named route claims (one catch-all per listener).">
      <textarea id="tr-sni" class="input mono h-20" bind:value={sniText} spellcheck="false" autocapitalize="off" aria-invalid={!!shown.sni}></textarea>
    </Field>
    <div class="flex flex-col gap-1.5">
      <label class="flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={f.tls} /> End TLS at the gateway</label>
      <p class="text-xs text-muted">{f.tls ? 'The gateway shows its certificate for the name asked for and passes on what is inside. PostgreSQL clients work too.' : 'Off: connections are passed on as they are, and TLS stays encrypted up to the application.'}</p>
    </div>
    {#if f.tls}
      <Field id="tr-alpn" label="Protocol names (ALPN)" error={shown.alpn} hint="Optional, best first: postgresql, mqtt. Clients that offer only other protocols are refused, so TLS meant for another service cannot be sent here."><input id="tr-alpn" class="input mono" bind:value={f.alpn} spellcheck="false" autocapitalize="off" autocomplete="off" aria-invalid={!!shown.alpn} /></Field>
    {/if}
    <Field id="tr-up" label="Upstream" error={shown.upstream} hint="An upstream of the same tenant with ip or host targets (no unix sockets).">
      <select id="tr-up" class="input" bind:value={f.upstream} aria-invalid={!!shown.upstream}>
        <option value="">Choose…</option>
        {#each upstreamIds as u (u)}<option value={u}>{u}</option>{/each}
        {#if f.upstream && !upstreamIds.includes(f.upstream)}<option value={f.upstream}>{f.upstream} (not available)</option>{/if}
      </select>
    </Field>
    <div class="grid gap-3.5 sm:grid-cols-2">
      <Field id="tr-proxy" label="Tell the upstream who the client is">
        <select id="tr-proxy" class="input" bind:value={f.proxy}>
          {#each PROXY_PROTOCOLS as p (p.value)}<option value={p.value}>{p.label}</option>{/each}
        </select>
      </Field>
      <Field id="tr-idle" label="Idle timeout (s)" error={shown.idle} hint="The connection closes after this long without a byte either way. 1 to {TCP_IDLE_MAX}. Empty: {TCP_IDLE_DEFAULT}."><input id="tr-idle" class="input mono" inputmode="numeric" bind:value={f.idle} placeholder={String(TCP_IDLE_DEFAULT)} autocomplete="off" aria-invalid={!!shown.idle} /></Field>
    </div>
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (open = false)}>Cancel</button>
      <button type="submit" class="btn btn-primary">{editing ? 'Save to draft' : 'Add to draft'}</button>
    </div>
  </form>
</Modal>

{#if removing}
  <ConfirmDelete bind:open={deleteOpen} what="TCP route" name={str(removing.item, 'id')} undoable consequence="Removes the route from the draft. Connections that matched it are no longer relayed once you apply." onconfirm={async () => { if (removing) draft.setDoc(removeAt(doc, 'tcp_routes', removing.index)); }} />
{/if}
