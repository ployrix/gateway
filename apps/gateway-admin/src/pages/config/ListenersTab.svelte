<script lang="ts">
  import { otherRows } from '../../lib/rows';
  import ConfirmDelete from '../../components/ConfirmDelete.svelte';
  import DataTable from '../../components/DataTable.svelte';
  import Field from '../../components/Field.svelte';
  import Modal from '../../components/Modal.svelte';
  import type { ConfigDraft } from '../../lib/draft.svelte';
  import { formToListener, listenerToForm } from '../../lib/forms';
  import { list, removeAt, str, upsert, usedBy, type Item } from '../../lib/gwconfig';
  import { session } from '../../lib/session.svelte';
  import type { Column } from '../../lib/table';
  import { hasErrors, samePorts, validateListener, type ListenerForm } from '../../lib/validation';
  import Blocked from './Blocked.svelte';

  let { draft, canWrite }: { draft: ConfigDraft; canWrite: boolean } = $props();
  const owner = $derived(session.me?.user.role === 'owner');

  interface Row {
    index: number;
    item: Item;
  }
  const doc = $derived(draft.doc ?? {});
  const rows = $derived<Row[]>(list(doc, 'listeners').map((item, index) => ({ index, item })));

  let open = $state(false);
  let deleteOpen = $state(false);
  let editing = $state<Row | null>(null);
  let removing = $state<Row | null>(null);
  let f = $state<ListenerForm>(listenerToForm(null));
  let tried = $state(false);

  /** The form as it was opened, to tell whether there are unsaved edits. */
  let opened = $state('');
  const snapshot = () => JSON.stringify(f);
  const dirty = $derived(open && opened !== '' && snapshot() !== opened);

  const others = $derived(otherRows(rows, editing));
  const errors = $derived(validateListener(f, { otherNames: others.map((r) => str(r.item, 'name')), otherAddresses: others.filter((r) => samePorts(f.protocol, r.item)).map((r) => str(r.item, 'address')) }));
  const shown = $derived(tried ? errors : {});
  const used = $derived(removing ? usedBy(doc, 'listeners', str(removing.item, 'name')) : []);

  function openForm(row: Row | null) {
    editing = row;
    f = listenerToForm(row?.item ?? null);
    tried = false;
    opened = snapshot();
    open = true;
  }
  function save(e: SubmitEvent) {
    e.preventDefault();
    tried = true;
    if (hasErrors(errors)) return;
    draft.setDoc(upsert(doc, 'listeners', formToListener(editing?.item ?? null, f), editing?.index ?? null));
    open = false;
  }

  const cols: Column<Row>[] = [
    { id: 'name', label: 'Listener', sort: (r) => str(r.item, 'name') },
    { id: 'address', label: 'Address', sort: (r) => str(r.item, 'address') },
    { id: 'protocol', label: 'Protocol', sort: (r) => str(r.item, 'protocol') },
    { id: 'actions', label: '', end: true },
  ];
</script>

{#if !draft.usable}
  <Blocked {draft} />
{:else}
  <div class="mb-3 flex flex-wrap items-center justify-between gap-2">
    <p class="text-[13px] text-muted tabular-nums">{rows.length === 1 ? '1 listener' : `${rows.length} listeners`}</p>
    {#if canWrite}<button class="btn btn-sm btn-primary" onclick={() => openForm(null)}>Add listener</button>{/if}
  </div>
  <DataTable label="Listeners" {rows} columns={cols} key={(r) => `${r.index}:${str(r.item, 'name')}`} empty={{ title: 'No listeners', text: 'A listener is an address and port the gateway accepts connections on.' }}>
    {#snippet cell(r, c)}
      {#if c.id === 'name'}<span class="mono">{str(r.item, 'name')}</span>
      {:else if c.id === 'address'}<span class="mono">{str(r.item, 'address')}</span>
      {:else if c.id === 'protocol'}{str(r.item, 'protocol')}
      {:else if canWrite}
        <span class="inline-flex gap-1.5">
          <button class="btn btn-sm" onclick={() => openForm(r)} aria-label="Edit listener {str(r.item, 'name')}">Edit</button>
          <button class="btn btn-sm btn-danger" onclick={() => { removing = r; deleteOpen = true; }} aria-label="Delete listener {str(r.item, 'name')}">Delete</button>
        </span>
      {/if}
    {/snippet}
  </DataTable>
{/if}

<Modal bind:open {dirty} title={editing ? `Edit listener ${str(editing.item, 'name')}` : 'Add listener'} description="Changes go to the draft. Nothing reaches the gateway until you apply.">
  <form class="flex flex-col gap-3.5" onsubmit={save} novalidate>
    <Field id="ls-name" label="Name" error={shown.name}><input id="ls-name" class="input mono" bind:value={f.name} autocomplete="off" aria-invalid={!!shown.name} /></Field>
    <Field id="ls-addr" label="Address" error={shown.address} hint="IP and port: 0.0.0.0:80, [::]:443."><input id="ls-addr" class="input mono" bind:value={f.address} autocomplete="off" aria-invalid={!!shown.address} /></Field>
    <Field id="ls-proto" label="Protocol" error={shown.protocol}>
      <select id="ls-proto" class="input" bind:value={f.protocol}>
        <option value="http">HTTP</option>
        <option value="https">HTTPS (certificates by SNI)</option>
        <option value="tcp">TCP (for TCP routes)</option>
        <option value="udp">UDP (for UDP routes)</option>
      </select>
    </Field>
    <p class="text-xs text-muted">Other settings (trusted proxies, PROXY protocol, HTTP/3) are kept as they are. Edit them in the JSON tab.{owner ? '' : ' Only owners change trusted proxies and PROXY protocol.'}</p>
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (open = false)}>Cancel</button>
      <button type="submit" class="btn btn-primary">{editing ? 'Save to draft' : 'Add to draft'}</button>
    </div>
  </form>
</Modal>

{#if removing}
  <ConfirmDelete bind:open={deleteOpen} what="listener" name={str(removing.item, 'name')} undoable consequence="Removes the listener from the draft.{used.length ? ` Still used by ${used.join(', ')}: the gateway will reject the configuration until those are changed.` : ''} Nothing changes on the gateway until you apply." onconfirm={async () => { if (removing) draft.setDoc(removeAt(doc, 'listeners', removing.index)); }} />
{/if}
