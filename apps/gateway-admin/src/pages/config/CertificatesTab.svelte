<script lang="ts">
  import { otherRows } from '../../lib/rows';
  import ConfirmDelete from '../../components/ConfirmDelete.svelte';
  import DataTable from '../../components/DataTable.svelte';
  import Field from '../../components/Field.svelte';
  import Modal from '../../components/Modal.svelte';
  import StatusBadge from '../../components/StatusBadge.svelte';
  import { onMount } from 'svelte';
  import { api, errorMessage } from '../../lib/api';
  import { certificateState, directoryName, stateTone, type CertInfo } from '../../lib/certificates';
  import { confirmAction, toast } from '../../lib/dialogs.svelte';
  import { dateTime, relative } from '../../lib/format';
  import { Loader } from '../../lib/loader.svelte';
  import { session } from '../../lib/session.svelte';
  import type { ConfigDraft } from '../../lib/draft.svelte';
  import { certificateToForm, formToCertificate } from '../../lib/forms';
  import { isObject, list, removeAt, str, strs, upsert, type Item } from '../../lib/gwconfig';
  import type { Column } from '../../lib/table';
  import { hasErrors, splitList, validateCertificate, type CertificateForm } from '../../lib/validation';
  import Blocked from './Blocked.svelte';

  let { draft, canWrite }: { draft: ConfigDraft; canWrite: boolean } = $props();

  interface Row {
    index: number;
    item: Item;
  }
  const doc = $derived(draft.doc ?? {});
  const rows = $derived<Row[]>(list(doc, 'certificates').map((item, index) => ({ index, item })));
  const acme = $derived<Item[]>(isObject(doc.acme) && Array.isArray(doc.acme.certificates) ? (doc.acme.certificates as unknown[]).filter(isObject) : []);

  // What the running gateway serves, read from the certificates themselves.
  const served = new Loader<CertInfo[]>(() => api.certificates());
  onMount(() => void served.run(true));
  const canCerts = $derived(session.can('certificates'));
  // Which files on the host are read is the owner's to say; the server checks this too.
  const owner = $derived(session.me?.user.role === 'owner');
  const now = Math.floor(Date.now() / 1000);
  let importOpen = $state(false);

  async function renew(c: CertInfo) {
    const ok = await confirmAction({ title: `Renew ${c.name} now?`, message: 'The gateway asks its ACME CA for a new certificate now, before the renewal date. CAs limit how often a name can be issued: use this after fixing a problem, not routinely.', confirmLabel: 'Renew now' });
    if (!ok) return;
    try {
      await api.certificateRenew(c.name);
      toast(`Renewal of ${c.name} queued.`);
      void served.run(true);
    } catch (err) {
      toast(errorMessage(err), 'error');
    }
  }

  async function prune() {
    const ok = await confirmAction({ title: 'Remove unused imported certificates?', message: 'Imported pairs that neither the running configuration nor any saved version uses, imported more than 24 hours ago, are deleted from the gateway, with what interrupted imports left behind. Pairs in use are never touched. This cannot be undone: import the files again if you need them.', confirmLabel: 'Remove unused', danger: true });
    if (!ok) return;
    try {
      const r = await api.certificatesPrune();
      toast(`Removed ${r.removed} unused pair(s) and ${r.staging} interrupted import(s); ${r.kept} kept.`);
      void served.run(true);
    } catch (err) {
      toast(errorMessage(err), 'error');
    }
  }

  const servedCols: Column<CertInfo>[] = [
    { id: 'name', label: 'Certificate', sort: (c) => c.name },
    { id: 'state', label: 'Status', class: 'whitespace-nowrap' },
    { id: 'hosts', label: 'Hosts' },
    { id: 'issuer', label: 'Issuer', class: 'hidden lg:table-cell' },
    { id: 'actions', label: '', end: true },
  ];

  let open = $state(false);
  let deleteOpen = $state(false);
  let editing = $state<Row | null>(null);
  let removing = $state<Row | null>(null);
  let f = $state<CertificateForm>(certificateToForm(null));
  let hostsText = $state('');
  let tried = $state(false);

  /** The form as it was opened, to tell whether there are unsaved edits. */
  let opened = $state('');
  const snapshot = () => JSON.stringify([f, hostsText]);
  const dirty = $derived(open && opened !== '' && snapshot() !== opened);

  const hosts = $derived(splitList(hostsText));
  const others = $derived(otherRows(rows, editing));
  const errors = $derived(validateCertificate({ ...f, hosts }, { otherNames: others.map((r) => str(r.item, 'name')), otherHosts: others.flatMap((r) => strs(r.item, 'hosts')) }));
  const shown = $derived(tried ? errors : {});

  function openForm(row: Row | null) {
    editing = row;
    f = certificateToForm(row?.item ?? null);
    hostsText = f.hosts.join('\n');
    tried = false;
    opened = snapshot();
    open = true;
  }
  function save(e: SubmitEvent) {
    e.preventDefault();
    tried = true;
    if (hasErrors(errors)) return;
    draft.setDoc(upsert(doc, 'certificates', formToCertificate(editing?.item ?? null, { ...f, hosts }), editing?.index ?? null));
    open = false;
  }

  const cols: Column<Row>[] = [
    { id: 'name', label: 'Certificate', sort: (r) => str(r.item, 'name') },
    { id: 'hosts', label: 'Hosts' },
    { id: 'files', label: 'Files', class: 'hidden lg:table-cell' },
    { id: 'actions', label: '', end: true },
  ];
</script>

{#if !draft.usable}
  <Blocked {draft} />
{:else}
  <div class="flex flex-col gap-5">
    <section>
      <div class="mb-2 flex flex-wrap items-center justify-between gap-2">
        <h2 class="h2">Served now</h2>
        {#if canWrite && canCerts}<div class="flex flex-wrap gap-2"><button class="btn btn-sm" onclick={prune}>Remove unused imports</button>{#if owner}<button class="btn btn-sm btn-primary" onclick={() => (importOpen = true)}>Import certificate</button>{/if}</div>{/if}
      </div>
      {#if served.error}<p class="text-sm text-bad" role="alert">{errorMessage(served.error)}</p>{/if}
      <DataTable label="Served certificates" rows={served.data ?? []} columns={servedCols} key={(c) => `${c.source}:${c.name}`} empty={{ title: served.loading ? 'Loading…' : 'No certificates served', text: 'Files listed below and automatic (ACME) certificates appear here with their expiry.' }}>
        {#snippet cell(c, col)}
          {#if col.id === 'name'}<span class="mono">{c.name}</span> <span class="chip">{c.source === 'acme' ? 'ACME' : 'file'}</span>{#if c.default} <span class="chip">default</span>{/if}
          {:else if col.id === 'state'}
            <StatusBadge tone={stateTone[certificateState(c, now)]} text={certificateState(c, now)} />
            {#if c.certificate}<span class="ml-1.5 text-[13px] text-muted" title={dateTime(c.certificate.not_after_unix)}>expires {relative(c.certificate.not_after_unix)}</span>{/if}
            {#if c.problem ?? c.last_error}<p class="max-w-[22rem] min-w-[12rem] text-[13px] break-words whitespace-normal text-bad">{c.problem ?? c.last_error}</p>{/if}
          {:else if col.id === 'hosts'}<span class="mono inline-block min-w-[7.5rem] break-words">{c.hosts.join(', ') || '—'}</span>
          {:else if col.id === 'issuer'}<span class="text-muted break-words">{c.certificate?.issuer ?? '—'}</span>{#if c.certificate?.self_signed}<span class="ml-1 text-muted">(self-signed)</span>{/if}{#if c.acme_directory}<span class="block text-[13px] text-muted break-words">from {directoryName(c.acme_directory)}</span>{/if}
          {:else if c.source === 'acme' && canCerts}
            <button class="btn btn-sm" onclick={() => renew(c)} aria-label="Renew certificate {c.name} now">Renew now</button>
          {/if}
        {/snippet}
      </DataTable>
    </section>
    <section>
      <div class="mb-2 flex flex-wrap items-center justify-between gap-2">
        <h2 class="h2">Certificate files</h2>
        {#if canWrite && owner}<button class="btn btn-sm" onclick={() => openForm(null)}>Add certificate</button>{/if}
      </div>
      <DataTable label="Certificate files" {rows} columns={cols} key={(r) => `${r.index}:${str(r.item, 'name')}`} empty={{ title: 'No certificate files', text: 'Certificates the gateway reads from disk and serves by SNI.' }}>
        {#snippet cell(r, c)}
          {#if c.id === 'name'}<span class="mono">{str(r.item, 'name')}</span>{#if r.item.default === true} <span class="chip">default</span>{/if}
          {:else if c.id === 'hosts'}<span class="mono inline-block min-w-[7.5rem] break-words">{strs(r.item, 'hosts').join(', ') || '—'}</span>
          {:else if c.id === 'files'}<span class="mono break-all text-muted">{str(r.item, 'cert_path')}</span>
          {:else if canWrite}
            <span class="inline-flex gap-1.5">
              <button class="btn btn-sm" onclick={() => openForm(r)} aria-label="Edit certificate {str(r.item, 'name')}">Edit</button>
              {#if owner}<button class="btn btn-sm btn-danger" onclick={() => { removing = r; deleteOpen = true; }} aria-label="Delete certificate {str(r.item, 'name')}">Delete</button>{/if}
            </span>
          {/if}
        {/snippet}
      </DataTable>
    </section>
    <p class="text-xs text-muted">Certificates the gateway obtains and renews itself are on the <a class="link" href="#/config/acme">ACME tab</a>{acme.length ? ` (${acme.length} managed)` : ''}.{owner ? '' : ' Only owners add, replace or remove certificate files.'}</p>
  </div>
{/if}

<Modal bind:open {dirty} title={editing ? `Edit certificate ${str(editing.item, 'name')}` : 'Add certificate'} description="Changes go to the draft. Nothing reaches the gateway until you apply.">
  <form class="flex flex-col gap-3.5" onsubmit={save} novalidate>
    <Field id="ce-name" label="Name" error={shown.name}><input id="ce-name" class="input mono" bind:value={f.name} autocomplete="off" aria-invalid={!!shown.name} /></Field>
    <Field id="ce-hosts" label="Hosts" error={shown.hosts} hint="One per line. May be empty for the default certificate."><textarea id="ce-hosts" class="input mono h-20" bind:value={hostsText} spellcheck="false" autocapitalize="off" aria-invalid={!!shown.hosts}></textarea></Field>
    <Field id="ce-cert" label="Certificate file" error={shown.cert_path} hint="Absolute path as the gateway sees it (PEM chain)."><input id="ce-cert" class="input mono" bind:value={f.cert_path} autocomplete="off" aria-invalid={!!shown.cert_path} /></Field>
    <Field id="ce-key" label="Private key file" error={shown.key_path} hint="Absolute path (PEM)."><input id="ce-key" class="input mono" bind:value={f.key_path} autocomplete="off" aria-invalid={!!shown.key_path} /></Field>
    <label class="flex items-center gap-2"><input type="checkbox" bind:checked={f.default} /> Default certificate (for unknown names and clients without SNI)</label>
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (open = false)}>Cancel</button>
      <button type="submit" class="btn btn-primary">{editing ? 'Save to draft' : 'Add to draft'}</button>
    </div>
  </form>
</Modal>

{#if importOpen}
  {#await import('./ImportCertificateModal.svelte') then m}<m.default bind:open={importOpen} {draft} ondone={() => void served.run(true)} />{/await}
{/if}

{#if removing}
  <ConfirmDelete bind:open={deleteOpen} what="certificate" name={str(removing.item, 'name')} undoable consequence="Removes the certificate from the draft. Nothing changes on the gateway until you apply." onconfirm={async () => { if (removing) draft.setDoc(removeAt(doc, 'certificates', removing.index)); }} />
{/if}
