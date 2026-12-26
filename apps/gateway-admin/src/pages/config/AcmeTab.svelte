<script lang="ts">
  import { otherRows } from '../../lib/rows';
  import { onMount } from 'svelte';
  import ConfirmDelete from '../../components/ConfirmDelete.svelte';
  import DataTable from '../../components/DataTable.svelte';
  import Field from '../../components/Field.svelte';
  import Modal from '../../components/Modal.svelte';
  import StatusBadge from '../../components/StatusBadge.svelte';
  import { acmeCertToForm, dnsSummary, formToAcmeCert, mailtoToEmail, validateAcmeCert, type AcmeCertForm } from '../../lib/acme';
  import { api } from '../../lib/api';
  import { confirmAction } from '../../lib/dialogs.svelte';
  import type { ConfigDraft } from '../../lib/draft.svelte';
  import { dateTime, daysUntil, relative } from '../../lib/format';
  import { isObject, list, merge, str, strs, type Item } from '../../lib/gwconfig';
  import { Loader } from '../../lib/loader.svelte';
  import { session } from '../../lib/session.svelte';
  import type { Column } from '../../lib/table';
  import type { AcmeStatus, GatewayStatus } from '../../lib/types';
  import { hasErrors, splitList } from '../../lib/validation';
  import AcmeSettingsModal from './AcmeSettingsModal.svelte';
  import Blocked from './Blocked.svelte';

  let { draft, canWrite }: { draft: ConfigDraft; canWrite: boolean } = $props();
  // The authority and the folder for its keys are the owner's to set; the server checks this too.
  const owner = $derived(session.me?.user.role === 'owner');

  interface Row {
    index: number;
    item: Item;
  }
  const doc = $derived(draft.doc ?? {});
  const acme = $derived<Item | null>(isObject(doc.acme) ? doc.acme : null);
  const certs = $derived<Row[]>((acme && Array.isArray(acme.certificates) ? (acme.certificates as unknown[]).filter(isObject) : []).map((item, index) => ({ index, item })));
  const hasDns = $derived(!!acme && (isObject(acme.dns_provider) || isObject(acme.dns_hook)));
  const hasHttp = $derived(list(doc, 'listeners').some((l) => str(l, 'protocol') === 'http'));
  const hasTls = $derived(list(doc, 'listeners').some((l) => ['https', 'tcp'].includes(str(l, 'protocol'))));
  const hasPeers = $derived(isObject(doc.cluster) && strs(doc.cluster, 'challenge_peers').length > 0);

  // Live state of each certificate, as the running gateway reports it.
  const status = new Loader<GatewayStatus>(() => api.gatewayStatus());
  onMount(() => void status.run(true));
  const live = $derived(new Map((status.data?.acme ?? []).map((a) => [a.name, a])));

  function tone(a: AcmeStatus): 'ok' | 'warn' | 'bad' | 'neutral' {
    if (a.state === 'failing') return 'bad';
    if (a.state === 'valid') return a.not_after_unix !== undefined && daysUntil(a.not_after_unix) < 14 ? 'warn' : 'ok';
    return 'neutral';
  }

  let settingsOpen = $state(false);
  let open = $state(false);
  let deleteOpen = $state(false);
  let editing = $state<Row | null>(null);
  let removing = $state<Row | null>(null);
  let f = $state<AcmeCertForm>(acmeCertToForm(null));
  let hostsText = $state('');
  let tried = $state(false);

  const hosts = $derived(splitList(hostsText));
  const others = $derived(otherRows(certs, editing));
  const errors = $derived(
    validateAcmeCert({ ...f, hosts }, { otherNames: others.map((r) => str(r.item, 'name')), fileNames: list(doc, 'certificates').map((c) => str(c, 'name')), fileHosts: list(doc, 'certificates').flatMap((c) => strs(c, 'hosts')), otherHosts: others.flatMap((r) => strs(r.item, 'hosts')), dnsConfigured: hasDns, hasHttpListener: hasHttp, hasTlsListener: hasTls, hasPeers }),
  );
  const shown = $derived(tried ? errors : {});

  function openForm(row: Row | null) {
    editing = row;
    f = acmeCertToForm(row?.item ?? null, !hasHttp && hasTls ? 'tls-alpn-01' : 'http-01');
    hostsText = f.hosts.join('\n');
    tried = false;
    open = true;
  }
  function save(e: SubmitEvent) {
    e.preventDefault();
    tried = true;
    if (hasErrors(errors) || !acme) return;
    const item = formToAcmeCert(editing?.item ?? null, { ...f, hosts });
    const next = certs.map((r) => r.item);
    if (editing) next[editing.index] = item;
    else next.push(item);
    draft.setDoc({ ...doc, acme: merge(acme, { certificates: next }) });
    open = false;
  }
  async function turnOff() {
    const ok = await confirmAction({ title: 'Turn off automatic certificates?', message: `Removes the ACME settings${certs.length ? ` and its ${certs.length} managed ${certs.length === 1 ? 'certificate' : 'certificates'}` : ''} from the draft. Nothing changes on the gateway until you apply.`, confirmLabel: 'Turn off', danger: true });
    if (!ok) return;
    const { acme: _gone, ...rest } = doc;
    draft.setDoc(rest);
  }

  const cols: Column<Row>[] = [
    { id: 'name', label: 'Certificate', sort: (r) => str(r.item, 'name') },
    { id: 'hosts', label: 'Hosts' },
    { id: 'challenge', label: 'Challenge', sort: (r) => str(r.item, 'challenge'), class: 'hidden md:table-cell' },
    { id: 'state', label: 'Status' },
    { id: 'actions', label: '', end: true },
  ];
</script>

{#if !draft.usable}
  <Blocked {draft} />
{:else if !acme}
  <div class="card p-6">
    <h2 class="h2">Automatic certificates are off</h2>
    <p class="mt-1 max-w-2xl text-muted">The gateway can obtain and renew TLS certificates from an ACME certificate authority such as Let's Encrypt. HTTP-01 needs an http listener on port 80; wildcard names need DNS-01.</p>
    {#if canWrite && owner}<button class="btn btn-primary mt-4" onclick={() => (settingsOpen = true)}>Turn on automatic certificates</button>{:else}<p class="mt-2 text-muted">Only an owner can turn them on.</p>{/if}
  </div>
{:else}
  <div class="flex flex-col gap-5">
    <section>
      <div class="mb-2 flex flex-wrap items-center justify-between gap-2">
        <h2 class="h2">ACME settings</h2>
        {#if canWrite}
          <div class="flex flex-wrap gap-2">
            {#if owner}<button class="btn btn-sm" onclick={turnOff}>Turn off</button>{/if}
            <button class="btn btn-sm" onclick={() => (settingsOpen = true)}>Edit settings</button>
          </div>
        {/if}
      </div>
      <dl class="facts card p-4">
        <dt>Authority</dt><dd class="mono break-all">{str(acme, 'directory_url')}</dd>
        <dt>Terms of service</dt><dd>{acme.agree_to_terms === true ? 'Agreed' : 'Not agreed'}</dd>
        <dt>Contacts</dt><dd class="break-all">{strs(acme, 'contact').map(mailtoToEmail).join(', ') || 'none'}</dd>
        <dt>Storage</dt><dd class="mono break-all">{str(acme, 'storage_dir')}</dd>
        <dt>Renew before expiry</dt><dd>{typeof acme.renew_before_days === 'number' ? acme.renew_before_days : 30} days</dd>
        <dt>DNS-01</dt><dd>{dnsSummary(acme)}</dd>
      </dl>
    </section>

    <section>
      <div class="mb-2 flex flex-wrap items-center justify-between gap-2">
        <h2 class="h2">Managed certificates</h2>
        {#if canWrite}<button class="btn btn-sm btn-primary" onclick={() => openForm(null)}>Add certificate</button>{/if}
      </div>
      <DataTable label="Managed certificates" rows={certs} columns={cols} key={(r) => `${r.index}:${str(r.item, 'name')}`} empty={{ title: 'No managed certificates', text: 'List the host names the gateway should obtain a certificate for.' }}>
        {#snippet cell(r, c)}
          {#if c.id === 'name'}<span class="mono">{str(r.item, 'name')}</span>
          {:else if c.id === 'hosts'}<span class="mono inline-block min-w-[7.5rem] break-words">{strs(r.item, 'hosts').join(', ')}</span>
          {:else if c.id === 'challenge'}{str(r.item, 'challenge') || 'http-01'}
          {:else if c.id === 'state'}
            {const a = $derived(live.get(str(r.item, 'name')))}
            {#if a}
              <StatusBadge tone={tone(a)} text={a.state} />
              {#if a.not_after_unix !== undefined}<span class="ml-1.5 text-[13px] text-muted" title={dateTime(a.not_after_unix)}>expires {relative(a.not_after_unix)}</span>{/if}
              {#if a.last_error}<p class="mt-0.5 text-[13px] break-words text-bad">{a.last_error}</p>{/if}
            {:else if status.kind === 'error'}<span class="text-muted">gateway unreachable</span>
            {:else}<span class="inline-block min-w-[9rem] text-muted">not running yet (apply the draft)</span>{/if}
          {:else if canWrite}
            <span class="inline-flex gap-1.5">
              <button class="btn btn-sm" onclick={() => openForm(r)} aria-label="Edit certificate {str(r.item, 'name')}">Edit</button>
              <button class="btn btn-sm btn-danger" onclick={() => { removing = r; deleteOpen = true; }} aria-label="Delete certificate {str(r.item, 'name')}">Delete</button>
            </span>
          {/if}
        {/snippet}
      </DataTable>
      <p class="mt-1.5 text-xs text-muted">Status is what the running gateway reports. Certificates you added to the draft show it after you apply.</p>
    </section>
  </div>
{/if}

<AcmeSettingsModal bind:open={settingsOpen} {draft} />

<Modal bind:open title={editing ? `Edit certificate ${str(editing.item, 'name')}` : 'Add managed certificate'} description="Changes go to the draft. Nothing reaches the gateway until you apply.">
  <form class="flex flex-col gap-3.5" onsubmit={save} novalidate>
    <Field id="am-name" label="Name" error={shown.name}><input id="am-name" class="input mono" bind:value={f.name} autocomplete="off" aria-invalid={!!shown.name} /></Field>
    <Field id="am-hosts" label="Hosts" error={shown.hosts} hint="One per line. Wildcards (*.example.com) need the dns-01 challenge."><textarea id="am-hosts" class="input mono h-20" bind:value={hostsText} spellcheck="false" autocapitalize="off" aria-invalid={!!shown.hosts}></textarea></Field>
    <Field id="am-ch" label="Challenge" error={shown.challenge} hint="http-01 answers on port 80, tls-alpn-01 on port 443 when 80 is closed. dns-01 publishes a TXT record through the DNS settings.">
      <select id="am-ch" class="input" bind:value={f.challenge}>
        <option value="http-01">http-01 (a file on port 80)</option>
        <option value="tls-alpn-01">tls-alpn-01 (a handshake on port 443)</option>
        <option value="dns-01">dns-01 (a DNS record, allows wildcards)</option>
      </select>
    </Field>
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (open = false)}>Cancel</button>
      <button type="submit" class="btn btn-primary">{editing ? 'Save to draft' : 'Add to draft'}</button>
    </div>
  </form>
</Modal>

{#if removing}
  <ConfirmDelete bind:open={deleteOpen} what="certificate" name={str(removing.item, 'name')} undoable consequence="Removes the managed certificate from the draft. Nothing changes on the gateway until you apply." onconfirm={async () => { if (removing && acme) draft.setDoc({ ...doc, acme: merge(acme, { certificates: certs.map((r) => r.item).filter((_, i) => i !== removing!.index) }) }); }} />
{/if}
