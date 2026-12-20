<script lang="ts">
  import { onMount } from 'svelte';
  import CopyButton from '../../components/CopyButton.svelte';
  import DataTable from '../../components/DataTable.svelte';
  import ErrorBanner from '../../components/ErrorBanner.svelte';
  import Field from '../../components/Field.svelte';
  import Icon from '../../components/Icon.svelte';
  import Panel from '../../components/Panel.svelte';
  import { api, errorMessage } from '../../lib/api';
  import { confirmAction, toast } from '../../lib/dialogs.svelte';
  import { bytes, dateTime, intInRange } from '../../lib/format';
  import { Loader } from '../../lib/loader.svelte';
  import type { Column } from '../../lib/table';
  import type { BackupInfo, BackupList } from '../../lib/types';

  const RESTORE = 'sudo ployrix-gateway-admin backup restore <file>';
  const list = new Loader<BackupList>(() => api.backups());
  let interval = $state(0);
  let keep = $state(7);
  let busy = $state(false);
  let policyError = $state('');
  let verified = $state<Record<string, string>>({});

  async function refresh(silent = false) {
    await list.run(silent);
    if (list.data) {
      interval = list.data.interval_hours;
      keep = list.data.keep;
    }
  }
  onMount(() => void refresh());

  async function create() {
    busy = true;
    try {
      const b = await api.createBackup();
      toast(`Created ${b.name}.`);
      await list.run(true);
    } catch (e) {
      toast(errorMessage(e), 'error');
    } finally {
      busy = false;
    }
  }
  async function savePolicy(e: SubmitEvent) {
    e.preventDefault();
    policyError = '';
    const i = intInRange(interval, 0, 720);
    const k = intInRange(keep, 1, 365);
    if (i === null) return void (policyError = 'The interval is 0 (off) to 720 hours.');
    if (k === null) return void (policyError = 'Keep 1 to 365 backups.');
    busy = true;
    try {
      await api.saveBackupPolicy(i, k);
      toast('Backup policy saved.');
      await list.run(true);
    } catch (err) {
      policyError = errorMessage(err);
    } finally {
      busy = false;
    }
  }
  async function verify(b: BackupInfo) {
    try {
      const r = await api.verifyBackup(b.name);
      verified[b.name] = r.valid
        ? `valid: ${r.summary.users} users (${r.summary.owners} owners), ${r.summary.config_versions} config versions, ${r.summary.audit_entries} audit entries, schema ${r.summary.schema_version}`
        : `invalid: ${r.error}`;
    } catch (e) {
      verified[b.name] = `could not verify: ${errorMessage(e)}`;
    }
  }
  async function download(b: BackupInfo) {
    try {
      const blob = await api.downloadBackup(b.name);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = b.name;
      document.body.append(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
    } catch (e) {
      toast(errorMessage(e), 'error');
    }
  }
  async function remove(b: BackupInfo) {
    if (!(await confirmAction({ title: `Delete ${b.name}?`, message: 'This backup is removed from the server and cannot be recovered.', confirmLabel: 'Delete', danger: true }))) return;
    try {
      await api.deleteBackup(b.name);
      await list.run(true);
    } catch (e) {
      toast(errorMessage(e), 'error');
    }
  }

  const cols: Column<BackupInfo>[] = [
    { id: 'created', label: 'Created', sort: (b) => b.created_at, class: 'whitespace-nowrap' },
    { id: 'name', label: 'Name', sort: (b) => b.name, class: 'hidden sm:table-cell' },
    { id: 'size', label: 'Size', sort: (b) => b.bytes, end: true, class: 'whitespace-nowrap' },
    { id: 'actions', label: '', end: true },
  ];
</script>

<div class="flex flex-col gap-4">
  <DataTable label="Backups" rows={list.data?.backups ?? []} columns={cols} key={(b) => b.name} loading={list.loading && !list.data} error={list.data ? '' : list.message} onretry={() => list.run()}
    empty={{ icon: 'backups', title: 'No backups yet', text: 'Create one now, or turn on automatic backups below.' }}>
    {#snippet toolbar()}
      <button class="btn btn-sm btn-primary ml-auto" onclick={create} disabled={busy}><Icon name="plus" class="size-3.5" />Create backup</button>
    {/snippet}
    {#snippet cell(b, c)}
      {#if c.id === 'created'}<span class="tabular-nums">{dateTime(b.created_at)}</span>
        {#if verified[b.name]}<p class="mt-0.5 text-[13px] {verified[b.name]?.startsWith('valid') ? 'text-muted' : 'text-bad'}">{verified[b.name]}</p>{/if}
      {:else if c.id === 'name'}<span class="mono break-words">{b.name}</span>
      {:else if c.id === 'size'}<span class="tabular-nums">{bytes(b.bytes)}</span>
      {:else}
        <span class="inline-flex gap-1.5">
          <button class="btn btn-sm" onclick={() => verify(b)}>Verify</button>
          <button class="btn btn-sm" onclick={() => download(b)}><Icon name="download" class="size-3.5" />Download</button>
          <button class="btn btn-sm btn-danger" onclick={() => remove(b)}>Delete</button>
        </span>
      {/if}
    {/snippet}
  </DataTable>

  <Panel title="Automatic backups" description="0 hours turns them off. Older backups beyond the limit are removed.">
    <form class="flex max-w-md flex-col gap-3.5" onsubmit={savePolicy} novalidate>
      <div class="grid grid-cols-2 gap-3">
        <Field id="bk-interval" label="Every (hours)"><input id="bk-interval" class="input" type="number" min="0" max="720" bind:value={interval} required /></Field>
        <Field id="bk-keep" label="Keep the newest"><input id="bk-keep" class="input" type="number" min="1" max="365" bind:value={keep} required /></Field>
      </div>
      <ErrorBanner message={policyError} />
      <div><button class="btn btn-primary" disabled={busy}>Save policy</button></div>
    </form>
  </Panel>

  <Panel title="Restoring">
    <div class="flex flex-col gap-3">
      <p>Backups are sealed with <code class="mono">admin.key</code> on the server and cannot be opened without it. Keep a copy of that file somewhere else.</p>
      <p class="text-muted">Restore on the server, after stopping the panel:</p>
      <div class="flex flex-wrap items-center gap-2">
        <code class="mono min-w-0 flex-1 rounded-lg border border-line bg-sunken px-2.5 py-1.5 break-all">{RESTORE}</code>
        <CopyButton text={RESTORE} what="Command copied" />
      </div>
    </div>
  </Panel>
</div>
