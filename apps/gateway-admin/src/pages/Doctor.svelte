<script lang="ts">
  import { onMount } from 'svelte';
  import DataTable from '../components/DataTable.svelte';
  import ErrorBanner from '../components/ErrorBanner.svelte';
  import Icon from '../components/Icon.svelte';
  import PageHeader from '../components/PageHeader.svelte';
  import PageState from '../components/PageState.svelte';
  import StatusBadge from '../components/StatusBadge.svelte';
  import Tabs from '../components/Tabs.svelte';
  import { api, errorMessage } from '../lib/api';
  import { confirmAction, toast } from '../lib/dialogs.svelte';
  import { doctorBase, findingsFor, labels, levels, tabs, tone, undoTarget, type DoctorRun, type Finding, type Severity } from '../lib/doctor';
  import { dateTime } from '../lib/format';
  import { Loader } from '../lib/loader.svelte';
  import { router } from '../lib/router.svelte';
  import { session } from '../lib/session.svelte';
  import type { Column } from '../lib/table';
  import DoctorFinding from './DoctorFinding.svelte';

  const tab = $derived(router.sub || 'overview');
  const canWrite = $derived(session.can('config_write'));
  let domain = $state('');
  let checked = $state('');
  const scan = new Loader(() => api.doctorRun(domain));
  const versions = new Loader(() => api.versions());
  const undo = $derived(undoTarget(versions.data));
  // Keep only counts while this page is open. No infrastructure details in browser storage.
  type Snapshot = { time: number; version: number; domain: string; summary: DoctorRun['report']['summary'] };
  let history = $state.raw<Snapshot[]>([]);
  let detail = $state.raw<Finding | null>(null);
  let busy = $state(false);
  let severity = $state<Severity | ''>('');
  const report = $derived(scan.data?.report);
  const scope = $derived(findingsFor(report?.findings ?? [], tab, checked));
  const rows = $derived(scope.map((f, index) => ({ ...f, index })).filter((f) => !severity || f.severity === severity));
  const columns: Column<Finding>[] = [
    { id: 'severity', label: 'Status', sort: (f) => levels.indexOf(f.severity), class: 'whitespace-nowrap' },
    { id: 'check', label: 'Check', sort: (f) => f.id },
    { id: 'subject', label: 'Subject', sort: (f) => f.subject, class: 'hidden md:table-cell' },
    { id: 'open', label: '', end: true },
  ];

  async function run() {
    severity = '';
    await scan.run();
    if (scan.error || !scan.data) return;
    checked = domain;
    const { version, report: result } = scan.data;
    history = [{ time: result.generated_at_unix, version, domain, summary: result.summary }, ...history.slice(0, 9)];
  }

  async function refresh() {
    detail = null;
    domain = '';
    await Promise.all([run(), versions.run()]);
  }
  onMount(() => void refresh());

  async function rollback() {
    const target = undo;
    if (!target || busy || !canWrite) return;
    if (!await confirmAction({ title: `Roll back version ${target.base}?`, message: `This restores the entire configuration from version ${target.id} as a new version on the running gateway.`, confirmLabel: 'Roll back', danger: true })) return;
    busy = true;
    try {
      const result = await api.rollback(target.id, target.base);
      toast(`Restored version ${target.id} as version ${result.version}.`);
      await refresh();
    } catch (e) {
      toast(errorMessage(e), 'error');
      await versions.run();
    } finally {
      busy = false;
    }
  }
</script>

<PageHeader title="Doctor" description="Inspect the running configuration and review fixes before applying them.">
  {#snippet meta()}
    {#if report && !scan.error}
      <span>Version {scan.data?.version}</span>
      <span>Checked {dateTime(report.generated_at_unix)}</span>
      {#if checked}<span class="mono break-all">{checked}</span>{/if}
    {/if}
  {/snippet}
  {#snippet actions()}
    <button class="btn btn-sm btn-primary" disabled={scan.loading || busy} onclick={refresh}><Icon name="refresh" class="size-3.5 {scan.loading ? 'animate-spin' : ''}" />Run checks</button>
  {/snippet}
</PageHeader>

<Tabs items={tabs} current={tab} label="Doctor" />
<div role="tabpanel" id="tab-panel" aria-labelledby="tab-{tab}" class="mt-4">
  {#if tab === 'history'}
    <h2 class="h2">Recent checks</h2>
    <p class="mb-2 text-muted">Last 10 runs since you opened Doctor.</p>
    {#if history.length}
      <div class="card overflow-auto">
        <table class="table">
          <thead><tr><th>Checked</th><th>Version</th><th>Scope</th>{#each levels as level (level)}<th>{labels[level]}</th>{/each}</tr></thead>
          <tbody>
            {#each history as h, i (i)}
              <tr><td class="whitespace-nowrap">{dateTime(h.time)}</td><td>{h.version}</td><td>{h.domain || 'Gateway'}</td>
                {#each levels as level (level)}<td class="mono">{h.summary[level]}</td>{/each}
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {:else}<PageState kind="empty" title="No completed checks" message={scan.message} />{/if}
    <div class="mt-6 mb-2 flex flex-wrap items-center justify-between gap-2">
      <h2 class="h2">Doctor changes</h2>
      <a class="btn btn-sm" href="#/config/versions">All versions and diffs</a>
    </div>
    {#if versions.kind !== 'ready'}
      <PageState kind={versions.kind} message={versions.message} onretry={() => versions.run()} />
    {:else if versions.message}
      <ErrorBanner message={versions.message} />
    {:else}
      <div class="card divide-y divide-line">
        {#each versions.data?.versions.filter((v) => doctorBase(v.note) !== null) ?? [] as v (v.id)}
          <div class="flex flex-wrap items-center gap-3 p-3">
            <StatusBadge tone={v.applied ? 'ok' : 'bad'} text={v.applied ? 'Applied' : 'Failed'} />
            <div class="min-w-0 flex-1 break-words">
              <strong>v{v.id}</strong> · {v.note}
              <p class="text-xs text-muted">{dateTime(v.created_at)} · {v.author}</p>
              {#if v.error}<p class="text-bad">{v.error}</p>{/if}
            </div>
            {#if canWrite && undo?.base === v.id}
              <button class="btn btn-sm" disabled={busy || scan.loading} onclick={rollback}>Roll back to v{undo.id}</button>
            {/if}
          </div>
        {:else}<p class="p-4 text-muted">No Doctor changes in recent versions.</p>{/each}
      </div>
    {/if}
  {:else if !tabs.some((item) => item.id === tab)}
    <PageState kind="notfound" />
  {:else if scan.loading}
    <PageState kind="loading" title="Running diagnostics…" />
  {:else if scan.error || !report || !scan.data}
    <PageState kind="error" title="Could not run diagnostics" message={scan.message} onretry={refresh} />
  {:else}
    {#if tab === 'domains'}
      <form class="mb-4 flex flex-wrap items-center gap-2" onsubmit={(e) => { e.preventDefault(); void run(); }}>
        <select class="input max-w-sm" aria-label="Configured domain" bind:value={domain} required>
          <option value="">Select a configured domain</option>
          {#each scan.data.domains as host (host)}<option value={host}>{host}</option>{/each}
        </select>
        <button class="btn" disabled={!domain || busy}>Check domain</button>
      </form>
    {/if}

    {#if tab === 'domains' && !checked}
      <PageState kind="empty" title={scan.data.domains.length ? 'Choose a domain to check' : 'No eligible domains'} message="Doctor checks DNS, HTTP and TLS for a configured public hostname." />
    {:else}
      {#if tab === 'overview'}
        <div class="mb-4 flex flex-wrap gap-2" aria-label="Filter by status" role="group">
          {#each levels as level (level)}
            <button class={['btn gap-3', level === severity && 'bg-sunken']} aria-pressed={severity === level} onclick={() => (severity = severity === level ? '' : level)}>
              <StatusBadge tone={tone[level]} text={labels[level]} /><span class="mono">{report.summary[level]}</span>
            </button>
          {/each}
        </div>
      {/if}
      {#key tab}
        <DataTable label="Diagnostic findings" {rows} {columns} key={(f) => String(f.index)}
          text={(f) => [f.title, f.id, f.subject, f.category, f.evidence].join(' ')}
          searchPlaceholder="Search checks or subjects…" empty={{ title: 'No matching checks', text: 'Change the status filter or run a domain check for more results.' }}>
          {#snippet toolbar()}
            <select class="input input-sm w-auto!" aria-label="Status" bind:value={severity}>
              <option value="">All statuses</option>
              {#each levels as level (level)}<option value={level}>{labels[level]}</option>{/each}
            </select>
          {/snippet}
          {#snippet cell(f, c)}
            {#if c.id === 'severity'}<StatusBadge tone={tone[f.severity]} text={labels[f.severity]} />
            {:else if c.id === 'check'}
              <span class="break-words">{f.title}</span>
              <p class="text-xs text-muted"><span class="mono">{f.id}</span> · {f.basis} <span class="break-all md:hidden">· {f.subject}</span></p>
            {:else if c.id === 'subject'}<span class="mono break-all">{f.subject}</span>
            {:else}<button class="btn btn-sm" onclick={() => (detail = f)}>{canWrite && f.auto_fix ? 'Review fix' : 'Details'}</button>{/if}
          {/snippet}
        </DataTable>
      {/key}
    {/if}
    {#if detail}
      <DoctorFinding finding={detail} base={scan.data.version} {canWrite} close={() => (detail = null)} applied={refresh} />
    {/if}
  {/if}
</div>
