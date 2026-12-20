<script lang="ts">
  import { onMount } from 'svelte';
  import DataTable from '../components/DataTable.svelte';
  import ErrorBanner from '../components/ErrorBanner.svelte';
  import Icon from '../components/Icon.svelte';
  import MetricCard from '../components/MetricCard.svelte';
  import PageHeader from '../components/PageHeader.svelte';
  import PageState from '../components/PageState.svelte';
  import Panel from '../components/Panel.svelte';
  import NodesPanel from './overview/NodesPanel.svelte';
  import StatusBadge, { type Tone } from '../components/StatusBadge.svelte';
  import UnavailableParts from '../components/UnavailableParts.svelte';
  import { api } from '../lib/api';
  import { bytes, dateTime, daysUntil, relative } from '../lib/format';
  import { countHealth, HEALTH_BADGE, HEALTH_STATES, healthSummary, healthTone, targetHealth } from '../lib/health';
  import { Loader } from '../lib/loader.svelte';
  import { session } from '../lib/session.svelte';
  import type { Column } from '../lib/table';
  import type { AcmeStatus, GatewayStatus, TargetStatus } from '../lib/types';

  const status = new Loader<GatewayStatus>(() => api.gatewayStatus());
  let updated = $state<number | null>(null);

  onMount(() => {
    const tick = async () => {
      await status.run(true);
      if (!status.error) updated = Date.now();
    };
    void status.run();
    const id = setInterval(tick, 5000);
    return () => clearInterval(id);
  });

  const s = $derived(status.data);
  const targets = $derived(s ? s.upstreams.flatMap((u) => u.targets) : []);
  // Unchecked targets are their own count: nothing is known about them, so they are never "healthy".
  const health = $derived(countHealth(targets.map(targetHealth)));
  const healthText = $derived(healthSummary(health));
  // Any target that is down is the loudest thing on the card.
  const healthCardTone = $derived(health.unhealthy + health.failing > 0 ? 'bad' : healthTone(health));
  interface Row {
    id: string;
    t: TargetStatus | null;
  }
  const rows = $derived<Row[]>(s ? s.upstreams.flatMap((u): Row[] => (u.targets.length ? u.targets.map((t) => ({ id: u.id, t })) : [{ id: u.id, t: null }])) : []);

  const targetCols: Column<Row>[] = [
    { id: 'upstream', label: 'Upstream', sort: (r) => r.id },
    { id: 'target', label: 'Target', sort: (r) => r.t?.address },
    { id: 'state', label: 'State', sort: (r) => (r.t ? HEALTH_STATES.indexOf(targetHealth(r.t)) : null), class: 'whitespace-nowrap' },
    { id: 'resp', label: '2xx / 4xx / 5xx', end: true, class: 'hidden sm:table-cell whitespace-nowrap' },
  ];
  const listenerCols: Column<GatewayStatus['listeners'][number]>[] = [
    { id: 'name', label: 'Name', sort: (r) => r.name },
    { id: 'address', label: 'Address', sort: (r) => r.address },
  ];
  const acmeCols: Column<AcmeStatus>[] = [
    { id: 'name', label: 'Name', sort: (r) => r.name },
    { id: 'hosts', label: 'Hosts', class: 'hidden sm:table-cell' },
    { id: 'state', label: 'State', sort: (r) => r.state, class: 'whitespace-nowrap' },
    { id: 'exp', label: 'Expires', sort: (r) => r.not_after_unix, end: true, class: 'whitespace-nowrap' },
  ];
  function acmeTone(a: AcmeStatus): Tone {
    if (a.state === 'failing') return 'bad';
    if (a.state === 'valid') return a.not_after_unix !== undefined && daysUntil(a.not_after_unix) < 14 ? 'warn' : 'ok';
    return 'warn';
  }
</script>

<PageHeader title="Overview" description="{s?.node_id ? `Node ${s.node_id}. ` : ''}Live gateway status, refreshed every 5 seconds{updated ? ` (updated ${new Date(updated).toLocaleTimeString()})` : ''}.">
  {#snippet actions()}
    <button class="btn btn-sm" onclick={() => status.run(true)}><Icon name="refresh" class="size-3.5" />Refresh</button>
  {/snippet}
</PageHeader>

{#if status.loading && !s}
  <PageState kind="loading" />
{:else if !s}
  <PageState kind="error" title="Gateway not available" message={status.message} onretry={() => status.run()} />
{:else}
  <div class="flex flex-col gap-4">
    {#if status.error}<ErrorBanner message="Gateway not reachable now: {status.message}. Showing the last status received." />{/if}
    <UnavailableParts status={s} canWrite={session.can('config_write')} onremoved={() => status.run(true)} />
    {#if s.last_rejected}
      <div class="rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="alert">
        <p class="font-medium text-warn">The last configuration was rejected
          <span class="font-normal text-muted">{dateTime(s.last_rejected.at_unix)}{s.last_rejected.revision ? `, revision ${s.last_rejected.revision}` : ''}. The gateway keeps running the previous one.</span></p>
        <ul class="mt-1.5 list-disc pl-5">
          {#each s.last_rejected.errors as e, i (i)}<li><code class="mono">{e.path || 'document'}</code> {e.message}</li>{/each}
        </ul>
      </div>
    {/if}

    {#if s.certificate_problems?.length}
      <div class="rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="alert">
        <p class="font-medium text-warn">Changed certificate files were refused
          <span class="font-normal text-muted">The gateway keeps serving the certificates loaded before and tries again when the files change.</span></p>
        <ul class="mt-1.5 list-disc pl-5">
          {#each s.certificate_problems as p (p.name)}<li><code class="mono">{p.name}</code> {p.error} <span class="text-muted">({dateTime(p.at_unix)})</span></li>{/each}
        </ul>
      </div>
    {/if}

    <section class="statbar grid-cols-2 lg:grid-cols-3 xl:grid-cols-6" aria-label="Summary">
      <MetricCard label="Generation" value={s.generation} />
      <MetricCard label="Open connections" value={s.open_connections} />
      <MetricCard label="Routes" value={s.routes} />
      <MetricCard label="Certificates" value={s.certificates} />
      <MetricCard label="Upstreams" value={s.upstreams.length} />
      <MetricCard label="Healthy targets" value="{health.healthy}/{targets.length}" tone={healthCardTone} note={healthText && health.healthy !== targets.length ? healthText : undefined} />
    </section>

    <Panel title="Running configuration">
      <dl class="facts">
        <dt>Revision</dt><dd class="mono">{s.revision ?? '—'}</dd>
        <dt>Applied</dt><dd>{dateTime(s.applied_at_unix)} <span class="text-muted">({relative(s.applied_at_unix)})</span></dd>
        {#if s.cache}
          <dt>Cache</dt><dd class="tabular-nums">{bytes(s.cache.memory_bytes)} in memory{s.cache.disk_bytes !== undefined ? `, ${bytes(s.cache.disk_bytes)} on disk` : ''}</dd>
        {/if}
      </dl>
    </Panel>

    <NodesPanel />

    <section>
      <h2 class="h2 mb-2">Listeners</h2>
      <DataTable label="Listeners" rows={s.listeners} columns={listenerCols} key={(r) => r.name} empty={{ title: 'No listeners are running' }}>
      {#snippet cell(r, c)}{#if c.id === 'name'}{r.name}{:else}<span class="mono">{r.address}</span>{/if}{/snippet}
    </DataTable>
    </section>

    <section>
      <h2 class="h2 mb-2">Upstream health</h2>
      <DataTable label="Upstream health" rows={rows} columns={targetCols} key={(r) => `${r.id}/${r.t?.address ?? ''}`} text={(r) => `${r.id} ${r.t?.address ?? ''}`} searchPlaceholder="Search upstreams…" empty={{ title: 'No upstreams' }}>
      {#snippet cell(r, c)}
        {#if c.id === 'upstream'}{r.id}
        {:else if c.id === 'target'}{#if r.t}<span class="mono">{r.t.name ? `${r.t.name} → ` : ''}{r.t.address}</span>{:else}<span class="text-muted">No targets</span>{/if}
        {:else if c.id === 'state'}{#if r.t}{@const b = HEALTH_BADGE[targetHealth(r.t)]}<span title={b.title}><StatusBadge tone={b.tone} text={b.text} /></span>{/if}
        {:else if r.t}<span class="mono tabular-nums">{r.t.responses['2xx'] ?? 0} / {r.t.responses['4xx'] ?? 0} / {r.t.responses['5xx'] ?? 0}</span>{/if}
      {/snippet}
    </DataTable>
    </section>

    {#if s.acme && s.acme.length > 0}
      <section>
        <h2 class="h2 mb-2">Managed certificates (ACME)</h2>
        <DataTable label="Managed certificates (ACME)" rows={s.acme} columns={acmeCols} key={(r) => r.name}>
        {#snippet cell(r, c)}
          {#if c.id === 'name'}{r.name}
          {:else if c.id === 'hosts'}<span class="mono break-words">{r.hosts.join(', ')}</span>
          {:else if c.id === 'state'}
            <StatusBadge tone={acmeTone(r)} text={r.state} />
            {#if r.last_error}<p class="mt-0.5 text-[13px] text-bad">{r.last_error}</p>{/if}
            {#if r.next_attempt_unix}<p class="mt-0.5 text-[13px] text-muted">next attempt {relative(r.next_attempt_unix)}</p>{/if}
          {:else if r.not_after_unix !== undefined}<span class="tabular-nums">{dateTime(r.not_after_unix)}</span> <span class="text-muted">({daysUntil(r.not_after_unix)} d)</span>
          {:else}—{/if}
        {/snippet}
      </DataTable>
      </section>
    {/if}
  </div>
{/if}
