<script lang="ts">
  import { onMount } from 'svelte';
  import DataTable from '../../components/DataTable.svelte';
  import ErrorBanner from '../../components/ErrorBanner.svelte';
  import StatusBadge, { type Tone } from '../../components/StatusBadge.svelte';
  import { api } from '../../lib/api';
  import type { Column } from '../../lib/table';
  import { LiveTraffic, ms, NO_ROUTE, perSecond, POLL_MS, shownRoute, type LiveMode, type LiveSnapshot, type RouteRate } from '../../lib/traffic';

  // Server-sent events while they work; polling every 5 s as the fallback.
  // Nothing is open while the page is hidden or this view is not shown.
  let snap = $state.raw<LiveSnapshot | null>(null);
  let live: LiveTraffic | null = null;

  onMount(() => {
    live = new LiveTraffic({
      open: (url) => new EventSource(url),
      poll: () => api.trafficRoutes(),
      onChange: (s) => (snap = s),
    });
    live.start(document.hidden);
    return () => {
      live?.stop();
      live = null;
    };
  });

  const rows = $derived<RouteRate[]>(snap?.rows ?? []);
  const mode = $derived<LiveMode>(snap?.mode ?? 'connecting');

  const badge: Record<LiveMode, { tone: Tone; text: string }> = {
    connecting: { tone: 'busy', text: 'connecting' },
    live: { tone: 'ok', text: 'live' },
    polling: { tone: 'warn', text: `polling every ${POLL_MS / 1000} s` },
    paused: { tone: 'neutral', text: 'paused' },
    stopped: { tone: 'neutral', text: 'stopped' },
  };

  const cols = $derived<Column<RouteRate>[]>([
    { id: 'route', label: 'Route', sort: (r) => shownRoute(r) },
    { id: 'rps', label: 'Requests', end: true, sort: (r) => r.rps },
    { id: 'errors', label: '5xx', end: true, sort: (r) => r.errorShare },
    { id: 'mean', label: 'Mean', end: true, sort: (r) => r.meanMs, class: 'hidden sm:table-cell' },
    { id: 'p95', label: snap?.quantiles === 'since start' ? 'p95 (since start)' : 'p95', end: true, sort: (r) => r.p95Ms, class: 'hidden md:table-cell' },
    { id: 'total', label: 'Total', end: true, sort: (r) => r.total, class: 'hidden md:table-cell' },
  ]);

  function share(x: number | null): string {
    return x === null ? '—' : `${(x * 100).toFixed(x >= 0.1 ? 0 : 1)}%`;
  }
</script>

<svelte:document onvisibilitychange={() => live?.visibility(document.hidden)} />

<section aria-labelledby="live-routes-h">
  <div class="mb-2 flex flex-wrap items-baseline gap-x-3">
    <h2 id="live-routes-h" class="h2">Live traffic by route</h2>
    <StatusBadge tone={badge[mode].tone} text={badge[mode].text} />
    <p class="text-[13px] text-muted">From the gateway's own counters; rates need two readings. “{NO_ROUTE}” is requests no route matched.</p>
  </div>
  {#if snap?.problem && snap.rows}<ErrorBanner message="Gateway not readable now: {snap.problem}. Showing the last reading." />{/if}
  {#if !snap?.rows}
    {#if snap?.problem}
      <ErrorBanner message="Traffic counters unavailable: {snap.problem}" />
    {:else if mode === 'paused'}
      <p class="text-[14px] text-muted">Paused while the page is hidden.</p>
    {:else}
      <p class="text-[14px] text-muted">Reading the gateway's counters…</p>
    {/if}
  {:else}
    <DataTable label="Live traffic by route" {rows} columns={cols} key={(r) => r.route} text={(r) => shownRoute(r)} searchPlaceholder="Search routes…" empty={{ title: 'No traffic counted yet', text: 'Routes appear once the gateway has counted a request for them.' }}>
      {#snippet cell(r, c)}
        {#if c.id === 'route'}{#if r.unmatched}<span class="text-muted italic">{NO_ROUTE}</span>{:else}<span class="mono">{r.route}</span>{/if}
        {:else if c.id === 'rps'}<span class="tabular-nums">{perSecond(r.rps)}</span>
        {:else if c.id === 'errors'}
          {#if r.errorShare !== null && r.errorShare > 0}
            <StatusBadge tone={r.errorShare >= 0.05 ? 'bad' : 'warn'} text={share(r.errorShare)} />
          {:else}<span class="tabular-nums text-muted">{share(r.errorShare)}</span>{/if}
        {:else if c.id === 'mean'}<span class="tabular-nums">{ms(r.meanMs)}</span>
        {:else if c.id === 'p95'}<span class="tabular-nums">{ms(r.p95Ms)}</span>
        {:else}<span class="tabular-nums">{r.total.toLocaleString()}</span>{#if r.fiveXx}<p class="text-[13px] text-muted">{r.fiveXx.toLocaleString()} 5xx</p>{/if}{/if}
      {/snippet}
    </DataTable>
  {/if}
</section>
