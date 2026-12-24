<script lang="ts">
  import { onMount } from 'svelte';
  import DataTable from '../../components/DataTable.svelte';
  import EmptyState from '../../components/EmptyState.svelte';
  import Icon from '../../components/Icon.svelte';
  import MetricCard from '../../components/MetricCard.svelte';
  import PageHeader from '../../components/PageHeader.svelte';
  import PageState from '../../components/PageState.svelte';
  import Panel from '../../components/Panel.svelte';
  import {
    consumerLabel, count, errorRate, uniq, filterFromQuery, filterToQuery, isEmpty, ms, overflowNotice, topErrorsText,
    type AnalyticsFilter, type SeriesRow,
  } from '../../lib/apianalytics';
  import { hasApiSettings } from '../../lib/apigw';
  import { AnalyticsStore, liveDeps } from '../../lib/apigw.svelte';
  import { isObject, str } from '../../lib/gwconfig';
  import { Loader } from '../../lib/loader.svelte';
  import { router } from '../../lib/router.svelte';
  import type { Column } from '../../lib/table';
  import TimelineChart from './TimelineChart.svelte';

  const deps = liveDeps();
  const store = new AnalyticsStore(deps);
  // Filter choices: routes with API settings and the consumers of the current configuration.
  const choices = new Loader(async () => {
    const [cfg, list] = await Promise.all([deps.config(), deps.list().catch(() => null)]);
    const doc: unknown = cfg.document;
    const routes = isObject(doc) && Array.isArray(doc.routes) ? doc.routes.filter(isObject) : [];
    return {
      routes: routes.filter((r) => hasApiSettings(isObject(r.middlewares) ? r.middlewares : null)).map((r) => str(r, 'id')),
      consumers: list?.consumers.map((c) => c.id) ?? [],
    };
  });

  const filter = $derived(filterFromQuery(router.query));
  const report = $derived(store.loader.data);

  /** The filter lives in the address so a view can be shared and survives a reload. */
  function setFilter(f: AnalyticsFilter) {
    history.replaceState(null, '', `#/api-gateway/analytics${filterToQuery(f)}`);
    router.query = new URLSearchParams(filterToQuery(f).slice(1));
  }

  $effect(() => {
    void store.load(filter);
  });
  onMount(() => {
    void choices.run();
    // Minute buckets move on: read again every 15 s while the page is open.
    const t = setInterval(() => void store.load(filterFromQuery(router.query), true), 15_000);
    return () => clearInterval(t);
  });

  const routeOptions = $derived(uniq([...(choices.data?.routes ?? []), filter.route]));
  const consumerOptions = $derived(uniq([...(choices.data?.consumers ?? []), filter.consumer === '-' ? '' : filter.consumer]));
  const notice = $derived(report ? overflowNotice(report) : '');
  const empty = $derived(report ? isEmpty(report) : false);
  const filtered = $derived(filter.route !== '' || filter.consumer !== '');
  const windowText = $derived(filter.window === '24h' ? 'last 24 hours' : 'last hour');

  const cols: Column<SeriesRow>[] = [
    { id: 'route', label: 'Route', sort: (r) => r.route },
    { id: 'consumer', label: 'Consumer', sort: (r) => r.consumer },
    { id: 'key', label: 'Key', sort: (r) => r.key_id ?? '', class: 'hidden lg:table-cell', hideable: true },
    { id: 'requests', label: 'Requests', sort: (r) => r.requests, end: true },
    { id: 'errors', label: 'Errors', sort: (r) => r.errors, end: true },
    { id: 'p50', label: 'p50', sort: (r) => r.latency_ms.p50, end: true, class: 'hidden md:table-cell', hideable: true },
    { id: 'p95', label: 'p95', sort: (r) => r.latency_ms.p95, end: true, class: 'hidden md:table-cell', hideable: true },
    { id: 'p99', label: 'p99', sort: (r) => r.latency_ms.p99, end: true, class: 'hidden xl:table-cell', hideable: true },
    { id: 'top', label: 'Top errors', class: 'hidden lg:table-cell', hideable: true },
  ];
</script>

<PageHeader title="Analytics" crumbs={[{ label: 'API Gateway', href: '#/api-gateway/consumers' }]}
  description="Requests on routes with API authentication, by route, consumer and key. Kept in the gateway's memory: the last hour by minute, the last 24 hours by hour.">
  {#snippet actions()}
    <div class="seg" role="group" aria-label="Time window">
      {#each [{ id: '1h', label: '1 hour' }, { id: '24h', label: '24 hours' }] as w (w.id)}
        <button type="button" class="seg-item" aria-pressed={filter.window === w.id}
          onclick={() => setFilter({ ...filter, window: w.id as AnalyticsFilter['window'] })}>{w.label}</button>
      {/each}
    </div>
    <button class="btn btn-sm" onclick={() => store.load(filter, true)} disabled={store.loader.loading}><Icon name="refresh" class="size-3.5" />Reload</button>
  {/snippet}
</PageHeader>

<div class="flex flex-col gap-4">
  <div class="flex flex-wrap items-end gap-3">
    <div class="w-full sm:w-56">
      <label class="label" for="an-route">Route</label>
      <select id="an-route" class="input" value={filter.route} onchange={(e) => setFilter({ ...filter, route: e.currentTarget.value })}>
        <option value="">All routes</option>
        {#each routeOptions as r (r)}<option value={r}>{r}</option>{/each}
      </select>
    </div>
    <div class="w-full sm:w-56">
      <label class="label" for="an-consumer">Consumer</label>
      <select id="an-consumer" class="input" value={filter.consumer} onchange={(e) => setFilter({ ...filter, consumer: e.currentTarget.value })}>
        <option value="">All consumers</option>
        <option value="-">Unauthenticated</option>
        {#each consumerOptions as c (c)}<option value={c}>{c}</option>{/each}
      </select>
    </div>
    {#if filtered}<button class="btn btn-sm" onclick={() => setFilter({ ...filter, route: '', consumer: '' })}>Clear filters</button>{/if}
  </div>

  {#if !report}
    {#if store.loader.kind === 'loading'}<PageState kind="loading" />
    {:else}<PageState kind={store.loader.kind === 'denied' || store.loader.kind === 'notfound' ? store.loader.kind : 'error'} message={store.loader.message} onretry={() => store.load(filter)} />{/if}
  {:else}
    {#if store.loader.error}
      <p class="rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="alert">Could not refresh: {store.loader.message}. Showing the last report.</p>
    {/if}
    {#if notice}
      <p class="flex items-start gap-2 rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="status">
        <Icon name="alert" class="mt-0.5 size-4 shrink-0 text-warn" /><span>{notice}</span>
      </p>
    {/if}

    <section class="statbar grid-cols-2 lg:grid-cols-3 xl:grid-cols-6" aria-label="Totals, {windowText}">
      <MetricCard label="Requests" value={count(report.totals.requests)} note={windowText} />
      <MetricCard label="Errors" value={count(report.totals.errors)} note="{errorRate(report.totals.errors, report.totals.requests)} of requests" tone={report.totals.errors > 0 ? 'bad' : 'neutral'} />
      <MetricCard label="2xx" value={count(report.totals.by_class['2xx'])} />
      <MetricCard label="4xx" value={count(report.totals.by_class['4xx'])} tone={report.totals.by_class['4xx'] > 0 ? 'warn' : 'neutral'} />
      <MetricCard label="5xx" value={count(report.totals.by_class['5xx'])} tone={report.totals.by_class['5xx'] > 0 ? 'bad' : 'neutral'} />
      <MetricCard label="Average latency" value={report.totals.latency_avg_ms === null ? null : ms(report.totals.latency_avg_ms)} />
    </section>

    {#if empty}
      <div class="card">
        <EmptyState icon="chart" title={filtered ? 'Nothing matches these filters' : `No API requests in the ${windowText}`}
          text={filtered
            ? 'No request of this route or consumer was counted in this window. Clear the filters or choose a longer window.'
            : 'Requests on routes with API key, JWT, token introspection, browser-login or LDAP authentication are counted here, refused ones included. Analytics start empty when the gateway starts.'}>
          {#snippet actions()}
            {#if filtered}<button class="btn btn-sm" onclick={() => setFilter({ ...filter, route: '', consumer: '' })}>Clear filters</button>
            {:else}<a class="btn btn-sm" href="#/config/routes">Configure routes</a>{/if}
          {/snippet}
        </EmptyState>
      </div>
    {:else}
      <Panel title="Requests and errors" description="Per {report.bucket_seconds === 60 ? 'minute' : 'hour'}, {windowText}{filtered ? ', filtered' : ''}.">
        <TimelineChart points={report.timeline} bucketSeconds={report.bucket_seconds} />
      </Panel>

      {#if report.top_errors.length}
        <p class="text-[13px] text-muted">Most frequent errors: <span class="mono text-fg">{topErrorsText(report.top_errors, 6)}</span></p>
      {/if}

      <DataTable label="Series" rows={report.series} columns={cols} key={(r) => `${r.route}|${r.consumer}|${r.key_id ?? ''}`} text={(r) => `${r.route} ${r.consumer} ${r.key_id ?? ''}`}
        searchPlaceholder="Search series…" storageKey="apigw-analytics-cols"
        empty={{ icon: 'chart', title: 'No series', text: 'Nothing was counted per route and consumer in this window.' }}>
        {#snippet cell(r, c)}
          {#if c.id === 'route'}<span class="mono text-fg">{r.route}</span>
          {:else if c.id === 'consumer'}<span class={r.consumer === '-' || r.consumer === '_other' ? 'text-muted' : 'mono'}>{consumerLabel(r.consumer)}</span>
          {:else if c.id === 'key'}{#if r.key_id}<span class="mono">{r.key_id}</span>{:else}<span class="text-faint">—</span>{/if}
          {:else if c.id === 'requests'}<span class="tabular-nums">{count(r.requests)}</span>
          {:else if c.id === 'errors'}<span class="tabular-nums {r.errors > 0 ? 'text-bad' : 'text-muted'}">{count(r.errors)}</span> <span class="text-[13px] text-faint">{errorRate(r.errors, r.requests)}</span>
          {:else if c.id === 'p50'}<span class="tabular-nums">{ms(r.latency_ms.p50)}</span>
          {:else if c.id === 'p95'}<span class="tabular-nums">{ms(r.latency_ms.p95)}</span>
          {:else if c.id === 'p99'}<span class="tabular-nums">{ms(r.latency_ms.p99)}</span>
          {:else}{#if r.top_errors.length}<span class="mono text-[13px]">{topErrorsText(r.top_errors)}</span>{:else}<span class="text-faint">—</span>{/if}{/if}
        {/snippet}
      </DataTable>
      {#if report.matched > report.series.length}
        <p class="text-[13px] text-muted">Showing the {count(report.series.length)} busiest of {count(report.matched)} series. Filter by route or consumer to see the others.</p>
      {/if}
    {/if}
    <p class="text-[13px] text-faint">Tracking {count(report.tracked_series)} of at most {count(report.max_series)} series and {count(report.tracked_consumers)} of {count(report.max_consumers)} consumers.</p>
  {/if}
</div>
