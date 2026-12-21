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
    compact, costBars, count, filterFromQuery, filterToQuery, GROUP_BY, groupLabel, money, nameLabel, nanos, percent, rowName, subjectsOf, totals, usageNotice, usageQuery, USAGE_WINDOWS,
    type UsageFilter, type UsageRow,
  } from '../../lib/aigw';
  import { liveAiDeps } from '../../lib/aigw.svelte';
  import { uniq } from '../../lib/apianalytics';
  import { Loader } from '../../lib/loader.svelte';
  import { router } from '../../lib/router.svelte';
  import type { Column } from '../../lib/table';
  import CostChart from './CostChart.svelte';

  // Tokens, calls and estimated cost by model, provider, upstream model, consumer, key or
  // tenant, for a window. The filter lives in the address so a view can be shared.
  const deps = liveAiDeps();
  const filter = $derived(filterFromQuery(router.query));
  const usage = new Loader(() => deps.usage(usageQuery(filter, 200)));
  const doc = new Loader(() => deps.config());

  function setFilter(f: UsageFilter) {
    const q = filterToQuery(f);
    history.replaceState(null, '', `#/ai-gateway/usage${q}`);
    router.query = new URLSearchParams(q.slice(1));
  }
  $effect(() => {
    void JSON.stringify(filter);
    void usage.run();
  });
  onMount(() => {
    void doc.run();
    const t = setInterval(() => void usage.run(true), 30_000);
    return () => clearInterval(t);
  });

  const report = $derived(usage.data);
  const t = $derived(report ? totals(report.rows) : null);
  const chart = $derived(report ? costBars(report, 12) : null);
  const notice = $derived(report ? usageNotice(report) : '');
  const isTotal = $derived(filter.window === 'total');
  const filtered = $derived(filter.tenant !== '' || filter.consumer !== '');
  const windowText = $derived(USAGE_WINDOWS.find((w) => w.id === filter.window)?.text ?? '');
  const subjects = $derived(subjectsOf(doc.data?.document));
  const consumerOptions = $derived(uniq([...subjects.consumers.map((c) => c.id), filter.consumer]));
  const tenantOptions = $derived(uniq([...subjects.consumers.map((c) => c.tenant), filter.tenant]));
  const allCost = $derived(t ? nanos(t.cost) : 0n);
  const share = (r: UsageRow) => (allCost > 0n ? Number((nanos(r.estimated_cost) * 1000n) / allCost) / 10 : 0);

  const cols = $derived<Column<UsageRow>[]>([
    { id: 'name', label: groupLabel(filter.group_by), sort: (r) => rowName(r, filter.group_by) },
    { id: 'requests', label: 'Calls', sort: (r) => r.requests, end: true },
    { id: 'errors', label: 'Errors', sort: (r) => r.errors, end: true, class: 'hidden sm:table-cell', hideable: true },
    { id: 'prompt', label: 'Input tokens', sort: (r) => r.prompt_tokens, end: true, class: 'hidden md:table-cell', hideable: true },
    { id: 'completion', label: 'Output tokens', sort: (r) => r.completion_tokens, end: true, class: 'hidden md:table-cell', hideable: true },
    ...(isTotal
      ? [
          { id: 'cached', label: 'Cached', sort: (r: UsageRow) => r.cached_tokens ?? 0, end: true, class: 'hidden xl:table-cell', hideable: true },
          { id: 'reasoning', label: 'Reasoning', sort: (r: UsageRow) => r.reasoning_tokens ?? 0, end: true, class: 'hidden xl:table-cell', hideable: true },
          { id: 'estimated', label: 'Estimated tokens', sort: (r: UsageRow) => r.estimated_token_requests ?? 0, end: true, class: 'hidden lg:table-cell', hideable: true },
          { id: 'latency', label: 'Avg latency', sort: (r: UsageRow) => r.avg_latency_ms ?? null, end: true, class: 'hidden xl:table-cell', hideable: true },
        ]
      : []),
    { id: 'cost', label: 'Est. cost', sort: (r) => Number(nanos(r.estimated_cost)), end: true },
  ]);
</script>

<PageHeader title="Usage and cost" crumbs={[{ label: 'AI Gateway', href: '#/ai-gateway/overview' }]}
  description="Calls, tokens and estimated cost through the AI Gateway, kept in the gateway's memory: hourly for 48 hours, daily for 62 days, and totals since it started.">
  {#snippet actions()}
    <div class="seg" role="group" aria-label="Time window">
      {#each USAGE_WINDOWS as w (w.id)}
        <button type="button" class="seg-item" aria-pressed={filter.window === w.id}
          onclick={() => setFilter({ ...filter, window: w.id })}>{w.label}</button>
      {/each}
    </div>
    <button class="btn btn-sm" onclick={() => usage.run(true)} disabled={usage.loading}><Icon name="refresh" class="size-3.5" />Reload</button>
  {/snippet}
</PageHeader>

<div class="flex flex-col gap-4">
  <div class="flex flex-wrap items-end gap-3">
    <div class="w-full sm:w-48">
      <label class="label" for="au-group">Group by</label>
      <select id="au-group" class="input" value={filter.group_by} onchange={(e) => setFilter({ ...filter, group_by: e.currentTarget.value as UsageFilter['group_by'] })}>
        {#each GROUP_BY as g (g.id)}<option value={g.id}>{g.label}</option>{/each}
      </select>
    </div>
    <div class="w-full sm:w-48">
      <label class="label" for="au-consumer">Consumer</label>
      <select id="au-consumer" class="input" value={filter.consumer} onchange={(e) => setFilter({ ...filter, consumer: e.currentTarget.value })}>
        <option value="">All consumers</option>
        {#each consumerOptions as c (c)}<option value={c}>{c}</option>{/each}
      </select>
    </div>
    <div class="w-full sm:w-48">
      <label class="label" for="au-tenant">Tenant</label>
      <input id="au-tenant" class="input mono" list="au-tenants" value={filter.tenant} placeholder="All tenants" autocomplete="off" spellcheck="false"
        onchange={(e) => setFilter({ ...filter, tenant: e.currentTarget.value.trim() })} />
      <datalist id="au-tenants">{#each tenantOptions as x (x)}<option value={x}></option>{/each}</datalist>
    </div>
    {#if filtered}<button class="btn btn-sm" onclick={() => setFilter({ ...filter, tenant: '', consumer: '' })}>Clear filters</button>{/if}
  </div>

  {#if !report}
    {#if usage.kind === 'loading'}<PageState kind="loading" />
    {:else}<PageState kind={usage.kind === 'denied' || usage.kind === 'notfound' ? usage.kind : 'error'} message={usage.message} onretry={() => usage.run()} />{/if}
  {:else}
    {#if usage.error}<p class="rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="alert">Could not refresh: {usage.message}. Showing the last report.</p>{/if}
    {#if notice}<p class="flex items-start gap-2 rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="status"><Icon name="alert" class="mt-0.5 size-4 shrink-0 text-warn" /><span>{notice}</span></p>{/if}

    {#if t}
      <section class="statbar grid-cols-2 lg:grid-cols-4" aria-label="Totals, {windowText}">
        <MetricCard label="Calls" value={count(t.requests)} note={windowText} />
        <MetricCard label="Errors" value={count(t.errors)} note="{percent(t.errors, t.requests)} of calls" tone={t.errors > 0 ? 'bad' : 'neutral'} />
        <MetricCard label="Tokens" value={compact(t.prompt + t.completion)} note="{compact(t.prompt)} in · {compact(t.completion)} out" />
        <MetricCard label="Estimated cost" value={money(t.cost)} unit={report.currency} note="Estimate, not an invoice" />
      </section>
    {/if}

    {#if report.rows.length === 0}
      <div class="card">
        <EmptyState icon="chart" title={filtered ? 'Nothing matches these filters' : `No AI calls in the ${windowText}`}
          text={filtered
            ? 'No call of this consumer or tenant was counted in this window. Clear the filters or choose a longer window.'
            : 'Calls through routes with the AI action are counted here, refused ones included. Counting starts empty when the gateway starts.'}>
          {#snippet actions()}
            {#if filtered}<button class="btn btn-sm" onclick={() => setFilter({ ...filter, tenant: '', consumer: '' })}>Clear filters</button>
            {:else}<a class="btn btn-sm" href="#/config/routes">Configure routes</a>{/if}
          {/snippet}
        </EmptyState>
      </div>
    {:else}
      {#if chart}
        <Panel title="{chart.metric === 'cost' ? 'Estimated cost' : 'Tokens'} by {groupLabel(filter.group_by).toLowerCase()}" description="The {Math.min(chart.bars.length, 12)} largest, {windowText}{filtered ? ', filtered' : ''}.">
          <CostChart bars={chart.bars} metric={chart.metric} label="{chart.metric === 'cost' ? 'Estimated cost' : 'Tokens'} by {groupLabel(filter.group_by).toLowerCase()}, {windowText}" />
        </Panel>
      {/if}

      <DataTable label="Usage by {groupLabel(filter.group_by).toLowerCase()}" rows={report.rows} columns={cols} key={(r) => rowName(r, filter.group_by)} text={(r) => rowName(r, filter.group_by)}
        searchPlaceholder="Search…" storageKey="aigw-usage-cols-{isTotal ? 'total' : 'window'}"
        empty={{ icon: 'chart', title: 'No rows', text: 'Nothing was counted in this window.' }}>
        {#snippet cell(r, c)}
          {const name = $derived(rowName(r, filter.group_by))}
          {#if c.id === 'name'}
            <span class={name === '_other' || name === '-' ? 'text-muted' : 'mono text-fg'}>{nameLabel(name)}</span>
            {#if filter.group_by === 'consumer' && name !== '-' && name !== '_other'}<a class="block text-[13px] text-muted hover:text-fg" href="#/ai-gateway/budgets?consumer={encodeURIComponent(name)}">Budget</a>{/if}
          {:else if c.id === 'requests'}<span class="tabular-nums">{count(r.requests)}</span>
          {:else if c.id === 'errors'}<span class="tabular-nums {r.errors > 0 ? 'text-bad' : 'text-muted'}">{count(r.errors)}</span> <span class="text-[13px] text-faint">{percent(r.errors, r.requests)}</span>
          {:else if c.id === 'prompt'}<span class="tabular-nums">{count(r.prompt_tokens)}</span>
          {:else if c.id === 'completion'}<span class="tabular-nums">{count(r.completion_tokens)}</span>
          {:else if c.id === 'cached'}<span class="tabular-nums">{count(r.cached_tokens)}</span>
          {:else if c.id === 'reasoning'}<span class="tabular-nums">{count(r.reasoning_tokens)}</span>
          {:else if c.id === 'estimated'}<span class="tabular-nums {r.estimated_token_requests ? 'text-warn' : 'text-muted'}" title="Calls whose tokens the provider did not report, counted at one per 4 bytes">{count(r.estimated_token_requests)} of {count(r.requests)}</span>
          {:else if c.id === 'latency'}<span class="tabular-nums">{r.avg_latency_ms == null ? '—' : `${count(r.avg_latency_ms)} ms`}</span>{#if r.avg_ttft_ms != null}<span class="block text-[12px] text-faint">first token {count(r.avg_ttft_ms)} ms</span>{/if}
          {:else}
            <span class="mono tabular-nums text-fg">{money(r.estimated_cost)}</span>
            {#if allCost > 0n}<span class="block text-[12px] text-faint tabular-nums">{share(r).toFixed(1)}%</span>{/if}
            {#if isTotal && r.unpriced_requests}<span class="block text-[12px] text-warn">{count(r.unpriced_requests)} unpriced</span>{/if}
          {/if}
        {/snippet}
      </DataTable>
      {#if !isTotal}<p class="text-[13px] text-muted">Cached and reasoning tokens, estimated-token calls and latency are kept only as totals: choose <button class="link" onclick={() => setFilter({ ...filter, window: 'total' })}>Total</button> to see them.</p>{/if}
    {/if}
    <p class="text-[13px] text-faint">Cost in {report.currency}: {report.cost_note}. Tracking {count(report.series)} of at most {count(report.max_series)} usage series.</p>
  {/if}
</div>
