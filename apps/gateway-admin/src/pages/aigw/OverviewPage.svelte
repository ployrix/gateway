<script lang="ts">
  import { onMount } from 'svelte';
  import EmptyState from '../../components/EmptyState.svelte';
  import Icon from '../../components/Icon.svelte';
  import MetricCard from '../../components/MetricCard.svelte';
  import PageHeader from '../../components/PageHeader.svelte';
  import PageState from '../../components/PageState.svelte';
  import Panel from '../../components/Panel.svelte';
  import StatusBadge from '../../components/StatusBadge.svelte';
  import {
    compact, costBars, count, kindLabel, money, percent, providerCounts, providerHealth, totals, unpricedTargets, usageQuery, USAGE_WINDOWS,
    type UsageWindow,
  } from '../../lib/aigw';
  import { AiStore, liveAiDeps } from '../../lib/aigw.svelte';
  import { relative } from '../../lib/format';
  import { Loader } from '../../lib/loader.svelte';
  import { router } from '../../lib/router.svelte';
  import CostChart from './CostChart.svelte';

  const deps = liveAiDeps();
  const store = new AiStore(deps);
  const states = new Loader(() => deps.states());
  // Figures of the chosen window by provider (totals) and by model (chart); the token
  // breakdown (cached, reasoning, estimated) is kept by the gateway only as totals.
  const win = $derived<UsageWindow>(USAGE_WINDOWS.some((w) => w.id === router.query.get('window')) ? (router.query.get('window') as UsageWindow) : '24h');
  const byProvider = new Loader(() => deps.usage(usageQuery({ window: win, group_by: 'provider' }, 500)));
  const byModel = new Loader(() => deps.usage(usageQuery({ window: win, group_by: 'model' }, 500)));
  const allTime = new Loader(() => deps.usage(usageQuery({ window: 'total', group_by: 'provider' }, 500)));

  function setWindow(w: UsageWindow) {
    const q = w === '24h' ? '' : `?window=${w}`;
    history.replaceState(null, '', `#/ai-gateway/overview${q}`);
    router.query = new URLSearchParams(q.slice(1));
  }
  function load(silent = false) {
    void byProvider.run(silent);
    void byModel.run(silent);
    void allTime.run(silent);
    void states.run(silent);
  }
  $effect(() => {
    void win;
    void byProvider.run();
    void byModel.run();
  });
  onMount(() => {
    void store.loader.run();
    void allTime.run();
    void states.run();
    const t = setInterval(() => load(true), 15_000);
    return () => clearInterval(t);
  });

  const report = $derived(byProvider.data);
  const t = $derived(report ? totals(report.rows) : null);
  const all = $derived(allTime.data ? totals(allTime.data.rows) : null);
  const chart = $derived(byModel.data ? costBars(byModel.data, 8) : null);
  const pc = $derived(providerCounts(store.section, states.data));
  const currency = $derived(report?.currency ?? store.currency);
  const windowText = $derived(USAGE_WINDOWS.find((w) => w.id === win)?.text ?? '');
  const configured = $derived(store.providers.length > 0 || store.models.length > 0);
  const unpriced = $derived(unpricedTargets(store.section));
  const stateOf = (id: string) => states.data?.providers.find((p) => p.id === id);
</script>

<PageHeader title="AI summary" crumbs={[{ label: 'AI Gateway', href: '#/ai-gateway/overview' }]}
  description="One OpenAI-compatible endpoint in front of your AI providers: calls, tokens and estimated spend, and how the providers are doing.">
  {#snippet actions()}
    <div class="seg" role="group" aria-label="Time window">
      {#each USAGE_WINDOWS as w (w.id)}
        <button type="button" class="seg-item" aria-pressed={win === w.id} onclick={() => setWindow(w.id)}>{w.label}</button>
      {/each}
    </div>
    <button class="btn btn-sm" onclick={() => load()} disabled={byProvider.loading}><Icon name="refresh" class="size-3.5" />Reload</button>
  {/snippet}
</PageHeader>

{#if store.loader.kind === 'loading' && !report}
  <PageState kind="loading" />
{:else if store.loader.data && !configured}
  <div class="card">
    <EmptyState icon="sparkles" title="The AI Gateway has nothing to route yet"
      text="Add a provider (OpenAI, Anthropic, Gemini, Ollama or any OpenAI-compatible server), then a model that clients call by name, then a route with the AI action and API authentication.">
      {#snippet actions()}
        <a class="btn btn-sm btn-primary" href="#/ai-gateway/providers">Add a provider</a>
        <a class="btn btn-sm" href="#/config/routes">Routes</a>
      {/snippet}
    </EmptyState>
  </div>
{:else}
  <div class="flex flex-col gap-4">
    {#if byProvider.error && !report}
      <PageState kind={byProvider.kind === 'denied' || byProvider.kind === 'notfound' ? byProvider.kind : 'error'} message={byProvider.message} onretry={() => load()} />
    {:else if byProvider.error}
      <p class="rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="alert">Could not refresh: {byProvider.message}. Showing the last figures.</p>
    {/if}

    <section class="statbar grid-cols-2 lg:grid-cols-3 xl:grid-cols-6" aria-label="AI Gateway, {windowText}">
      <MetricCard label="Requests" value={t ? count(t.requests) : null} note={windowText} loading={byProvider.loading && !report} />
      <MetricCard label="Error rate" value={t ? percent(t.errors, t.requests) : null} note={t ? `${count(t.errors)} failed` : undefined} tone={t && t.errors > 0 ? 'bad' : 'neutral'} />
      <MetricCard label="Tokens" value={t ? compact(t.prompt + t.completion) : null} note={t ? `${compact(t.prompt)} in · ${compact(t.completion)} out` : undefined} />
      <MetricCard label="Estimated spend" value={t ? money(t.cost) : null} unit={currency} note="Estimate, not an invoice" />
      <MetricCard label="Providers" value={store.loader.data ? `${pc.healthy}/${pc.configured}` : null} note={pc.unhealthy ? `${pc.unhealthy} unhealthy` : 'healthy'} tone={pc.unhealthy ? 'bad' : 'neutral'} href="#/ai-gateway/providers" />
      <MetricCard label="Models" value={store.loader.data ? count(store.models.length) : null} note="{count(pc.inFlight)} call{pc.inFlight === 1 ? '' : 's'} in flight" href="#/ai-gateway/models" />
    </section>

    {#if unpriced.length}
      <p class="flex items-start gap-2 rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="status">
        <Icon name="alert" class="mt-0.5 size-4 shrink-0 text-warn" />
        <span>{unpriced.length} upstream model{unpriced.length === 1 ? ' has' : 's have'} no price: <span class="mono">{unpriced.slice(0, 4).map((u) => `${u.provider}/${u.model}`).join(', ')}{unpriced.length > 4 ? ', …' : ''}</span>. Their calls cost nothing in the estimates, and a spend budget refuses them. <a class="link" href="#/ai-gateway/pricing">Add prices</a></span>
      </p>
    {/if}

    <div class="grid gap-4 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
      <Panel title="Spend by model" description="{chart?.metric === 'tokens' ? 'Tokens' : 'Estimated cost'} per model, {windowText}.">
        {#snippet actions()}<a class="btn btn-sm" href="#/ai-gateway/usage{win === '24h' ? '' : `?window=${win}`}">Usage and cost</a>{/snippet}
        {#if chart && chart.bars.length}
          <CostChart bars={chart.bars} metric={chart.metric} label="Spend by model, {windowText}" />
        {:else if byModel.loading}
          <p class="text-muted">Reading usage…</p>
        {:else}
          <EmptyState icon="chart" title="No AI calls in the {windowText}" text="Calls through routes with the AI action are counted here as they happen. Counting starts empty when the gateway starts." />
        {/if}
      </Panel>

      <Panel title="Tokens" description="Since the gateway started counting: the breakdown is kept only as totals.">
        {#if all && allTime.data && allTime.data.rows.length}
          <dl class="facts">
            <dt>Input (prompt)</dt><dd class="mono tabular-nums">{count(all.prompt)}</dd>
            <dt>Output (completion)</dt><dd class="mono tabular-nums">{count(all.completion)}</dd>
            <dt>Cached input</dt><dd class="mono tabular-nums">{count(all.cached)} <span class="font-sans text-muted">(part of input)</span></dd>
            <dt>Reasoning</dt><dd class="mono tabular-nums">{count(all.reasoning)} <span class="font-sans text-muted">(part of output)</span></dd>
          </dl>
          <div class="mt-3 grid gap-2 border-t border-line pt-3 text-[13px]">
            <p><span class="font-medium text-fg">Provider-reported:</span> <span class="mono tabular-nums">{count(all.requests - (all.estimated ?? 0))}</span> of {count(all.requests)} calls carried token counts from the provider.</p>
            <p><span class="font-medium text-fg">Estimated:</span> <span class="mono tabular-nums {all.estimated ? 'text-warn' : ''}">{count(all.estimated)}</span> calls had no usage from the provider (a stream the client left, a server without usage); their tokens are counted as one per 4 bytes of text.</p>
            {#if all.unpriced}<p><span class="font-medium text-fg">Unpriced:</span> <span class="mono tabular-nums text-warn">{count(all.unpriced)}</span> calls had no price table and add nothing to the estimated spend.</p>{/if}
          </div>
        {:else if allTime.loading}
          <p class="text-muted">Reading usage…</p>
        {:else}
          <p class="text-muted">No calls counted yet.</p>
        {/if}
      </Panel>
    </div>

    <Panel title="Providers" flush>
      {#snippet actions()}<a class="btn btn-sm" href="#/ai-gateway/providers">Manage</a>{/snippet}
      {#if store.providers.length}
        <ul class="divide-y divide-line">
          {#each store.providers as p (p.id)}
            {const st = $derived(stateOf(p.id))}
            {const h = $derived(providerHealth(st))}
            {const row = $derived(report?.rows.find((r) => r.provider === p.id))}
            <li class="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-2.5">
              <span class="min-w-[10rem] flex-1"><span class="mono font-medium text-fg">{p.id}</span> <span class="text-[13px] text-muted">{kindLabel(p.kind)}</span></span>
              <StatusBadge tone={h.tone} text={h.text} />
              <span class="text-[13px] text-muted tabular-nums">{row ? `${count(row.requests)} calls · ${money(row.estimated_cost, currency)}` : 'No calls'}</span>
              {#if st?.last_error}<span class="w-full truncate text-[13px] text-bad" title={st.last_error.error}>Last error {relative(st.last_error.at_unix)}: {st.last_error.error}</span>{/if}
            </li>
          {/each}
        </ul>
      {:else}
        <p class="px-4 py-3 text-muted">No providers yet.</p>
      {/if}
      {#if states.error}<p class="border-t border-line px-4 py-2 text-[13px] text-muted" role="status">Live state unavailable: {states.message}</p>{/if}
    </Panel>

    <p class="text-[13px] text-faint">Spend is estimated from the configured price tables at the time of each call. Providers round, discount and bill extras differently: compare with their invoices.</p>
  </div>
{/if}
