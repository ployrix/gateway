<script lang="ts">
  import { onMount } from 'svelte';
  import CopyButton from '../../components/CopyButton.svelte';
  import EmptyState from '../../components/EmptyState.svelte';
  import Icon from '../../components/Icon.svelte';
  import PageHeader from '../../components/PageHeader.svelte';
  import PageState from '../../components/PageState.svelte';
  import StatusBadge from '../../components/StatusBadge.svelte';
  import { dateTime, relative } from '../../lib/format';
  import { Loader } from '../../lib/loader.svelte';
  import { router } from '../../lib/router.svelte';
  import { EVENT_LIMIT, actionTone, eventsQuery, type WafEvent } from '../../lib/waf';
  import type { WafStore } from '../../lib/waf.svelte';

  let { store }: { store: WafStore } = $props();
  const route = $derived(router.query.get('route') ?? '');
  const loader = new Loader<{ events: WafEvent[] }>(() => store.deps.events(eventsQuery(route, EVENT_LIMIT)));
  let auto = $state(true);
  let now = $state(Math.floor(Date.now() / 1000));

  // A new filter reads again; with auto-refresh on, the list is read every 5 seconds.
  $effect(() => {
    void route;
    void loader.run();
  });
  onMount(() => {
    const t = setInterval(() => {
      now = Math.floor(Date.now() / 1000);
      if (auto) void loader.run(true);
    }, 5000);
    return () => clearInterval(t);
  });

  function setRoute(r: string) {
    const q = r ? `?route=${encodeURIComponent(r)}` : '';
    history.replaceState(null, '', `#/security/waf/events${q}`);
    router.query = new URLSearchParams(q.slice(1));
  }
  // Routes with a policy, plus the filter itself so an old link still shows its choice.
  const routeChoices = $derived([...new Set([...store.routes.filter((r) => r.policy).map((r) => r.route), ...(route ? [route] : [])])].sort());
  const events = $derived(loader.data?.events ?? []);
  const logError = $derived(store.status.data?.sync.log_error);
</script>

<PageHeader title="Events" crumbs={[{ label: 'Web application firewall', href: '#/security/waf/overview' }]}
  description="What the WAF matched, newest first: the rule, the variable it looked at and the score. The WAF's log is kept in memory and shows only recent events; request contents are never shown.">
  {#snippet actions()}
    <label class="flex items-center gap-2 text-[14px]"><input type="checkbox" bind:checked={auto} /><span>Auto-refresh</span></label>
    <button class="btn btn-sm" onclick={() => void loader.run(true)} disabled={loader.loading}><Icon name="refresh" class="size-3.5" />Reload</button>
  {/snippet}
</PageHeader>

<div class="flex flex-col gap-4">
  <div class="flex flex-wrap items-center gap-2">
    <label class="label mb-0" for="waf-ev-route">Route</label>
    <select id="waf-ev-route" class="input input-sm w-auto min-w-48" value={route} onchange={(e) => setRoute(e.currentTarget.value)}>
      <option value="">All routes</option>
      {#each routeChoices as r (r)}<option value={r}>{r}</option>{/each}
    </select>
    <span class="text-[13px] text-muted" aria-live="polite">{events.length} event{events.length === 1 ? '' : 's'}{events.length >= EVENT_LIMIT ? ` (newest ${EVENT_LIMIT})` : ''}</span>
  </div>

  {#if logError}
    <p class="flex items-start gap-2 rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="status"><Icon name="alert" class="mt-0.5 size-4 shrink-0 text-warn" /><span>The WAF's log could not be read: <span class="mono">{logError}</span>. Events may be missing.</span></p>
  {/if}

  {#if loader.kind === 'loading'}
    <PageState kind="loading" />
  {:else if loader.data === null}
    <PageState kind={loader.kind === 'denied' || loader.kind === 'notfound' ? loader.kind : 'error'} message={loader.message} onretry={() => void loader.run()} />
  {:else}
    {#if loader.error}<p class="rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="alert">Could not refresh: {loader.message}. Showing the last events.</p>{/if}
    {#if events.length === 0}
      <div class="card">
        <EmptyState icon="security" title={route ? `No events for ${route}` : 'No events yet'}
          text={store.status.data?.managed === false
            ? 'This panel does not manage a WAF, so it has no WAF log to read.'
            : 'Nothing has matched since the WAF started. Requests that score on a rule appear here, whether they were blocked or only detected.'}>
          {#snippet actions()}<a class="btn btn-sm" href="#/security/waf/policies">Policies</a>{/snippet}
        </EmptyState>
      </div>
    {:else}
      <ul class="card divide-y divide-line" aria-label="WAF events">
        {#each events as e (e.reference)}
          <li class="flex flex-col gap-2 px-4 py-3">
            <div class="flex flex-wrap items-center gap-x-3 gap-y-1">
              <StatusBadge tone={actionTone(e.action)} text={e.action === 'blocked' ? 'Blocked' : 'Detected'} />
              <span class="text-[13px] text-muted" title={dateTime(e.time)}>{relative(e.time, now)}</span>
              <a class="link mono text-[13px]" href="#/security/waf/events?route={encodeURIComponent(e.route)}">{e.route}</a>
              {#if e.score !== null}<span class="chip">score {e.score}</span>{/if}
              <span class="ml-auto flex items-center gap-2"><span class="mono text-[13px] text-muted" title="Reference">{e.reference}</span><CopyButton text={e.reference} label="Copy reference" what="Reference copied" /></span>
            </div>
            <p class="mono break-all"><span class="font-medium">{e.method ?? '?'}</span> {#if e.path === null}<span class="font-sans text-muted">(the page and the visitor are shown to accounts that may watch requests)</span>{:else}{e.path}<span class="ml-2 text-muted">from {e.client_ip}</span>{/if}</p>
            {#if e.rules.length}
              <ul class="flex flex-col gap-1" aria-label="Rules matched">
                {#each e.rules as r, i (`${r.id}-${i}`)}
                  <li class="flex flex-wrap items-baseline gap-x-2 text-[14px]">
                    <span class="mono font-medium">{r.id}</span>
                    <span class="text-muted">{r.message ?? 'Unknown rule'}</span>
                    {#if r.target}<span class="chip mono">{r.target}</span>{/if}
                  </li>
                {/each}
              </ul>
            {/if}
          </li>
        {/each}
      </ul>
      <p class="text-[13px] text-faint">The reference is also on the block page a visitor sees: give it to support to find the event. Detected events were let through; blocked events got a 403.</p>
    {/if}
  {/if}
</div>
