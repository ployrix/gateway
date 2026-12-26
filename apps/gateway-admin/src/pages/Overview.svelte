<script lang="ts">
  import { onMount } from 'svelte';
  import DataTable from '../components/DataTable.svelte';
  import ErrorBanner from '../components/ErrorBanner.svelte';
  import Icon from '../components/Icon.svelte';
  import PageHeader from '../components/PageHeader.svelte';
  import PageState from '../components/PageState.svelte';
  import NodesPanel from './overview/NodesPanel.svelte';
  import StatusBadge, { type Tone } from '../components/StatusBadge.svelte';
  import UnavailableParts from '../components/UnavailableParts.svelte';
  import { api, ApiError, errorMessage } from '../lib/api';
  import { confirmAction, toast } from '../lib/dialogs.svelte';
  import { bytes, dateTime, daysUntil, relative } from '../lib/format';
  import { HEALTH_BADGE, HEALTH_STATES, targetHealth } from '../lib/health';
  import { Loader } from '../lib/loader.svelte';
  import { attention, beforeFirstSite, certificateNote, certificateTotal, targetCounts, type Attention } from '../lib/overview';
  import { router } from '../lib/router.svelte';
  import { session } from '../lib/session.svelte';
  import type { Discovery } from '../lib/containers';
  import type { Column } from '../lib/table';
  import type { AcmeStatus, ConfigCurrent, GatewayStatus, TargetHealth, TargetStatus, Versions } from '../lib/types';
  import { isCurrentVersion, isStaleBase, previousRunning } from '../lib/versions';

  // The first screen: is traffic flowing, does anything need attention, what changed last.
  // Polling replaces data only: the filter lives in the address and the table keeps its search,
  // so a refresh never moves focus, resets a filter or closes anything.
  const status = new Loader<GatewayStatus>(() => api.gatewayStatus());
  const versions = new Loader<Versions>(() => api.versions());
  const config = new Loader<ConfigCurrent>(() => api.config());
  // While Docker discovery runs, routes come from container labels and the gateway refuses
  // configuration applied from the panel, rollbacks included. Read once: it changes only
  // when an operator changes the gateway's sources in Settings.
  const discovery = new Loader<Discovery>(() => api.containers());
  const labelsOnly = $derived(discovery.data?.enabled === true);
  let updated = $state<number | null>(null);

  onMount(() => {
    const tick = async () => {
      await status.run(true);
      if (!status.error) updated = Date.now();
    };
    void tick();
    void versions.run();
    void config.run();
    void discovery.run();
    const id = setInterval(tick, 5000);
    return () => clearInterval(id);
  });

  const s = $derived(status.data);
  // With discovery on the stored document is not the one that runs.
  const firstSteps = $derived(s && beforeFirstSite(s, labelsOnly ? null : (config.data?.document ?? null)));
  // A new running revision: the history and the document follow it.
  let seenRevision: string | null | undefined;
  $effect(() => {
    const r = s?.revision;
    if (r === undefined || r === seenRevision) return;
    if (seenRevision !== undefined) {
      void versions.run(true);
      void config.run(true);
    }
    seenRevision = r;
  });

  const counts = $derived(s ? targetCounts(s) : { healthy: 0, unhealthy: 0, failing: 0, unchecked: 0 });
  const total = $derived(counts.healthy + counts.unhealthy + counts.failing + counts.unchecked);
  const certTotal = $derived(s ? certificateTotal(s) : null);
  const certNote = $derived(s ? certificateNote(s, config.data?.document ?? null) : null);
  const issues = $derived<Attention[]>(s ? [...attention(s), ...(certNote?.tone === 'warn' ? [{ tone: 'warn' as const, text: certNote.text, href: '#/config/certificates' }] : [])] : []);

  const current = $derived(versions.data?.versions.find((v) => isCurrentVersion(v, versions.data?.current)) ?? null);
  const before = $derived(previousRunning(versions.data?.versions ?? [], versions.data?.current));
  const canWrite = $derived(session.can('config_write'));

  // The health filter is part of the address, so a card or a link opens the table already filtered.
  const FILTERS = ['all', ...HEALTH_STATES] as const;
  type Filter = (typeof FILTERS)[number];
  const filter = $derived<Filter>((FILTERS as readonly string[]).includes(router.query.get('health') ?? '') ? (router.query.get('health') as Filter) : 'all');
  let healthHeading = $state<HTMLElement>();
  /** After a link to a filter, the table is brought into view and the heading takes focus. */
  function showHealth() {
    requestAnimationFrame(() => {
      healthHeading?.scrollIntoView({ block: 'start', behavior: 'smooth' });
      healthHeading?.focus({ preventScroll: true });
    });
  }

  interface Row {
    id: string;
    t: TargetStatus | null;
  }
  const allRows = $derived<Row[]>(s ? s.upstreams.flatMap((u): Row[] => (u.targets.length ? u.targets.map((t) => ({ id: u.id, t })) : [{ id: u.id, t: null }])) : []);
  const rows = $derived(filter === 'all' ? allRows : allRows.filter((r) => r.t && targetHealth(r.t) === filter));
  const targetCols: Column<Row>[] = [
    { id: 'upstream', label: 'Upstream', sort: (r) => r.id },
    { id: 'target', label: 'Target', sort: (r) => r.t?.address },
    { id: 'state', label: 'State', sort: (r) => (r.t ? HEALTH_STATES.indexOf(targetHealth(r.t)) : null), class: 'whitespace-nowrap' },
    { id: 'resp', label: '2xx / 4xx / 5xx', end: true, class: 'hidden md:table-cell whitespace-nowrap' },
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
  const STATE_TEXT: Record<TargetHealth, string> = {
    healthy: 'Passing its health check.',
    unhealthy: 'Failing its health check: no requests are sent to it.',
    failing: 'Requests to it failed; it is held out until it recovers.',
    unchecked: 'No health check is configured, so nothing is known. Not a failure.',
  };
  const dotOf: Record<TargetHealth, string> = { healthy: 'bg-ok', unhealthy: 'bg-bad', failing: 'bg-bad', unchecked: 'bg-faint' };

  async function undo() {
    if (!before) return;
    const ok = await confirmAction({ title: `Roll back to version ${before.id}?`, message: `Applies version ${before.id} again as a new version. The running gateway switches to it now.`, confirmLabel: 'Roll back', danger: true });
    if (!ok) return;
    try {
      const r = await api.rollback(before.id, versions.data?.current ?? null);
      toast(`Rolled back to version ${before.id} (new version ${r.version}).`);
      await Promise.all([status.run(true), versions.run(true), config.run(true)]);
    } catch (e) {
      toast(e instanceof ApiError && isStaleBase(e) ? 'Someone else changed the configuration meanwhile. Check History, then try again.' : errorMessage(e), 'error');
      void versions.run(true);
    }
  }
</script>

<PageHeader title="Overview" description="Whether traffic flows, what needs attention and what changed last.">
  {#snippet meta()}
    {#if s?.node_id}<span>Node <span class="mono text-fg">{s.node_id}</span></span>{/if}
    <span class="inline-flex items-center gap-1.5">
      <span class="size-1.5 rounded-full {status.error ? 'bg-warn' : 'bg-ok'}" aria-hidden="true"></span>
      {status.error ? 'Not reachable now' : 'Live'}{updated ? `, updated ${new Date(updated).toLocaleTimeString()}` : ''}
    </span>
  {/snippet}
  {#snippet actions()}
    <button class="btn btn-sm" onclick={() => status.run(true)}><Icon name="refresh" />Refresh</button>
  {/snippet}
</PageHeader>

{#if status.loading && !s}
  <div class="grid gap-4 lg:grid-cols-3" aria-busy="true" aria-label="Loading the gateway's status">
    {#each [0, 1, 2] as i (i)}<div class="card flex flex-col gap-3 p-5"><div class="skeleton h-4 w-24"></div><div class="skeleton h-8 w-32"></div><div class="skeleton h-4 w-48"></div></div>{/each}
  </div>
{:else if !s}
  <PageState kind="error" title="The gateway is not reachable" message="{status.message} The panel asks the gateway's admin API; check that the gateway runs and that the panel's token is valid." onretry={() => status.run()} />
{:else}
  <div class="flex flex-col gap-5">
    {#if status.error}<ErrorBanner message="The gateway is not reachable now: {status.message}. Showing the last status received." />{/if}
    <UnavailableParts status={s} {canWrite} onremoved={() => status.run(true)} />
    {#if s.last_rejected}
      <div class="rounded-lg border border-warn/30 bg-warn-soft px-4 py-3" role="alert">
        <p class="font-semibold text-warn">The last configuration sent was refused
          <span class="font-normal text-muted">{dateTime(s.last_rejected.at_unix)}{s.last_rejected.revision ? `, revision ${s.last_rejected.revision}` : ''}. The gateway keeps running the previous one.</span></p>
        <ul class="mt-1.5 list-disc pl-5">
          {#each s.last_rejected.errors as e, i (i)}<li><code class="mono">{e.path || 'document'}</code> {e.message}</li>{/each}
        </ul>
      </div>
    {/if}
    {#if s.certificate_problems?.length}
      <div class="rounded-lg border border-warn/30 bg-warn-soft px-4 py-3" role="alert">
        <p class="font-semibold text-warn">Changed certificate files were refused
          <span class="font-normal text-muted">The gateway keeps serving the certificates loaded before and tries again when the files change.</span></p>
        <ul class="mt-1.5 list-disc pl-5">
          {#each s.certificate_problems as p (p.name)}<li><code class="mono">{p.name}</code> {p.error} <span class="text-muted">({dateTime(p.at_unix)})</span></li>{/each}
        </ul>
      </div>
    {/if}

    <!-- The three questions, in the order an operator asks them. -->
    <div class="grid gap-4 lg:grid-cols-3">
      <section class="card flex flex-col p-4" aria-labelledby="ov-traffic">
        <h2 id="ov-traffic" class="flex items-center gap-2 text-[12.5px] font-medium text-muted"><Icon name="activity" class="size-4" />Traffic</h2>
        <p class="mt-1.5 text-[22px] leading-7 font-semibold tracking-[-0.015em] tabular-nums">{s.open_connections}<span class="ml-1.5 text-[13.5px] font-normal tracking-normal text-muted">open {s.open_connections === 1 ? 'connection' : 'connections'}</span></p>
        <p class="mt-1 text-muted">
          {#if s.listeners.length === 0}No listener is running, so no traffic can arrive.
          {:else}{s.routes} {s.routes === 1 ? 'route' : 'routes'} on {s.listeners.length === 1 ? 'listener' : `${s.listeners.length} listeners`} <span class="mono text-fg">{s.listeners.map((l) => l.address).slice(0, 2).join(', ')}{s.listeners.length > 2 ? '…' : ''}</span>{/if}
        </p>
        <div class="mt-auto pt-4"><a class="btn btn-sm" href="#/traffic">See live traffic</a></div>
      </section>

      <section class="card flex flex-col p-4 {issues.some((i) => i.tone === 'bad') ? 'border-bad/40' : issues.length ? 'border-warn/40' : ''}" aria-labelledby="ov-attention">
        <h2 id="ov-attention" class="flex items-center gap-2 text-[12.5px] font-medium text-muted"><Icon name="alert" class="size-4" />Needs attention</h2>
        {#if issues.length === 0}
          <p class="mt-1.5 flex items-center gap-2 text-[15px] font-semibold"><Icon name="check" class="size-4 text-ok" />Nothing right now</p>
          <p class="mt-1 text-muted">{total ? `${counts.healthy} healthy${counts.unchecked ? `, ${counts.unchecked} unchecked` : ''} of ${total} targets.` : 'No targets to check yet.'}</p>
        {:else}
          <p class="mt-2 text-[15px] font-semibold">{issues.length} {issues.length === 1 ? 'problem' : 'problems'}</p>
          <ul class="mt-2 flex flex-col gap-1.5">
            {#each issues.slice(0, 4) as i, n (n)}
              <li class="flex items-start gap-2">
                <span class="mt-[7px] size-2 shrink-0 rounded-full {i.tone === 'bad' ? 'bg-bad' : 'bg-warn'}" aria-hidden="true"></span>
                <span class="sr-only">{i.tone === 'bad' ? 'Failing:' : 'Warning:'}</span>
                {#if i.href}<a class="underline-offset-2 hover:underline" href={i.href} onclick={() => i.href?.startsWith('#/overview?health') && showHealth()}>{i.text}</a>{:else}<span>{i.text}</span>{/if}
              </li>
            {/each}
            {#if issues.length > 4}<li class="text-muted">… and {issues.length - 4} more</li>{/if}
          </ul>
        {/if}
      </section>

      <section class="card flex flex-col p-4" aria-labelledby="ov-change">
        <h2 id="ov-change" class="flex items-center gap-2 text-[12.5px] font-medium text-muted"><Icon name="history" class="size-4" />Last change</h2>
        {#if current}
          <p class="mt-2 text-[15px] font-semibold">Version {current.id} <span class="font-normal text-muted">applied {relative(current.created_at)}</span></p>
          <p class="mt-1 text-muted [overflow-wrap:anywhere]">By {current.author}{current.note ? `: “${current.note}”` : ', no note'}.</p>
          {#if before}<p class="text-[13px] text-muted">Version {before.id} ran before it.</p>{/if}
        {:else if versions.error}
          <p class="mt-2 text-muted">History is not available: {versions.message}</p>
        {:else if versions.data}
          <p class="mt-2 text-[15px] font-semibold">{s.revision ? `Revision ${s.revision}` : 'From the gateway’s file'}</p>
          <p class="mt-1 text-muted">Applied {relative(s.applied_at_unix)}. Nothing has been applied from the panel yet.</p>
        {:else}
          <div class="mt-3 flex flex-col gap-2" aria-busy="true"><div class="skeleton h-5 w-40"></div><div class="skeleton h-4 w-56"></div></div>
        {/if}
        <div class="mt-auto flex flex-wrap gap-2 pt-4">
          <a class="btn btn-sm" href="#/config/versions">History</a>
          {#if canWrite && before && !labelsOnly}<button class="btn btn-sm" onclick={undo}><Icon name="undo" />Undo: back to {before.id}</button>{/if}
        </div>
        {#if canWrite && before && labelsOnly}<p class="mt-2 text-[13px] text-muted">Undo is off while Docker discovery supplies the routes: change the containers' labels instead.</p>{/if}
      </section>
    </div>

    <!-- Loaded on demand: the stream client and table code stay out of the first download. -->
    {#if s.routes > 0}{#await import('./traffic/LiveRoutes.svelte') then m}<m.default summary />{/await}{/if}

    {#if firstSteps}
      <section class="card p-4" aria-labelledby="ov-start">
        <h2 id="ov-start" class="h2">Send your first requests through the gateway</h2>
        <p class="mt-0.5 text-muted">{firstSteps === 'nothing' ? 'No route is configured, so every request gets a 404.' : 'So far the gateway serves only this panel; every other name gets a 404.'} {labelsOnly ? 'Docker discovery is on, so routes come from container labels:' : 'Pick where the traffic should go:'}</p>
        <ul class="mt-3 grid gap-3 {labelsOnly ? '' : 'md:grid-cols-3'}">
          <li><a class="flex h-full flex-col gap-1 rounded-md border border-line p-3 hover:border-line-strong hover:bg-hover" href="#/containers"><span class="flex items-center gap-2 font-semibold"><Icon name="boxes" />A Docker container</span><span class="text-muted">Pick a running container and give it a host name.</span></a></li>
          {#if !labelsOnly}
          <li><a class="flex h-full flex-col gap-1 rounded-md border border-line p-3 hover:border-line-strong hover:bg-hover" href="#/config/routes{canWrite ? '?add=domain' : ''}"><span class="flex items-center gap-2 font-semibold"><Icon name="route" />A domain to an application</span><span class="text-muted">Send example.com to an address such as 10.0.0.5:8080, with HTTPS.</span></a></li>
          <li><a class="flex h-full flex-col gap-1 rounded-md border border-line p-3 hover:border-line-strong hover:bg-hover" href="#/sites"><span class="flex items-center gap-2 font-semibold"><Icon name="globe" />A static site</span><span class="text-muted">Upload files and serve them from the gateway itself.</span></a></li>
          {/if}
        </ul>
        {#if labelsOnly}<p class="mt-2 text-[13px] text-muted">Routes for other servers or for static sites are applied from the panel, which the gateway refuses while discovery runs. To use them, switch discovery off in <a class="link" href="#/settings/system">Settings → System</a>.</p>{/if}
      </section>
    {/if}

    {#if s.routes > 0 || s.upstreams.length > 0}
    <section aria-labelledby="ov-health">
      <div class="mb-2 flex flex-wrap items-end justify-between gap-x-4 gap-y-2">
        <div>
          <h2 id="ov-health" class="h2 scroll-mt-16 outline-none" tabindex="-1" bind:this={healthHeading}>Upstream health</h2>
          <p class="text-[13px] text-muted">{filter === 'all' ? 'Every target the gateway sends requests to.' : STATE_TEXT[filter]}</p>
        </div>
        <nav aria-label="Filter targets by state" class="flex flex-wrap gap-1.5">
          {#each FILTERS as f (f)}
            {const n = $derived(f === 'all' ? total : counts[f])}
            <a href={f === 'all' ? '#/overview' : `#/overview?health=${f}`} aria-current={filter === f ? 'true' : undefined} title={f === 'all' ? undefined : STATE_TEXT[f]}
              class="inline-flex h-7 items-center gap-1.5 rounded-full border px-3 text-[13px] font-medium transition-colors {filter === f ? 'border-fg bg-fg text-bg' : 'border-line bg-surface text-fg hover:border-line-strong'}">
              {#if f !== 'all'}<span class="size-1.5 rounded-full {dotOf[f]}" aria-hidden="true"></span>{/if}
              {f === 'all' ? 'All' : HEALTH_BADGE[f].text}<span class="tabular-nums {filter === f ? '' : 'text-muted'}">{n}</span>
            </a>
          {/each}
        </nav>
      </div>
      <DataTable label="Upstream health" {rows} columns={targetCols} key={(r) => `${r.id}/${r.t?.address ?? ''}`} text={(r) => `${r.id} ${r.t?.name ?? ''} ${r.t?.address ?? ''}`} searchPlaceholder="Search upstreams and targets…"
        empty={filter === 'all' ? { title: 'No upstreams yet', text: 'Upstreams appear here once a route sends requests to a server.' } : { title: `No ${HEALTH_BADGE[filter].text.toLowerCase()} targets`, text: 'Choose All to see every target.' }}>
        {#snippet cell(r, c)}
          {#if c.id === 'upstream'}<a class="font-medium underline-offset-2 hover:underline" href="#/config/upstreams">{r.id}</a>
          {:else if c.id === 'target'}{#if r.t}<span class="mono [overflow-wrap:anywhere]">{r.t.name ? `${r.t.name} → ` : ''}{r.t.address}</span>{:else}<span class="text-muted">No targets</span>{/if}
          {:else if c.id === 'state'}{#if r.t}{const b = $derived(HEALTH_BADGE[targetHealth(r.t)])}<span title={r.t.check_error ?? STATE_TEXT[targetHealth(r.t)]}><StatusBadge tone={b.tone} text={b.text} /></span>{/if}
          {:else if r.t}<span class="mono tabular-nums">{r.t.responses['2xx'] ?? 0} / {r.t.responses['4xx'] ?? 0} / {r.t.responses['5xx'] ?? 0}</span>{/if}
        {/snippet}
      </DataTable>
    </section>
    {/if}

    <section class="card p-5" aria-labelledby="ov-config">
      <div class="flex flex-wrap items-baseline justify-between gap-2">
        <h2 id="ov-config" class="h2">Running configuration</h2>
        <p class="text-[13px] text-muted">Generation {s.generation}{s.revision ? `, revision ${s.revision}` : ''}, applied {dateTime(s.applied_at_unix)}{s.cache ? `. Cache ${bytes(s.cache.memory_bytes)} in memory${s.cache.disk_bytes !== undefined ? `, ${bytes(s.cache.disk_bytes)} on disk` : ''}` : ''}.</p>
      </div>
      <dl class="mt-3 grid grid-cols-2 gap-x-4 gap-y-3 sm:grid-cols-4">
        {#each [{ label: 'Routes', value: s.routes, href: '#/config/routes', note: '' }, { label: 'Upstreams', value: s.upstreams.length, href: '#/config/upstreams', note: '' }, { label: 'Listeners', value: s.listeners.length, href: '#/config/listeners', note: '' }, { label: 'Certificates', value: certTotal?.total ?? s.certificates, href: '#/config/certificates', note: certNote?.text ?? (certTotal && certTotal.managed > 0 ? (certTotal.files > 0 ? `${certTotal.files} from files, ${certTotal.managed} managed (ACME)` : `${certTotal.managed} managed (ACME)`) : '') }] as f (f.label)}
          <div class="min-w-0">
            <dt class="text-[13px] text-muted">{f.label}</dt>
            <dd><a class="text-[20px] font-semibold tabular-nums underline-offset-2 hover:underline" href={f.href}>{f.value}</a>{#if f.note}<p class="text-[13px] {certNote?.tone === 'warn' ? 'text-warn' : 'text-muted'}">{f.note}</p>{/if}</dd>
          </div>
        {/each}
      </dl>
    </section>

    <NodesPanel />

    {#if s.acme && s.acme.length > 0}
      <section aria-labelledby="ov-acme">
        <h2 id="ov-acme" class="h2 mb-2">Managed certificates (ACME)</h2>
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
