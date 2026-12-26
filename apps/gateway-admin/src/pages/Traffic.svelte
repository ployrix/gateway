<script lang="ts">
  import { onMount } from 'svelte';
  import DataTable from '../components/DataTable.svelte';
  import Icon from '../components/Icon.svelte';
  import PageHeader from '../components/PageHeader.svelte';
  import PageState from '../components/PageState.svelte';
  import StatusBadge from '../components/StatusBadge.svelte';
  import Inspector from './traffic/Inspector.svelte';
  import LiveRoutes from './traffic/LiveRoutes.svelte';
  import Topology from './traffic/Topology.svelte';
  import { api } from '../lib/api';
  import { describeRoute } from '../lib/forms';
  import { dateTime } from '../lib/format';
  import { Loader } from '../lib/loader.svelte';
  import { pathNote } from '../lib/middleware';
  import type { Column } from '../lib/table';
  import type { ConfigCurrent, GatewayDoc, GatewayStatus } from '../lib/types';

  const cfg = new Loader<ConfigCurrent>(() => api.config());
  // Live data from the gateway (ACME state, target health); if it is
  // unreachable the document tables and the topology still work.
  const live = new Loader<GatewayStatus>(() => api.gatewayStatus());
  onMount(() => {
    void cfg.run();
    void live.run();
  });

  const doc = $derived<GatewayDoc | null>(cfg.data?.document ?? null);
  const acmeLive = $derived(new Map((live.data?.acme ?? []).map((a) => [a.name, a])));

  type L = NonNullable<GatewayDoc['listeners']>[number];
  type R = NonNullable<GatewayDoc['routes']>[number];
  type T = NonNullable<GatewayDoc['tcp_routes']>[number];
  type D = NonNullable<GatewayDoc['udp_routes']>[number];
  type U = NonNullable<GatewayDoc['upstreams']>[number];
  interface C {
    name: string;
    source: string;
    hosts: string[];
  }

  const listenerCols: Column<L>[] = [
    { id: 'name', label: 'Name', sort: (r) => r.name },
    { id: 'address', label: 'Address', sort: (r) => r.address },
    { id: 'protocol', label: 'Protocol', sort: (r) => r.protocol, class: 'whitespace-nowrap' },
    { id: 'h3', label: 'HTTP/3' },
  ];
  const routeCols: Column<R>[] = [
    { id: 'id', label: 'Route', sort: (r) => r.id },
    { id: 'hosts', label: 'Hosts', sort: (r) => r.hosts[0] },
    { id: 'path', label: 'Path', sort: (r) => r.path_prefix ?? '/', class: 'hidden sm:table-cell' },
    { id: 'listeners', label: 'Listeners', class: 'hidden md:table-cell whitespace-nowrap' },
    { id: 'action', label: 'Action', class: 'whitespace-nowrap' },
  ];
  const tcpCols: Column<T>[] = [
    { id: 'id', label: 'Route', sort: (r) => r.id },
    { id: 'listeners', label: 'Listeners', class: 'whitespace-nowrap' },
    { id: 'sni', label: 'SNI' },
    { id: 'tls', label: 'TLS', class: 'hidden sm:table-cell whitespace-nowrap' },
    { id: 'upstream', label: 'Upstream', sort: (r) => r.upstream },
  ];
  const udpCols: Column<D>[] = [
    { id: 'id', label: 'Route', sort: (r) => r.id },
    { id: 'listeners', label: 'Listeners', class: 'whitespace-nowrap' },
    { id: 'upstream', label: 'Upstream', sort: (r) => r.upstream },
  ];
  const upstreamCols: Column<U>[] = [
    { id: 'id', label: 'Upstream', sort: (r) => r.id },
    { id: 'balancing', label: 'Balancing', class: 'hidden sm:table-cell whitespace-nowrap' },
    { id: 'targets', label: 'Targets' },
  ];
  const certCols: Column<C>[] = [
    { id: 'name', label: 'Name', sort: (r) => r.name },
    { id: 'source', label: 'Source', sort: (r) => r.source },
    { id: 'hosts', label: 'Hosts', class: 'hidden sm:table-cell' },
    { id: 'state', label: 'State' },
  ];

  const certs = $derived<C[]>([
    ...(doc?.certificates ?? []).map((c) => ({ name: c.default ? `${c.name} (default)` : c.name, source: 'files', hosts: c.hosts })),
    ...(doc?.acme?.certificates ?? []).map((c) => ({ name: c.name, source: c.challenge ? `ACME (${c.challenge})` : 'ACME', hosts: c.hosts })),
  ]);
</script>

<PageHeader title="Traffic" description="Read from the running configuration{cfg.data?.version != null ? ` (version ${cfg.data.version})` : ''}. Change it under Routes and Upstreams." />

{#if cfg.loading && !cfg.data}
  <PageState kind="loading" />
{:else if cfg.kind !== 'ready'}
  <PageState kind={cfg.kind === 'denied' ? 'denied' : 'error'} message={cfg.message} onretry={() => cfg.run()} />
{:else if !doc}
  <PageState kind="empty" title="No configuration yet" message="The gateway has no configuration version." />
{:else}
  <div class="flex flex-col gap-4">
    <LiveRoutes />
    <Inspector />
    <Topology {doc} status={live.data ?? null} />
    <!-- The running configuration as read-only tables; each part has its own page to change it. -->
    <details class="group card">
      <summary class="flex items-center justify-between gap-3 px-4 py-2.5 font-medium select-none">
        <span>Running configuration as tables <span class="font-normal text-muted">listeners, routes, upstreams, certificates</span></span>
        <Icon name="chevron" class="size-4 text-faint transition-transform group-open:rotate-180" />
      </summary>
      <div class="flex flex-col gap-4 border-t border-line p-4">
    <section>
      <h2 class="h2 mb-2">Listeners</h2>
      <DataTable label="Listeners" rows={doc.listeners ?? []} columns={listenerCols} key={(r) => r.name} empty={{ title: 'No listeners' }}>
      {#snippet cell(r, c)}
        {#if c.id === 'name'}{r.name}{:else if c.id === 'address'}<span class="mono">{r.address}</span>{:else if c.id === 'protocol'}{r.protocol}{:else}{r.http3 ? 'yes' : 'no'}{/if}
      {/snippet}
    </DataTable>
    </section>

    <section>
      <h2 class="h2 mb-2">Routes</h2>
      <DataTable label="Routes" rows={doc.routes ?? []} columns={routeCols} key={(r) => r.id} text={(r) => `${r.id} ${r.hosts.join(' ')} ${r.path_prefix ?? ''} ${describeRoute(r)}`} searchPlaceholder="Search routes…" empty={{ title: 'No routes' }}>
      {#snippet cell(r, c)}
        {#if c.id === 'id'}<span class="inline-block min-w-[8rem] [overflow-wrap:anywhere]">{r.id}</span><p class="text-[13px] text-muted">{r.tenant}</p>
        {:else if c.id === 'hosts'}<span class="mono inline-block min-w-[10rem] [overflow-wrap:anywhere]">{r.hosts.join(', ')}</span>
        {:else if c.id === 'path'}<span class="mono inline-block min-w-[5rem] [overflow-wrap:anywhere]">{r.path_prefix ?? '/'}{pathNote(r)}</span>{#if r.methods?.length}<p class="text-[13px] text-muted">{r.methods.join(', ')}</p>{/if}
        {:else if c.id === 'listeners'}{#each r.listeners as l (l)}<span class="chip mr-1">{l}</span>{/each}
        {:else}<span class="mono break-words">{describeRoute(r)}</span>{/if}
      {/snippet}
    </DataTable>
    </section>

    {#if doc.tcp_routes?.length}
      <section>
        <h2 class="h2 mb-2">TCP routes</h2>
        <DataTable label="TCP routes" rows={doc.tcp_routes} columns={tcpCols} key={(r) => r.id}>
        {#snippet cell(r, c)}
          {#if c.id === 'id'}{r.id}{:else if c.id === 'listeners'}{r.listeners.join(', ')}
          {:else if c.id === 'sni'}<span class="mono break-words">{r.sni?.length ? r.sni.join(', ') : 'catch-all'}</span>
          {:else if c.id === 'tls'}{r.tls ? 'ends here' : 'passed on'}
          {:else}<span class="mono">{r.upstream}</span>{/if}
        {/snippet}
      </DataTable>
      </section>
    {/if}

    {#if doc.udp_routes?.length}
      <section>
        <h2 class="h2 mb-2">UDP routes</h2>
        <DataTable label="UDP routes" rows={doc.udp_routes} columns={udpCols} key={(r) => r.id}>
        {#snippet cell(r, c)}
          {#if c.id === 'id'}{r.id}{:else if c.id === 'listeners'}{r.listeners.join(', ')}
          {:else}<span class="mono">{r.upstream}</span>{/if}
        {/snippet}
      </DataTable>
      </section>
    {/if}

    <section>
      <h2 class="h2 mb-2">Upstreams</h2>
      <DataTable label="Upstreams" rows={doc.upstreams ?? []} columns={upstreamCols} key={(r) => r.id} text={(r) => `${r.id} ${r.targets.map((t) => t.address).join(' ')}`} searchPlaceholder="Search upstreams…" empty={{ title: 'No upstreams' }}>
      {#snippet cell(r, c)}
        {#if c.id === 'id'}<span class="inline-block min-w-[8rem] [overflow-wrap:anywhere]">{r.id}</span><p class="text-[13px] text-muted">{r.tenant}</p>
        {:else if c.id === 'balancing'}{r.balancing ?? 'default'}
        {:else}<span class="mono">{#each r.targets as t (t.address)}<span class="block">{t.address}{t.weight && t.weight !== 1 ? ` ×${t.weight}` : ''}</span>{/each}</span>{/if}
      {/snippet}
    </DataTable>
    </section>

    <section>
      <h2 class="h2 mb-2">Certificates</h2>
      <DataTable label="Certificates" rows={certs} columns={certCols} key={(r) => `${r.source}/${r.name}`} empty={{ title: 'No certificates' }}>
      {#snippet cell(r, c)}
        {#if c.id === 'name'}{r.name}
        {:else if c.id === 'source'}{r.source}
        {:else if c.id === 'hosts'}<span class="mono inline-block min-w-[10rem] [overflow-wrap:anywhere]">{r.hosts.join(', ')}</span>
        {:else}
          {const a = $derived(r.source.startsWith('ACME') ? acmeLive.get(r.name) : undefined)}
          {#if a}
            <StatusBadge tone={a.state === 'valid' ? 'ok' : a.state === 'failing' ? 'bad' : 'warn'} text={a.state} />
            {#if a.not_after_unix !== undefined}<p class="text-[13px] text-muted">expires {dateTime(a.not_after_unix)}</p>{/if}
            {#if a.last_error}<p class="text-[13px] text-bad">{a.last_error}</p>{/if}
          {:else}<span class="text-muted">—</span>{/if}
        {/if}
      {/snippet}
    </DataTable>
    </section>
      </div>
    </details>
  </div>
{/if}
