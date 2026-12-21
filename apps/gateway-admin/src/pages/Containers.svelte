<script lang="ts">
  import { onMount } from 'svelte';
  import DataTable from '../components/DataTable.svelte';
  import ErrorBanner from '../components/ErrorBanner.svelte';
  import PageHeader from '../components/PageHeader.svelte';
  import PageState from '../components/PageState.svelte';
  import StatusBadge from '../components/StatusBadge.svelte';
  import Icon from '../components/Icon.svelte';
  import { api, errorMessage } from '../lib/api';
  import { routing, type Discovery, type SeenContainer } from '../lib/containers';
  import { relative } from '../lib/format';
  import { Loader } from '../lib/loader.svelte';
  import type { Column } from '../lib/table';

  // What the gateway's Docker provider sees. Listing exposes nothing: a container is reached
  // only through a route the operator applies (domain wizard) or through labels the operator
  // adds and recreates the container with (label builder, text only).
  const found = new Loader<Discovery>(() => api.containers());
  // Read again every few seconds: a recreated container shows its new routing without a reload.
  onMount(() => {
    void found.run();
    const id = setInterval(() => void found.run(true), 5000);
    return () => clearInterval(id);
  });

  // While the Docker provider runs, the gateway takes its routes from container labels and
  // refuses configuration from the panel, so a container is routed by labels, never by a form here.
  let labelsOpen = $state(false);
  let chosen = $state<SeenContainer | null>(null);

  function labelsFor(c: SeenContainer) {
    chosen = c;
    labelsOpen = true;
  }

  const cols: Column<SeenContainer>[] = [
    { id: 'name', label: 'Container', sort: (r) => r.name },
    { id: 'compose', label: 'Compose', sort: (r) => `${r.compose_project ?? ''}/${r.compose_service ?? ''}`, class: 'hidden md:table-cell' },
    { id: 'networks', label: 'Networks', class: 'hidden lg:table-cell' },
    { id: 'ports', label: 'Ports', sort: (r) => r.ports[0] ?? 0 },
    { id: 'state', label: 'Routing', sort: (r) => routing(r).text, class: 'whitespace-nowrap' },
    { id: 'actions', label: '', end: true },
  ];
</script>

<PageHeader title="Containers" description="Running containers the gateway's Docker provider sees. A container gets traffic only once its labels ask for it." />

{#if found.error && !found.data}
  <ErrorBanner message={errorMessage(found.error)} />
{:else if !found.data}
  <PageState kind="loading" />
{:else if !found.data.enabled}
  <PageState kind="empty" title="Docker discovery is off" message="The gateway runs without its Docker provider. Turn it on in Settings → System (Docker endpoint); prefer a socket proxy or a tcp:// endpoint with TLS, since the Docker socket is equivalent to root." />
{:else}
  <div class="mb-2 flex flex-wrap items-center justify-between gap-2 text-sm">
    <span class="inline-flex items-center gap-3">
      <StatusBadge tone={found.data.connected ? 'ok' : 'bad'} text={found.data.connected ? 'connected' : 'not connected'} />
      {#if found.data.last_sync_unix}<span class="text-muted">read {relative(found.data.last_sync_unix)}</span>{/if}
      {#if found.data.mode && found.data.mode !== 'containers'}<span class="text-muted">mode {found.data.mode}</span>{/if}
    </span>
    <button class="btn btn-sm" onclick={() => void found.run()}>Reload</button>
  </div>
  {#if found.error}<ErrorBanner message="Could not read the containers again: {errorMessage(found.error)}. Showing the last list." />{/if}
  {#if found.data.last_error}<p class="mb-2 text-sm text-bad" role="alert">{found.data.last_error}</p>{/if}
  <section class="card mb-4 p-4" aria-labelledby="ct-how">
    <h2 id="ct-how" class="h2">Route a container in three steps</h2>
    <ol class="mt-2 grid gap-3 text-muted md:grid-cols-3">
      <li><span class="font-semibold text-fg">1. Build labels.</span> Choose <em>Route with labels</em> on the container and enter its host names.</li>
      <li><span class="font-semibold text-fg">2. Recreate the container</span> with the labels, from your Compose file or <span class="mono">docker run</span>.</li>
      <li><span class="font-semibold text-fg">3. Check it here.</span> Its routing turns to <em>routed by labels</em> within seconds.</li>
    </ol>
    <p class="mt-2 flex items-start gap-1.5 text-[13px] text-muted"><Icon name="info" class="mt-0.5 size-3.5 shrink-0" />While Docker discovery is on, routes come from labels: the gateway refuses configuration applied from the panel.</p>
  </section>
  <DataTable label="Containers" rows={found.data.containers} columns={cols} key={(r) => r.id} text={(r) => `${r.name} ${r.compose_project ?? ''} ${r.compose_service ?? ''} ${Object.keys(r.networks).join(' ')}`} empty={{ title: 'No containers', text: 'The provider sees no running container.' }}>
    {#snippet cell(r, c)}
      {#if c.id === 'name'}<span class="mono break-all">{r.name}</span> <span class="mono text-xs text-muted">{r.id}</span>
      {:else if c.id === 'compose'}{#if r.compose_project}<span class="mono">{r.compose_project}/{r.compose_service ?? ''}</span>{:else}<span class="text-muted">—</span>{/if}
      {:else if c.id === 'networks'}<span class="mono text-xs break-all">{Object.entries(r.networks).map(([n, ip]) => `${n} ${ip ?? '(no address)'}`).join(', ') || '—'}</span>
      {:else if c.id === 'ports'}<span class="mono">{r.ports.join(', ') || '—'}</span>
      {:else if c.id === 'state'}<StatusBadge tone={routing(r).tone} text={routing(r).text} />
      {:else}
        <span class="inline-flex gap-1.5">
          <button class="btn btn-sm {r.opted_in ? '' : 'btn-primary'}" onclick={() => labelsFor(r)} aria-label="{r.opted_in ? 'Change the labels of' : 'Route with labels:'} {r.name}">{r.opted_in ? 'Change labels' : 'Route with labels'}</button>
        </span>
      {/if}
    {/snippet}
  </DataTable>
{/if}

{#if labelsOpen && chosen}
  {#await import('./LabelsModal.svelte') then m}<m.default bind:open={labelsOpen} container={chosen} />{/await}
{/if}
