<script lang="ts">
  import { onMount } from 'svelte';
  import DataTable from '../components/DataTable.svelte';
  import ErrorBanner from '../components/ErrorBanner.svelte';
  import PageHeader from '../components/PageHeader.svelte';
  import PageState from '../components/PageState.svelte';
  import StatusBadge from '../components/StatusBadge.svelte';
  import { api, errorMessage } from '../lib/api';
  import { routing, targets, type Discovery, type SeenContainer } from '../lib/containers';
  import { ConfigDraft } from '../lib/draft.svelte';
  import { relative } from '../lib/format';
  import { Loader } from '../lib/loader.svelte';
  import { session } from '../lib/session.svelte';
  import type { Column } from '../lib/table';

  // What the gateway's Docker provider sees. Listing exposes nothing: a container is reached
  // only through a route the operator applies (domain wizard) or through labels the operator
  // adds and recreates the container with (label builder, text only).
  const found = new Loader<Discovery>(() => api.containers());
  onMount(() => void found.run());

  const canWrite = $derived(session.can('config_write'));
  const draft = new ConfigDraft();
  let domainOpen = $state(false);
  let labelsOpen = $state(false);
  let chosen = $state<SeenContainer | null>(null);
  let target = $state('');
  let loadError = $state('');

  async function routeTo(c: SeenContainer) {
    loadError = '';
    try {
      await draft.load();
    } catch (e) {
      loadError = errorMessage(e);
      return;
    }
    chosen = c;
    target = targets(c)[0] ?? '';
    domainOpen = true;
  }

  function labelsFor(c: SeenContainer) {
    chosen = c;
    labelsOpen = true;
  }

  const cols: Column<SeenContainer>[] = [
    { id: 'name', label: 'Container', sort: (r) => r.name },
    { id: 'compose', label: 'Compose', sort: (r) => `${r.compose_project ?? ''}/${r.compose_service ?? ''}`, class: 'hidden md:table-cell' },
    { id: 'networks', label: 'Networks', class: 'hidden lg:table-cell' },
    { id: 'ports', label: 'Ports', sort: (r) => r.ports[0] ?? 0 },
    { id: 'state', label: 'Routing', sort: (r) => routing(r).text },
    { id: 'actions', label: '', end: true },
  ];
</script>

<PageHeader title="Containers" description="Containers the gateway's Docker provider sees. Nothing is exposed until you route a domain to one or label it yourself." />

{#if found.error}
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
  {#if found.data.last_error}<p class="mb-2 text-sm text-bad" role="alert">{found.data.last_error}</p>{/if}
  {#if loadError}<ErrorBanner message={loadError} />{/if}
  <DataTable label="Containers" rows={found.data.containers} columns={cols} key={(r) => r.id} text={(r) => `${r.name} ${r.compose_project ?? ''} ${r.compose_service ?? ''} ${Object.keys(r.networks).join(' ')}`} empty={{ title: 'No containers', text: 'The provider sees no running container.' }}>
    {#snippet cell(r, c)}
      {#if c.id === 'name'}<span class="mono break-all">{r.name}</span> <span class="mono text-xs text-muted">{r.id}</span>
      {:else if c.id === 'compose'}{#if r.compose_project}<span class="mono">{r.compose_project}/{r.compose_service ?? ''}</span>{:else}<span class="text-muted">—</span>{/if}
      {:else if c.id === 'networks'}<span class="mono text-xs break-all">{Object.entries(r.networks).map(([n, ip]) => `${n} ${ip ?? '(no address)'}`).join(', ') || '—'}</span>
      {:else if c.id === 'ports'}<span class="mono">{r.ports.join(', ') || '—'}</span>
      {:else if c.id === 'state'}<StatusBadge tone={routing(r).tone} text={routing(r).text} />
      {:else}
        <span class="inline-flex gap-1.5">
          {#if canWrite}<button class="btn btn-sm" onclick={() => void routeTo(r)} aria-label="Route a domain to {r.name}">Route a domain</button>{/if}
          <button class="btn btn-sm" onclick={() => labelsFor(r)} aria-label="Build labels for {r.name}">Labels</button>
        </span>
      {/if}
    {/snippet}
  </DataTable>
{/if}

{#if domainOpen && chosen}
  {#await import('./config/DomainModal.svelte') then m}<m.default bind:open={domainOpen} {draft} {target} />{/await}
{/if}
{#if labelsOpen && chosen}
  {#await import('./LabelsModal.svelte') then m}<m.default bind:open={labelsOpen} container={chosen} />{/await}
{/if}
