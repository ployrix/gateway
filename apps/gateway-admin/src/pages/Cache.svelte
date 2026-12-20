<script lang="ts">
  import { onMount } from 'svelte';
  import ComboInput from '../components/ComboInput.svelte';
  import DataTable from '../components/DataTable.svelte';
  import ErrorBanner from '../components/ErrorBanner.svelte';
  import Field from '../components/Field.svelte';
  import Icon from '../components/Icon.svelte';
  import PageHeader from '../components/PageHeader.svelte';
  import PathListInput from '../components/PathListInput.svelte';
  import PageState from '../components/PageState.svelte';
  import { api, errorMessage } from '../lib/api';
  import { hitRatio, purgeRequest, purgeTagProblem, purgeTargets, purgeUrlProblem, tenantForHost, totals, WORDPRESS_TAGS, type HostCacheStats, type PurgeMode } from '../lib/cache';
  import { confirmAction, toast } from '../lib/dialogs.svelte';
  import { Loader } from '../lib/loader.svelte';
  import { session } from '../lib/session.svelte';
  import type { Column } from '../lib/table';

  // What the gateway's page cache answered per tenant and host (counted since it started), and
  // purging: everything of a host, some URLs, or some tags. Purging changes what visitors are
  // served, so it is for accounts that may change the configuration.
  const stats = new Loader<{ hosts: HostCacheStats[] }>(() => api.cacheStats());
  // The routes of the running configuration, for the host and tenant suggestions (the form still
  // works without them).
  let configDoc = $state<unknown>(null);
  onMount(() => {
    void stats.run();
    api.config().then(
      (c) => (configDoc = c.document),
      () => {},
    );
  });

  const canPurge = $derived(session.can('config_write'));
  const cols: Column<HostCacheStats>[] = [
    { id: 'host', label: 'Host', sort: (r) => r.host },
    { id: 'ratio', label: 'Hit ratio', sort: (r) => totals(r).served / Math.max(1, totals(r).total) },
    { id: 'hit', label: 'Hit', sort: (r) => r.hit, class: 'hidden sm:table-cell' },
    { id: 'private_hit', label: 'Private hit', sort: (r) => r.private_hit, class: 'hidden md:table-cell' },
    { id: 'stale', label: 'Stale', sort: (r) => r.stale, class: 'hidden md:table-cell' },
    { id: 'revalidated', label: 'Revalidated', sort: (r) => r.revalidated, class: 'hidden md:table-cell' },
    { id: 'miss', label: 'Miss', sort: (r) => r.miss, class: 'hidden sm:table-cell' },
    { id: 'bypass', label: 'Bypass', sort: (r) => r.bypass, class: 'hidden sm:table-cell' },
    { id: 'warmed', label: 'Warmed', sort: (r) => r.warmed, class: 'hidden md:table-cell' },
  ];
  const n = (v: number) => v.toLocaleString('en-US');

  let tenant = $state('');
  let host = $state('');
  let mode = $state<PurgeMode>('all');
  let urls = $state<string[]>([]);
  let tags = $state<string[]>([]);
  let soft = $state(false);
  let busy = $state(false);
  let error = $state('');

  function pick(r: HostCacheStats) {
    tenant = r.tenant;
    host = r.host;
  }

  const targets = $derived(purgeTargets(stats.data?.hosts ?? [], configDoc));
  const hostChoices = $derived([...new Set(targets.map((t) => t.host))]);
  // The tenants of the chosen host first, then the others.
  const tenantChoices = $derived.by(() => {
    const h = host.trim().toLowerCase();
    return [...new Set([...targets.filter((t) => t.host === h).map((t) => t.tenant), ...targets.map((t) => t.tenant)])];
  });

  // Choosing a host fills its tenant (still editable).
  function hostChosen(h: string) {
    const t = tenantForHost(targets, h, tenant);
    if (t) tenant = t;
  }

  // Pages the gateway has cached for the chosen host: the URLs worth purging.
  async function cachedUrls(typed: string): Promise<string[]> {
    const t = tenant.trim();
    const h = host.trim().toLowerCase();
    if (!t || !h || (typed !== '' && !typed.startsWith('/'))) return [];
    return (await api.cachePaths(t, h, typed === '' ? '/' : typed, 50)).paths;
  }

  async function purge(e: SubmitEvent) {
    e.preventDefault();
    error = '';
    const r = purgeRequest({ tenant, host, mode, items: (mode === 'urls' ? urls : tags).join('\n'), soft });
    if ('error' in r) {
      error = r.error;
      return;
    }
    if (mode === 'all') {
      const where = host.trim() ? `${host.trim()} (${tenant.trim()})` : `every host of ${tenant.trim()}`;
      const ok = await confirmAction({
        title: 'Purge the cache?',
        message: `Every cached page of ${where} is dropped. The next visitors wait for the upstream again.`,
        confirmLabel: 'Purge all',
        danger: true,
      });
      if (!ok) return;
    }
    busy = true;
    try {
      const res = await api.cachePurge(r.body);
      toast(res.purged === 0 ? 'Nothing matching was cached.' : `${res.purged} cached ${res.purged === 1 ? 'entry' : 'entries'} ${mode !== 'all' && soft ? 'marked stale' : 'dropped'}.`);
      urls = [];
      tags = [];
      void stats.run(true);
    } catch (err) {
      error = errorMessage(err);
    } finally {
      busy = false;
    }
  }
</script>

<PageHeader title="Cache" description="What the page cache answered per host since the gateway started, and purging it. A route caches once its middlewares have a cache section.">
  {#snippet actions()}
    <button class="btn btn-sm" type="button" onclick={() => stats.run(true)} disabled={stats.loading}><Icon name="refresh" class="size-3.5" />{stats.loading ? 'Reading…' : 'Refresh'}</button>
  {/snippet}
</PageHeader>

{#if stats.loading && !stats.data}
  <PageState kind="loading" />
{:else if stats.kind !== 'ready'}
  <PageState kind={stats.kind === 'denied' ? 'denied' : 'error'} message={stats.message} onretry={() => stats.run()} />
{:else}
  <div class="flex flex-col gap-4">
    <DataTable
      label="Cache statistics"
      rows={stats.data?.hosts ?? []}
      columns={cols}
      key={(r) => `${r.tenant}/${r.host}`}
      text={(r) => `${r.tenant} ${r.host}`}
      searchPlaceholder="Search hosts…"
      empty={{ title: 'No cached requests yet', text: 'Hosts appear after their first request through a route with a cache section.' }}
    >
      {#snippet cell(r, c)}
        {#if c.id === 'host'}
          {#if canPurge}<button class="mono link break-words" type="button" onclick={() => pick(r)} title="Fill the purge form with this host">{r.host}</button>{:else}<span class="mono break-words">{r.host}</span>{/if}
          <p class="text-[13px] text-muted">{r.tenant}</p>
        {:else if c.id === 'ratio'}<span class="mono">{hitRatio(r)}</span>
        {:else if c.id === 'hit'}{n(r.hit)}
        {:else if c.id === 'private_hit'}{n(r.private_hit)}
        {:else if c.id === 'stale'}{n(r.stale)}
        {:else if c.id === 'revalidated'}{n(r.revalidated)}
        {:else if c.id === 'miss'}{n(r.miss)}
        {:else if c.id === 'warmed'}{n(r.warmed)}
        {:else}{n(r.bypass)}{/if}
      {/snippet}
    </DataTable>

    {#if canPurge}
      <form class="flex max-w-3xl flex-col gap-3.5" onsubmit={purge} novalidate aria-label="Purge the cache">
        <h2 class="h2">Purge</h2>
        <div class="grid gap-3.5 sm:grid-cols-2">
          <Field id="cache-host" label="Host" hint="Empty: every host of the tenant (not for URLs)."><ComboInput id="cache-host" bind:value={host} suggestions={hostChoices} onpick={hostChosen} placeholder="example.com" /></Field>
          <Field id="cache-tenant" label="Tenant" hint="Filled in from the host."><ComboInput id="cache-tenant" bind:value={tenant} suggestions={tenantChoices} /></Field>
        </div>
        <Field id="cache-mode" label="What">
          <select id="cache-mode" class="input" bind:value={mode}>
            <option value="all">Everything</option>
            <option value="urls">Some URLs</option>
            <option value="tags">Some tags</option>
          </select>
        </Field>
        {#if mode === 'urls'}
          <Field id="cache-urls" label="URLs" hint={host.trim() ? 'Type a path and press Enter, or pick one the gateway has cached for this host. A path without ? also drops its query variants; with ? only that exact URL.' : 'Choose a host first to see its cached pages. A path without ? also drops its query variants; with ? only that exact URL.'}>
            <PathListInput id="cache-urls" label="URLs" value={urls} onchange={(l) => (urls = l)} validate={purgeUrlProblem} suggest={cachedUrls} max={256} placeholder="/blog/" />
          </Field>
        {:else if mode === 'tags'}
          <Field id="cache-tags" label="Tags" hint="The values the application sent in X-Cache-Tags or X-Ployrix-Cache-Tags. WordPress also sends post-<id>, term-<id> and user-<id>.">
            <PathListInput id="cache-tags" label="Tags" value={tags} onchange={(l) => (tags = l)} validate={purgeTagProblem} suggestions={WORDPRESS_TAGS} mode="prefix" max={256} placeholder="home" />
          </Field>
        {/if}
        {#if mode !== 'all'}
          <label class="flex items-center gap-2 text-[14px]"><input type="checkbox" bind:checked={soft} /> Mark stale instead of removing (visitors get the old page while it is refreshed)</label>
        {/if}
        <ErrorBanner message={error} />
        <div><button class="btn btn-primary" type="submit" disabled={busy}>{busy ? 'Purging…' : mode === 'all' ? 'Purge all…' : 'Purge'}</button></div>
      </form>
    {/if}
  </div>
{/if}
