<script lang="ts">
  import DataTable from '../../components/DataTable.svelte';
  import Icon from '../../components/Icon.svelte';
  import PageHeader from '../../components/PageHeader.svelte';
  import StatusBadge from '../../components/StatusBadge.svelte';
  import { router } from '../../lib/router.svelte';
  import { session } from '../../lib/session.svelte';
  import type { Column } from '../../lib/table';
  import { effectiveText, modeLabel, modeTone, type PolicyRoute } from '../../lib/waf';
  import type { WafStore } from '../../lib/waf.svelte';
  import PolicyModal from './PolicyModal.svelte';
  import WafBanners from './WafBanners.svelte';

  let { store }: { store: WafStore } = $props();
  const canWrite = $derived(session.can('settings'));
  const filter = $derived(router.query.get('route') ?? '');
  const rows = $derived(filter ? store.routes.filter((r) => r.route === filter) : store.routes);
  const endpointFail = $derived(store.status.data?.endpoint?.fail_mode === 'open' ? 'open' : 'closed');

  let open = $state(false);
  let editing = $state<PolicyRoute | null>(null);
  function edit(r: PolicyRoute) {
    editing = r;
    open = true;
  }
  function clearFilter() {
    history.replaceState(null, '', '#/security/waf/policies');
    router.query = new URLSearchParams();
  }
  const cols: Column<PolicyRoute>[] = [
    { id: 'route', label: 'Route', sort: (r) => r.route },
    { id: 'mode', label: 'Mode', sort: (r) => r.policy?.mode ?? 'none', class: 'whitespace-nowrap' },
    { id: 'levels', label: 'Paranoia · threshold' },
    { id: 'effective', label: 'Effect', class: 'whitespace-nowrap' },
    { id: 'actions', label: '', end: true },
  ];
</script>

<PageHeader title="Policies" crumbs={[{ label: 'Web application firewall', href: '#/security/waf/overview' }]}
  description="Which routes go through the WAF, and how. A route without a policy is not inspected. Start in detect mode, read the events, then block.">
  {#snippet actions()}
    <button class="btn btn-sm" onclick={() => void store.reload(false)} disabled={store.policies.loading}><Icon name="refresh" class="size-3.5" />Reload</button>
  {/snippet}
</PageHeader>

<div class="flex flex-col gap-4">
  <WafBanners {store} />
  {#if store.status.data && !store.status.data.module_enabled}
    <p class="flex items-start gap-2 rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="status"><Icon name="alert" class="mt-0.5 size-4 shrink-0 text-warn" /><span>The WAF module is off, so no policy is in force. <a class="link" href="#/settings/modules">Open Modules</a></span></p>
  {:else if store.status.data && !store.status.data.endpoint}
    <p class="flex items-start gap-2 rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="status"><Icon name="alert" class="mt-0.5 size-4 shrink-0 text-warn" /><span>No WAF address is set, so policies are inactive. {#if canWrite}<a class="link" href="#/security/waf/endpoint">Set the endpoint</a>{:else}An owner or administrator can set it.{/if}</span></p>
  {/if}
  {#if filter}
    <div class="flex flex-wrap items-center gap-2 text-[14px]">
      <span class="text-muted">Showing route</span><span class="chip font-mono">{filter}</span>
      <button class="btn btn-sm" onclick={clearFilter}>Show all routes</button>
    </div>
  {/if}

  <DataTable label="WAF policies" {rows} columns={cols} key={(r) => r.route} text={(r) => `${r.route} ${r.tenant} ${r.hosts.join(' ')} ${r.policy?.mode ?? ''}`} searchPlaceholder="Search routes…"
    loading={store.policies.loading && !store.policies.data} error={store.policies.data ? '' : store.policies.message} onretry={() => store.policies.run()}
    empty={{ icon: 'security', title: 'No routes yet', text: 'The WAF protects HTTP routes. Add a route under Configuration, then choose its mode here.' }}>
    {#snippet cell(r, c)}
      {#if c.id === 'route'}
        <span class="mono block font-medium text-fg">{r.route}</span>
        <span class="block text-[13px] text-muted">{r.hosts.length ? r.hosts.join(', ') : 'any host'}{r.path_prefix && r.path_prefix !== '/' ? ` ${r.path_prefix}` : ''}</span>
        {#if r.upstream}<span class="mono block text-[13px] text-faint">→ {r.upstream}</span>{/if}
      {:else if c.id === 'mode'}
        <StatusBadge tone={modeTone(r.policy?.mode)} text={modeLabel(r.policy?.mode)} />
        {#if r.policy?.profile === 'wordpress'}<span class="block text-[13px] text-muted">WordPress profile</span>{/if}
        {#if r.policy?.exclusions?.length}<span class="block text-[13px] text-muted">{r.policy.exclusions.length} exclusion{r.policy.exclusions.length === 1 ? '' : 's'}</span>{/if}
      {:else if c.id === 'levels'}
        {#if r.policy}
          <span class="mono">{r.policy.paranoia ?? 1}{r.policy.detection_paranoia ? ` (detect ${r.policy.detection_paranoia})` : ''} · {r.policy.inbound_threshold ?? 5}</span>
        {:else}<span class="text-faint">—</span>{/if}
      {:else if c.id === 'effective'}
        <span class="block {r.effective && !r.effective.active ? 'text-warn' : r.policy?.mode === 'block' ? 'text-fg' : 'text-muted'}">{effectiveText(r)}</span>
        {#if r.policy?.mode === 'block' && r.effective?.active}<span class="block text-[13px] text-muted">{r.effective.fail_mode === 'closed' ? '503 while the WAF is down' : 'uninspected while the WAF is down'}</span>{/if}
      {:else}
        <div class="flex justify-end gap-2">
          {#if r.policy}<a class="btn btn-sm" href="#/security/waf/events?route={encodeURIComponent(r.route)}">Events</a>{/if}
          <button class="btn btn-sm" onclick={() => edit(r)}>{canWrite ? (r.policy ? 'Edit' : 'Protect') : 'View'}</button>
        </div>
      {/if}
    {/snippet}
  </DataTable>
  <p class="text-[13px] text-faint">Blocking routes answer 403 to requests that score at or above the threshold. Paranoia levels trade coverage against false positives; exclusions remove one rule, or one variable of it, where it is wrong.</p>
</div>

<PolicyModal bind:open {store} route={editing} {canWrite} endpointFailMode={endpointFail} />
