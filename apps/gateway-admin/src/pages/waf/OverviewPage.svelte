<script lang="ts">
  import EmptyState from '../../components/EmptyState.svelte';
  import Icon from '../../components/Icon.svelte';
  import MetricCard from '../../components/MetricCard.svelte';
  import PageHeader from '../../components/PageHeader.svelte';
  import PageState from '../../components/PageState.svelte';
  import Panel from '../../components/Panel.svelte';
  import StatusBadge from '../../components/StatusBadge.svelte';
  import { toast } from '../../lib/dialogs.svelte';
  import { dateTime, relative } from '../../lib/format';
  import { session } from '../../lib/session.svelte';
  import { healthInfo, skippedTotal, syncInfo } from '../../lib/waf';
  import type { WafStore } from '../../lib/waf.svelte';
  import WafBanners from './WafBanners.svelte';

  let { store }: { store: WafStore } = $props();
  const s = $derived(store.status.data);
  const canSettings = $derived(session.can('settings'));
  const sync = $derived(s ? syncInfo(s.sync.state) : null);
  const health = $derived(s ? healthInfo(s.health) : null);
  const skipped = $derived(s ? Object.entries(s.sync.skipped_rules ?? {}) : []);

  async function resync() {
    const r = await store.resync();
    if (r.ok) toast(r.value.state === 'in_sync' ? 'The WAF runs the current configuration.' : `Re-synced; the WAF is now: ${syncInfo(r.value.state).label}.`, r.value.state === 'in_sync' ? 'success' : 'info');
  }
</script>

<PageHeader title="Firewall status" crumbs={[{ label: 'Web application firewall', href: '#/security/waf/overview' }]}
  description="OWASP CRS through Ployrix's Coraza engine, as an optional hop in front of the routes you choose. The gateway itself inspects nothing; the WAF is its own container.">
  {#snippet actions()}
    <button class="btn btn-sm" onclick={() => void store.reload(false)} disabled={store.status.loading}><Icon name="refresh" class="size-3.5" />Reload</button>
    {#if canSettings}
      <button class="btn btn-sm btn-primary" onclick={resync} disabled={store.syncing || s?.managed === false}
        title={s?.managed === false ? 'This panel does not manage a WAF' : 'Load the running configuration into the WAF again'}>
        <Icon name="refresh" class="size-3.5" />{store.syncing ? 'Re-syncing…' : 'Re-sync'}
      </button>
    {/if}
  {/snippet}
</PageHeader>

{#if store.status.kind === 'loading'}
  <PageState kind="loading" />
{:else if !s}
  <PageState kind={store.status.kind === 'denied' || store.status.kind === 'notfound' ? store.status.kind : 'error'} message={store.status.message} onretry={() => void store.reload(false)} />
{:else}
  <div class="flex flex-col gap-4">
    <WafBanners {store} />
    {#if store.status.error}
      <p class="rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="alert">Could not refresh: {store.status.message}. Showing the last figures.</p>
    {/if}

    {#if !s.module_enabled}
      <div class="card">
        <div class="flex flex-col items-center px-6 py-8 text-center">
          <Icon name="security" class="mb-2 size-5 text-faint" />
          <p class="font-medium">The WAF module is off</p>
          <p class="mt-1 max-w-md text-muted">While it is off, policies stay in the configuration but no request goes through the WAF. Switch the module on under Settings, Modules, then give the WAF an address and choose a mode per route.</p>
          <div class="mt-4 flex flex-wrap justify-center gap-2"><a class="btn btn-sm btn-primary" href="#/settings/modules">Open Modules</a></div>
        </div>
      </div>
    {/if}

    <section class="statbar grid-cols-2 lg:grid-cols-4" aria-label="Protected routes">
      <MetricCard label="Blocking" value={s.routes.block} note="403 on a match" href="#/security/waf/policies" tone={s.routes.block ? 'ok' : 'neutral'} />
      <MetricCard label="Detecting" value={s.routes.detect} note="log only" href="#/security/waf/policies" />
      <MetricCard label="Off" value={s.routes.off} note="not inspected" href="#/security/waf/policies" />
      <MetricCard label="Loaded into the WAF" value={s.sync.state === 'not_managed' || !s.sync.loaded_at ? null : s.sync.sites} note={s.sync.state === 'not_managed' ? 'not managed by this panel' : s.sync.loaded_at ? 'routes in the WAF' : 'nothing loaded since the panel started'} />
    </section>

    {#if s.sync.state === 'refused' || s.sync.state === 'unreachable'}
      <div class="flex items-start gap-2 rounded-lg border border-bad/25 bg-bad-soft px-3 py-2.5 text-bad" role="alert">
        <Icon name="alert" class="mt-0.5 size-4 shrink-0" />
        <span><strong>{sync?.label}.</strong> {sync?.text}</span>
      </div>
    {/if}

    <div class="grid gap-4 xl:grid-cols-2">
      <Panel title="Synchronisation" description="Whether the WAF runs the configuration rendered from your policies.">
        <div class="flex flex-col gap-3">
          {#if sync}<div><StatusBadge tone={sync.tone} text={sync.label} /><p class="mt-1.5 text-muted">{sync.text}</p></div>{/if}
          <dl class="facts">
            <dt>Last load</dt>
            <dd>{s.sync.loaded_at ? `${relative(s.sync.loaded_at)} (${dateTime(s.sync.loaded_at)})` : 'Never'}</dd>
            <dt>Routes loaded</dt>
            <dd class="mono">{s.sync.loaded_at ? s.sync.sites : '—'}</dd>
            <dt>Configuration</dt>
            <dd class="mono">{s.version === null ? 'none yet' : `version ${s.version}`}</dd>
          </dl>
          {#if s.sync.last_error}
            <div>
              <p class="label">Last error</p>
              <p class="mono rounded-md border border-bad/25 bg-bad-soft px-2.5 py-2 break-words text-bad">{s.sync.last_error}</p>
            </div>
          {/if}
          {#if s.sync.log_error}
            <div>
              <p class="label">WAF log</p>
              <p class="mono rounded-md border border-warn/30 bg-warn-soft px-2.5 py-2 break-words">{s.sync.log_error}</p>
              <p class="field-hint">Events may be missing from the Events page until the log can be read again.</p>
            </div>
          {/if}
          {#if store.syncError}<p class="rounded-md border border-bad/25 bg-bad-soft px-2.5 py-2 text-bad" role="alert">Re-sync failed: {store.syncError}</p>{/if}
          {#if !canSettings}<p class="text-xs text-muted">Re-sync is for owners and administrators.</p>{/if}
        </div>
      </Panel>

      <Panel title="Engine and hop" description="What runs, and how the gateway sees it.">
        <dl class="facts">
          <dt>Engine image</dt>
          <dd class="mono break-all">{s.engine.image}</dd>
          <dt>OWASP CRS</dt>
          <dd class="mono">{s.engine.crs_version}</dd>
          <dt>Health</dt>
          <dd>{#if health}<StatusBadge tone={health.tone} text={health.text} />{#if health.detail}<span class="ml-2 text-muted">{health.detail}</span>{/if}{/if}</dd>
          <dt>Address</dt>
          <dd>{#if s.endpoint}<span class="mono">{s.endpoint.address}</span>{:else}<span class="text-muted">Not set.</span> {#if canSettings}<a class="link" href="#/security/waf/endpoint">Set the endpoint</a>{/if}{/if}</dd>
          <dt>Default when down</dt>
          <dd>{s.endpoint?.fail_mode === 'open' ? 'Fail open' : 'Fail closed'}</dd>
          <dt>Managed by</dt>
          <dd>{s.managed ? 'This panel (it loads the WAF)' : 'Someone else (no WAF admin socket here)'}</dd>
        </dl>
        <p class="mt-3 text-xs text-muted">
          {s.endpoint?.fail_mode === 'open'
            ? 'While the WAF is down, blocking routes send requests straight to the application, uninspected.'
            : 'While the WAF is down, blocking routes answer 503: nothing reaches the application uninspected.'}
          A route can override this in its policy; detect-mode routes always fail open.
        </p>
      </Panel>
    </div>

    {#if skipped.length}
      <div class="flex items-start gap-2 rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="status">
        <Icon name="alert" class="mt-0.5 size-4 shrink-0 text-warn" />
        <span>{skippedTotal(s.sync)} exclusion{skippedTotal(s.sync) === 1 ? '' : 's'} left out because the rule is not in OWASP CRS {s.engine.crs_version}:
          {#each skipped as [route, ids], i (route)}{i ? '; ' : ' '}<a class="link mono" href="#/security/waf/policies?route={encodeURIComponent(route)}">{route}</a> <span class="mono">({ids.join(', ')})</span>{/each}.
          Remove them from the policy to clear this.</span>
      </div>
    {/if}

    {#if s.module_enabled && s.routes.block + s.routes.detect + s.routes.off === 0}
      <div class="card">
        <EmptyState icon="inbox" title="No route uses the WAF yet" text="Start a route in detect mode to see what would be blocked, then switch it to block once the events look clean.">
          {#snippet actions()}<a class="btn btn-primary" href="#/security/waf/policies">Choose routes</a>{/snippet}
        </EmptyState>
      </div>
    {/if}
  </div>
{/if}
