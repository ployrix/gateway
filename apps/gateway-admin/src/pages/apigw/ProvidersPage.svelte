<script lang="ts">
  import { onMount } from 'svelte';
  import Icon from '../../components/Icon.svelte';
  import PageHeader from '../../components/PageHeader.svelte';
  import Tabs, { type TabItem } from '../../components/Tabs.svelte';
  import { canEditProviders } from '../../lib/apigw';
  import { liveDeps, ProvidersStore } from '../../lib/apigw.svelte';
  import { router } from '../../lib/router.svelte';
  import { session } from '../../lib/session.svelte';
  import IntrospectionTab from './IntrospectionTab.svelte';
  import JwtProvidersTab from './JwtProvidersTab.svelte';
  import LdapTab from './LdapTab.svelte';
  import OidcClientsTab from './OidcClientsTab.svelte';

  // JWT issuers, introspection endpoints, OIDC clients and LDAP directories: one namespace of ids, one document,
  // owners only to change (they make the gateway call out and read secret files).
  const store = new ProvidersStore(liveDeps());
  onMount(() => {
    void store.loader.run();
    void store.loadStatus();
    const t = setInterval(() => void store.loadStatus(), 15_000);
    return () => clearInterval(t);
  });
  const owner = $derived(canEditProviders(session.me?.user.role));

  const tabs: TabItem[] = [
    { id: 'jwt', label: 'JWT providers', href: '#/api-gateway/providers' },
    { id: 'introspection', label: 'Token introspection', href: '#/api-gateway/providers/introspection' },
    { id: 'oidc', label: 'OIDC clients', href: '#/api-gateway/providers/oidc' },
    { id: 'ldap', label: 'LDAP directories', href: '#/api-gateway/providers/ldap' },
  ];
  const active = $derived(tabs.find((t) => t.id === router.path[2])?.id ?? 'jwt');

  function reload() {
    void store.loader.run(true);
    void store.loadStatus();
  }
</script>

<PageHeader title="Identity providers" crumbs={[{ label: 'API Gateway', href: '#/api-gateway/consumers' }]}
  description="Who vouches for the callers of your APIs: JWT issuers, OAuth token introspection endpoints, OpenID Connect clients for browser logins and LDAP directories for passwords.">
  {#snippet actions()}
    <button class="btn btn-sm" onclick={reload} disabled={store.loader.loading}><Icon name="refresh" class="size-3.5" />Reload</button>
  {/snippet}
</PageHeader>

<div class="flex flex-col gap-4">
  {#if store.conflict}
    <div class="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="alert">
      <span><strong>The configuration changed.</strong> {store.conflict}</span>
      <button class="btn btn-sm" onclick={() => (store.conflict = '')}>Dismiss</button>
    </div>
  {/if}
  {#if store.denied}
    <div class="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-bad/25 bg-bad-soft px-3 py-2.5 text-bad" role="alert">
      <span>{store.denied}</span>
      <button class="btn btn-sm" onclick={() => (store.denied = '')}>Dismiss</button>
    </div>
  {/if}
  {#if !owner}
    <p class="flex items-start gap-2 rounded-lg border border-line bg-sunken px-3 py-2.5 text-muted">
      <Icon name="lock" class="mt-0.5 size-4 shrink-0" />
      <span>Only owners can add or change identity providers: they make the gateway call endpoints, possibly on your private network, and read secret files from disk. You can see them here and use them in routes.</span>
    </p>
  {/if}
  {#if store.statusError}
    <p class="rounded-lg border border-line bg-sunken px-3 py-2.5 text-muted" role="status">Live state unavailable: {store.statusError}</p>
  {/if}

  <div>
    <Tabs items={tabs} current={active} label="Provider kinds" prefix="idp" />
    <div id="idp-panel" role="tabpanel" aria-labelledby="idp-{active}" class="pt-4">
      {#if active === 'introspection'}<IntrospectionTab {store} {owner} />
      {:else if active === 'oidc'}<OidcClientsTab {store} {owner} />
      {:else if active === 'ldap'}<LdapTab {store} {owner} />
      {:else}<JwtProvidersTab {store} {owner} />{/if}
    </div>
  </div>
</div>
