<script lang="ts">
  import PageHeader from '../components/PageHeader.svelte';
  import Tabs, { type TabItem } from '../components/Tabs.svelte';
  import { router } from '../lib/router.svelte';
  import { session } from '../lib/session.svelte';
  import AuditPanel from './security/AuditPanel.svelte';
  import PosturePanel from './security/PosturePanel.svelte';
  import SessionsPanel from './security/SessionsPanel.svelte';
  import TokensPanel from './security/TokensPanel.svelte';
  import UsersPanel from './security/UsersPanel.svelte';
  import PageState from '../components/PageState.svelte';

  const tabs = $derived<TabItem[]>([
    ...(session.can('users') && session.can('audit') ? [{ id: 'posture', label: 'Posture', href: '#/security/posture' }] : []),
    ...(session.can('users') ? [{ id: 'users', label: 'Users', href: '#/security/users' }] : []),
    { id: 'sessions', label: 'My sessions', href: '#/security/sessions' },
    { id: 'tokens', label: 'API tokens', href: '#/security/tokens' },
    ...(session.can('audit') ? [{ id: 'audit', label: 'Audit log', href: '#/security/audit' }] : []),
  ]);
  const active = $derived(tabs.find((t) => t.id === router.sub)?.id ?? tabs[0]?.id ?? 'sessions');
</script>

{#if router.sub === 'waf'}
  <!-- The WAF module's pages; App hides them while the module is off. -->
  {#if session.can('read')}
    {#await import('./Waf.svelte')}<PageState kind="loading" />{:then m}<m.default />{:catch}<PageState kind="error" message="Could not load this page. Reload to try again." />{/await}
  {:else}<PageState kind="denied" />{/if}
{:else}
<PageHeader title="Users and access" description="Who can sign in to this panel, with which role, their sessions and API tokens, and the audit log. The web application firewall is a separate module." />
<Tabs items={tabs} current={active} label="Security sections" prefix="sec" />

<div id="sec-panel" role="tabpanel" aria-labelledby="sec-{active}">
  {#if active === 'posture'}<PosturePanel />
  {:else if active === 'users'}<UsersPanel />
  {:else if active === 'sessions'}<SessionsPanel />
  {:else if active === 'tokens'}<TokensPanel />
  {:else if active === 'audit'}<AuditPanel />{/if}
</div>
{/if}
