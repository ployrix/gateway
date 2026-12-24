<script lang="ts">
  import PageHeader from '../components/PageHeader.svelte';
  import Tabs, { type TabItem } from '../components/Tabs.svelte';
  import { router } from '../lib/router.svelte';
  import { session } from '../lib/session.svelte';
  import AccountPanel from './settings/AccountPanel.svelte';
  import AlertsPanel from './settings/AlertsPanel.svelte';
  import BackupsPanel from './settings/BackupsPanel.svelte';
  import EmailPanel from './settings/EmailPanel.svelte';
  import ModulesPanel from './settings/ModulesPanel.svelte';
  import SystemPanel from './settings/SystemPanel.svelte';

  const tabs = $derived<TabItem[]>([
    ...(session.can('settings') ? [{ id: 'email', label: 'Email', href: '#/settings/email' }] : []),
    ...(session.can('read') ? [{ id: 'alerts', label: 'Alerts', href: '#/settings/alerts' }] : []),
    ...(session.can('backups') ? [{ id: 'backups', label: 'Backups', href: '#/settings/backups' }] : []),
    ...(session.can('read') ? [{ id: 'modules', label: 'Modules', href: '#/settings/modules' }] : []),
    ...(session.can('settings') ? [{ id: 'system', label: 'System', href: '#/settings/system' }] : []),
    { id: 'account', label: 'My account', href: '#/settings/account' },
  ]);
  const active = $derived(tabs.find((t) => t.id === router.sub)?.id ?? tabs[0]!.id);
</script>

<PageHeader title="Settings" description="Email, alerts, backups, gateway modules, the system and your own account." />
<Tabs items={tabs} current={active} label="Settings sections" prefix="set" />

<div id="set-panel" role="tabpanel" aria-labelledby="set-{active}">
  {#if active === 'email'}<EmailPanel />
  {:else if active === 'alerts'}<AlertsPanel />
  {:else if active === 'backups'}<BackupsPanel />
  {:else if active === 'modules'}<ModulesPanel />
  {:else if active === 'system'}<SystemPanel />
  {:else}<AccountPanel />{/if}
</div>
