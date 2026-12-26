<script lang="ts">
  import { onMount } from 'svelte';
  import DialogHost from './components/DialogHost.svelte';
  import Layout from './components/Layout.svelte';
  import PageState from './components/PageState.svelte';
  import PasswordPrompt from './components/PasswordPrompt.svelte';
  import { keepFocus } from './lib/keepfocus';
  import { modules } from './lib/modules.svelte';
  import { router } from './lib/router.svelte';
  import { session } from './lib/session.svelte';
  import Auth from './pages/Auth.svelte';
  import Overview from './pages/Overview.svelte';

  onMount(() => void session.load());
  onMount(() => keepFocus(document));
  const page = $derived(router.page);
  // The module list drives navigation: read once per signed-in session.
  $effect(() => {
    if (session.phase === 'app') void modules.ensure();
    else modules.reset();
  });
  // What this build lacks is known from sign-in, before the module list loads.
  $effect(() => {
    modules.missing = session.me?.not_in_build ?? [];
  });
  const blocked = $derived(session.phase === 'app' ? modules.blocking(router.path) : null);
</script>

{#if session.phase === 'loading'}
  <div class="grid min-h-dvh place-items-center"><PageState kind="loading" /></div>
{:else if session.phase !== 'app'}
  <Auth />
{:else}
  <Layout>
    {#if blocked}
      <h1 class="sr-only">{blocked.module.title}</h1>
      <PageState kind="empty" title="{blocked.module.title} is {blocked.module.state === 'planned' ? 'not available yet' : blocked.module.state === 'not_compiled' ? 'not in this build' : 'disabled'}"
        message={blocked.module.state === 'planned' ? 'This section belongs to a module planned for a later version.' : blocked.module.state === 'not_compiled' ? 'This gateway was built without the module, so this section has nothing to show.' : 'This section belongs to a module that is switched off. Enable the module to use it again.'}>
        <a class="btn mt-3" href="#/settings/modules">Open Modules</a>
      </PageState>
    {:else if page === 'overview' && session.can('read')}<Overview />
    {:else if page === 'doctor' && session.can('read')}
      {#await import('./pages/Doctor.svelte')}<PageState kind="loading" />{:then m}<m.default />{:catch}<PageState kind="error" message="Could not load this page. Reload to try again." />{/await}
    {:else if page === 'traffic' && session.can('read')}
      {#await import('./pages/Traffic.svelte')}<PageState kind="loading" />{:then m}<m.default />{:catch}<PageState kind="error" message="Could not load this page. Reload to try again." />{/await}
    {:else if page === 'requests' && session.can('requests')}
      {#await import('./pages/Requests.svelte')}<PageState kind="loading" />{:then m}<m.default />{:catch}<PageState kind="error" message="Could not load this page. Reload to try again." />{/await}
    {:else if page === 'cache' && session.can('read')}
      {#await import('./pages/Cache.svelte')}<PageState kind="loading" />{:then m}<m.default />{:catch}<PageState kind="error" message="Could not load this page. Reload to try again." />{/await}
    {:else if page === 'containers' && session.can('read')}
      {#await import('./pages/Containers.svelte')}<PageState kind="loading" />{:then m}<m.default />{:catch}<PageState kind="error" message="Could not load this page. Reload to try again." />{/await}
    {:else if page === 'sites' && session.can('read')}
      {#await import('./pages/Sites.svelte')}<PageState kind="loading" />{:then m}<m.default />{:catch}<PageState kind="error" message="Could not load this page. Reload to try again." />{/await}
    {:else if page === 'config' && session.can('read')}
      {#await import('./pages/Config.svelte')}<PageState kind="loading" />{:then m}<m.default />{:catch}<PageState kind="error" message="Could not load this page. Reload to try again." />{/await}
    {:else if page === 'api-gateway' && session.can('read')}
      {#await import('./pages/ApiGateway.svelte')}<PageState kind="loading" />{:then m}<m.default />{:catch}<PageState kind="error" message="Could not load this page. Reload to try again." />{/await}
    {:else if page === 'ai-gateway' && session.can('read')}
      {#await import('./pages/AiGateway.svelte')}<PageState kind="loading" />{:then m}<m.default />{:catch}<PageState kind="error" message="Could not load this page. Reload to try again." />{/await}
    {:else if page === 'security'}
      {#await import('./pages/Security.svelte')}<PageState kind="loading" />{:then m}<m.default />{:catch}<PageState kind="error" message="Could not load this page. Reload to try again." />{/await}
    {:else if page === 'settings'}
      {#await import('./pages/Settings.svelte')}<PageState kind="loading" />{:then m}<m.default />{:catch}<PageState kind="error" message="Could not load this page. Reload to try again." />{/await}
    {:else if page === 'overview' || page === 'doctor' || page === 'traffic' || page === 'requests' || page === 'cache' || page === 'config' || page === 'api-gateway' || page === 'ai-gateway'}<PageState kind="denied" />
    {:else}<PageState kind="notfound" message="This page does not exist." />{/if}
  </Layout>
{/if}
<PasswordPrompt />
<DialogHost />
