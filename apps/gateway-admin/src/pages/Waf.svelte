<script lang="ts">
  import { onMount } from 'svelte';
  import PageState from '../components/PageState.svelte';
  import { router } from '../lib/router.svelte';
  import { session } from '../lib/session.svelte';
  import { liveWafDeps, WafStore } from '../lib/waf.svelte';
  import EndpointPage from './waf/EndpointPage.svelte';
  import EventsPage from './waf/EventsPage.svelte';
  import OverviewPage from './waf/OverviewPage.svelte';
  import PoliciesPage from './waf/PoliciesPage.svelte';

  // The WAF module's pages (`#/security/waf/...`); App hides them while the module is off.
  // One store serves all four pages, so the status and policies load once.
  const store = new WafStore(liveWafDeps());
  onMount(() => {
    void store.reload(false);
    const t = setInterval(() => void store.reload(), 15_000);
    return () => clearInterval(t);
  });
  const leaf = $derived(router.leaf);
</script>

{#if leaf === '' || leaf === 'overview'}<OverviewPage {store} />
{:else if leaf === 'policies'}<PoliciesPage {store} />
{:else if leaf === 'events'}<EventsPage {store} />
{:else if leaf === 'endpoint'}
  {#if session.can('settings')}<EndpointPage {store} />{:else}<PageState kind="denied" message="The WAF endpoint is changed by owners and administrators." />{/if}
{:else}<PageState kind="notfound" message="This page does not exist." />{/if}
