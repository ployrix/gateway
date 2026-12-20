<script lang="ts">
  import PageState from '../components/PageState.svelte';
  import { router } from '../lib/router.svelte';
</script>

<!-- The API Gateway module's pages; App hides the whole section when the module is off. -->
{#if router.sub === 'analytics'}
  {#await import('./apigw/AnalyticsPage.svelte')}<PageState kind="loading" />{:then m}<m.default />{:catch}<PageState kind="error" message="Could not load this page. Reload to try again." />{/await}
{:else if router.sub === 'providers'}
  {#await import('./apigw/ProvidersPage.svelte')}<PageState kind="loading" />{:then m}<m.default />{:catch}<PageState kind="error" message="Could not load this page. Reload to try again." />{/await}
{:else if router.sub === '' || router.sub === 'consumers'}
  {#await import('./apigw/ConsumersPage.svelte')}<PageState kind="loading" />{:then m}<m.default />{:catch}<PageState kind="error" message="Could not load this page. Reload to try again." />{/await}
{:else}
  <PageState kind="notfound" message="This page does not exist." />
{/if}
