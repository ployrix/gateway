<script lang="ts">
  import PageState from '../components/PageState.svelte';
  import { router } from '../lib/router.svelte';
</script>

<!-- The AI Gateway module's pages; App hides the whole section when the module is off. -->
{#if router.sub === '' || router.sub === 'overview'}
  {#await import('./aigw/OverviewPage.svelte')}<PageState kind="loading" />{:then m}<m.default />{:catch}<PageState kind="error" message="Could not load this page. Reload to try again." />{/await}
{:else if router.sub === 'providers'}
  {#await import('./aigw/ProvidersPage.svelte')}<PageState kind="loading" />{:then m}<m.default />{:catch}<PageState kind="error" message="Could not load this page. Reload to try again." />{/await}
{:else if router.sub === 'models'}
  {#await import('./aigw/ModelsPage.svelte')}<PageState kind="loading" />{:then m}<m.default />{:catch}<PageState kind="error" message="Could not load this page. Reload to try again." />{/await}
{:else if router.sub === 'pricing'}
  {#await import('./aigw/PricingPage.svelte')}<PageState kind="loading" />{:then m}<m.default />{:catch}<PageState kind="error" message="Could not load this page. Reload to try again." />{/await}
{:else if router.sub === 'budgets'}
  {#await import('./aigw/BudgetsPage.svelte')}<PageState kind="loading" />{:then m}<m.default />{:catch}<PageState kind="error" message="Could not load this page. Reload to try again." />{/await}
{:else if router.sub === 'usage'}
  {#await import('./aigw/UsagePage.svelte')}<PageState kind="loading" />{:then m}<m.default />{:catch}<PageState kind="error" message="Could not load this page. Reload to try again." />{/await}
{:else}
  <PageState kind="notfound" message="This page does not exist." />
{/if}
