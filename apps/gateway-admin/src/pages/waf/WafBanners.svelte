<script lang="ts">
  import Icon from '../../components/Icon.svelte';
  import type { WafStore } from '../../lib/waf.svelte';

  // The outcome of a change that is not the form's problem: someone else applied a version
  // meanwhile (the page was reloaded), or the account may not make it.
  let { store }: { store: WafStore } = $props();
</script>

{#if store.conflict}
  <div class="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="alert">
    <span class="flex items-start gap-2"><Icon name="alert" class="mt-0.5 size-4 shrink-0 text-warn" /><span><strong>The configuration changed.</strong> {store.conflict}</span></span>
    <button class="btn btn-sm" onclick={() => (store.conflict = '')}>Dismiss</button>
  </div>
{/if}
{#if store.denied}
  <div class="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-bad/25 bg-bad-soft px-3 py-2.5 text-bad" role="alert">
    <span>{store.denied}</span>
    <button class="btn btn-sm" onclick={() => (store.denied = '')}>Dismiss</button>
  </div>
{/if}
