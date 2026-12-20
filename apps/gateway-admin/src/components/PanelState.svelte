<script lang="ts" generics="T">
  import type { Snippet } from 'svelte';
  import type { Loader } from '../lib/loader.svelte';
  import Skeleton from './Skeleton.svelte';

  let { loader, what, children }: { loader: Loader<T>; what: string; children: Snippet<[T]> } = $props();
</script>

{#if loader.kind === 'ready' && loader.data !== null}
  {@render children(loader.data)}
{:else if loader.kind === 'loading'}
  <div class="card"><Skeleton rows={3} label="Loading {what}…" /></div>
{:else}
  <div class="card p-4" role="alert">
    <p class="text-bad">
      {loader.kind === 'denied' ? `Access denied: you cannot view ${what}.` : `Could not load ${what}: ${loader.message}`}
    </p>
    <button class="btn mt-2" onclick={() => loader.run()}>Retry</button>
  </div>
{/if}
