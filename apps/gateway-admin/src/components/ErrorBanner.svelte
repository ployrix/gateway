<script lang="ts">
  import Icon from './Icon.svelte';

  let { message, requestId = null }: { message: string; requestId?: string | null } = $props();
</script>

{#if message}
  <div class="flex items-start gap-2 rounded-lg border border-bad/25 bg-bad-soft px-3 py-2.5 text-sm text-bad" role="alert">
    <Icon name="alert" class="mt-0.5 size-4" />
    <div class="min-w-0">
      <span class="sr-only">Error:</span>
      <span class="font-medium break-words">{message}</span>
      {#if requestId}<span class="mono mt-0.5 block opacity-80">request {requestId}</span>{/if}
    </div>
  </div>
{/if}
