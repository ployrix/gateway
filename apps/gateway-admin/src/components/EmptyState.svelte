<script lang="ts">
  import type { Snippet } from 'svelte';
  import Icon, { type IconName } from './Icon.svelte';

  // Nothing here yet: say what would appear and how to make the first one.
  let { icon = 'inbox', title, text, actions }: { icon?: IconName; title: string; text?: string; actions?: Snippet } = $props();
</script>

<div class="flex flex-col items-center px-6 py-8 text-center">
  <span class="mb-3 grid size-9 place-items-center rounded-md border border-line bg-sunken text-faint-ink" aria-hidden="true"><Icon name={icon} class="size-[18px]" /></span>
  <p class="text-[14px] leading-6 font-semibold">{title}</p>
  {#if text}<p class="mt-0.5 max-w-md text-[13.5px] text-muted">{text}</p>{/if}
  {#if actions}<div class="mt-4 flex flex-wrap justify-center gap-2">{@render actions()}</div>{/if}
</div>
