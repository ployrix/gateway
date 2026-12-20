<script lang="ts">
  import type { Snippet } from 'svelte';
  import Icon, { type IconName } from './Icon.svelte';

  // Nothing here yet: say what would appear and how to make the first one.
  let { icon = 'inbox', title, text, actions }: { icon?: IconName; title: string; text?: string; actions?: Snippet } = $props();
</script>

<div class="flex flex-col items-center px-6 py-10 text-center">
  <span class="mb-4 grid size-16 place-items-center rounded-2xl bg-sunken text-faint" aria-hidden="true"><Icon name={icon} class="size-8 stroke-[1.5]" /></span>
  <p class="text-[17px] leading-6 font-bold">{title}</p>
  {#if text}<p class="mt-1.5 max-w-md text-[14px] text-muted">{text}</p>{/if}
  {#if actions}<div class="mt-5 flex flex-wrap justify-center gap-2">{@render actions()}</div>{/if}
</div>
