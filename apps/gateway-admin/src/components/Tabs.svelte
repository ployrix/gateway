<script lang="ts" module>
  import type { IconName } from './Icon.svelte';

  export interface TabItem {
    id: string;
    label: string;
    href: string;
    icon?: IconName;
  }
</script>

<script lang="ts">
  import Icon from './Icon.svelte';

  // Section tabs kept in the address. The first `primary` are always shown; the rest fold
  // under "More", so a long list never scrolls sideways on a desktop.
  let { items, current, label, primary = 8, prefix = 'tab' }: { items: TabItem[]; current: string; label: string; primary?: number; prefix?: string } = $props();

  const head = $derived(items.slice(0, primary));
  const rest = $derived(items.slice(primary));
  const inRest = $derived(rest.find((t) => t.id === current));
  let open = $state(false);
  let more = $state<HTMLElement>();
</script>

<svelte:window
  onclick={(e) => {
    if (open && !more?.contains(e.target as Node)) open = false;
  }}
  onkeydown={(e) => {
    if (e.key === 'Escape') open = false;
  }}
/>

<div class="tabs">
  <div role="tablist" aria-label={label} class="tabs-scroll flex min-w-0 gap-1 overflow-x-auto">
    {#each head as t (t.id)}
      <a role="tab" class="tab" id="{prefix}-{t.id}" href={t.href} aria-selected={current === t.id} aria-controls="{prefix}-panel">{#if t.icon}<Icon name={t.icon} class={current === t.id ? 'text-accent' : ''} />{/if}{t.label}</a>
    {/each}
    {#if inRest}
      <a role="tab" class="tab" id="{prefix}-{inRest.id}" href={inRest.href} aria-selected="true" aria-controls="{prefix}-panel">{#if inRest.icon}<Icon name={inRest.icon} class="text-accent" />{/if}{inRest.label}</a>
    {/if}
  </div>
  {#if rest.length}
    <div class="relative shrink-0" bind:this={more}>
      <button type="button" class="tab" aria-haspopup="menu" aria-expanded={open} onclick={() => (open = !open)}>More<Icon name="chevron" class="size-4" /></button>
      {#if open}
        <div role="menu" tabindex="-1" aria-label="More {label}" class="menu absolute top-full right-0 mt-1">
          {#each rest as t (t.id)}
            <a role="menuitem" class="menu-item" href={t.href} aria-current={current === t.id ? 'page' : undefined} onclick={() => (open = false)}>
              {#if t.icon}<Icon name={t.icon} class="text-faint" />{/if}{t.label}{#if current === t.id}<Icon name="tick" class="ml-auto text-accent" />{/if}
            </a>
          {/each}
        </div>
      {/if}
    </div>
  {/if}
</div>
