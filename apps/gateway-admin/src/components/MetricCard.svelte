<script lang="ts">
  import type { Snippet } from 'svelte';
  import Icon, { type IconName } from './Icon.svelte';

  // One number that matters, what it counts, and (optionally) how it moved.
  let {
    label,
    value,
    unit,
    icon,
    href,
    tone = 'neutral',
    note,
    loading = false,
    children,
  }: {
    label: string;
    /** Null while unknown: shown as a dash, never as zero. */
    value: string | number | null;
    unit?: string;
    /** A tinted tile beside the figure, coloured by `tone` (orange when neutral). */
    icon?: IconName;
    href?: string;
    tone?: 'neutral' | 'ok' | 'warn' | 'bad';
    /** One line under the value ("3 stopped", "+2 from last 7 days"). */
    note?: string;
    loading?: boolean;
    /** A small chart beside the value. */
    children?: Snippet;
  } = $props();

  // A figure in a stat strip (the strip draws the card). With an icon it gets a tinted tile;
  // without one, `tone` adds a status dot.
  const dot = { neutral: '', ok: 'bg-ok', warn: 'bg-warn', bad: 'bg-bad' };
  // The dot's meaning for screen readers (colour alone carries nothing).
  const toneWord = { ok: 'healthy', warn: 'needs attention', bad: 'failing' };
</script>

<svelte:element this={href ? 'a' : 'div'} {href} class="group flex min-w-0 items-center gap-3">
  {#if icon}<span class="icon-tile" data-tone={tone === 'neutral' ? undefined : tone} aria-hidden="true"><Icon name={icon} class="size-6" /></span>{/if}
  <div class="flex min-w-0 flex-1 items-end justify-between gap-3">
    <div class="min-w-0">
      <p class="flex items-center gap-1.5 truncate text-[12.5px] font-medium text-muted">
        {#if tone !== 'neutral' && !icon}<span class="size-1.5 shrink-0 rounded-full {dot[tone]}" aria-hidden="true"></span>{/if}{label}{#if tone !== 'neutral'}<span class="sr-only">, {toneWord[tone]}</span>{/if}
      </p>
      {#if loading}
        <div class="skeleton mt-1 h-6 w-14" role="status" aria-label="Loading {label}"></div>
      {:else}
        <p class="mt-0.5 truncate text-[20px] leading-7 font-semibold tracking-[-0.015em] tabular-nums {href ? 'group-hover:underline' : ''}">
          {value ?? '—'}{#if unit && value !== null}<span class="ml-1 text-[13px] font-normal tracking-normal text-muted">{unit}</span>{/if}
        </p>
      {/if}
      {#if note}<p class="truncate text-[12.5px] text-muted">{note}</p>{/if}
    </div>
    {#if children}<div class="hidden min-w-0 shrink sm:block">{@render children()}</div>{/if}
  </div>
</svelte:element>
