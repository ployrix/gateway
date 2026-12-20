<script lang="ts">
  import type { Bar } from '../../lib/aigw';

  // Horizontal bars, one per row, scaled to the largest. Plain SVG for the bars; names and
  // values stay HTML so they keep their size and can be read and selected.
  let { bars, metric, label }: { bars: Bar[]; metric: 'cost' | 'tokens'; label: string } = $props();

  const summary = $derived(
    bars.length
      ? `${label}: ${bars.map((b) => `${b.label} ${b.display}`).join(', ')}.`
      : `${label}: nothing yet.`,
  );
</script>

<figure class="m-0 flex flex-col gap-2">
  <ul class="m-0 flex list-none flex-col gap-1.5 p-0" aria-label={summary}>
    {#each bars as b (b.key)}
      <li class="grid grid-cols-[minmax(0,9rem)_minmax(0,1fr)_auto] items-center gap-3 text-[13px] sm:grid-cols-[minmax(0,14rem)_minmax(0,1fr)_auto]">
        <span class="mono truncate text-fg" title={b.label}>{b.label}</span>
        <svg viewBox="0 0 100 8" preserveAspectRatio="none" class="h-2 w-full" aria-hidden="true">
          <rect x="0" y="0" width="100" height="8" rx="1" fill="var(--p-sunken)" />
          {#if b.ratio > 0}<rect x="0" y="0" width={Math.max(1, b.ratio * 100)} height="8" rx="1" fill={metric === 'cost' ? 'var(--p-fg)' : 'var(--p-line-strong)'} />{/if}
        </svg>
        <span class="mono text-right tabular-nums text-muted">{b.display}</span>
      </li>
    {/each}
  </ul>
  {#if metric === 'tokens' && bars.length}
    <figcaption class="text-[13px] text-muted">No call has a price yet, so the bars show tokens. Add prices under Pricing to see estimated spend.</figcaption>
  {/if}
</figure>
