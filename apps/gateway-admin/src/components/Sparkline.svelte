<script lang="ts">
  import { sparkPoints } from '../lib/trafficsummary';

  // A line of the latest values (oldest left), drawn in the accent; decorative beside a figure
  // that states the value in words.
  let { values, width = 96, height = 28, label }: { values: readonly number[]; width?: number; height?: number; label: string } = $props();
  const points = $derived(sparkPoints(values, width, height));
</script>

{#if points}
  <svg {width} {height} viewBox="0 0 {width} {height}" class="shrink-0 text-accent" role="img" aria-label={label}>
    <polyline points="0,{height - 1} {points} {width},{height - 1}" fill="currentColor" fill-opacity="0.08" stroke="none" />
    <polyline {points} fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" stroke-linecap="round" vector-effect="non-scaling-stroke" />
  </svg>
{/if}
