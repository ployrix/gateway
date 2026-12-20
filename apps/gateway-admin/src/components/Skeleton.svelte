<script lang="ts">
  // Placeholder rows while a list or panel loads; announced once, politely.
  let { rows = 4, label = 'Loading…', class: cls = '' }: { rows?: number; label?: string; class?: string } = $props();
  const widths = ['w-2/3', 'w-1/2', 'w-3/4', 'w-2/5', 'w-3/5', 'w-1/3'];
</script>

<div class="flex flex-col gap-4 p-5 {cls}" role="status" aria-label={label}>
  {#each { length: rows } as _, i (i)}
    <div class="flex items-center gap-3">
      <div class="skeleton size-8 shrink-0 rounded-lg"></div>
      <div class="flex min-w-0 flex-1 flex-col gap-2">
        <div class="skeleton h-3 {widths[i % widths.length]}"></div>
        <div class="skeleton h-2.5 {widths[(i + 3) % widths.length]} opacity-70"></div>
      </div>
    </div>
  {/each}
</div>
