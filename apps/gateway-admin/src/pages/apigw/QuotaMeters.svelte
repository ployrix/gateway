<script lang="ts">
  import { meter, WINDOW_LABEL, type QuotaWindowUsage } from '../../lib/apiquota';

  // Live use of one quota: a compact bar per window, the count and when it starts again.
  let { windows, now, label }: { windows: QuotaWindowUsage[]; now: number; label: string } = $props();

  const rows = $derived(windows.map((w) => ({ w, m: meter(w, now) })));
  const fill = { ok: 'bg-ok', warn: 'bg-warn', bad: 'bg-bad' };
</script>

<ul class="flex flex-col gap-1.5" aria-label={label}>
  {#each rows as { w, m } (w.window)}
    <li class="grid grid-cols-[4.5rem_minmax(0,1fr)] items-center gap-x-3 gap-y-0.5 text-[13px] sm:grid-cols-[4.5rem_minmax(0,1fr)_auto]">
      <span class="text-muted">{WINDOW_LABEL[w.window]}</span>
      <div class="h-1.5 overflow-hidden rounded-full bg-sunken" role="meter" aria-label="{label}: {WINDOW_LABEL[w.window].toLowerCase()}" aria-valuemin={0} aria-valuemax={w.limit} aria-valuenow={Math.min(w.used, w.limit)} aria-valuetext="{m.text}, resets {m.resets}">
        <div class="h-full rounded-full {fill[m.tone]}" style:width="{Math.max(m.ratio > 0 ? 2 : 0, m.ratio * 100)}%"></div>
      </div>
      <span class="col-start-2 text-right tabular-nums sm:col-start-auto">
        <span class="mono {m.tone === 'bad' ? 'text-bad' : 'text-fg'}">{w.used.toLocaleString('en-US')}</span><span class="text-muted">&nbsp;/ {w.limit.toLocaleString('en-US')}</span>
        <span class="text-faint"> · resets {m.resets}</span>
      </span>
    </li>
  {/each}
</ul>
