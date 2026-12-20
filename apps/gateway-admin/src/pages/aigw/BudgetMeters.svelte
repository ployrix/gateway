<script lang="ts">
  import { budgetMeters, money, type BudgetUse } from '../../lib/aigw';

  // Live use of one budget: a compact bar per limit (spend and tokens, day and month),
  // the figures and when the window starts again. Same look as the API quota meters.
  let { use, currency, now, label }: { use: BudgetUse; currency: string; now: number; label: string } = $props();

  const rows = $derived(budgetMeters(use, currency, now));
  const fill = { ok: 'bg-ok', warn: 'bg-warn', bad: 'bg-bad' };
  const reserved = $derived(use.reserved !== '0.00' || use.reserved_tokens > 0);
</script>

<ul class="flex flex-col gap-1.5" aria-label={label}>
  {#each rows as m (m.key)}
    <li class="grid grid-cols-[6.5rem_minmax(0,1fr)] items-center gap-x-3 gap-y-0.5 text-[13px] sm:grid-cols-[6.5rem_minmax(0,1fr)_auto]">
      <span class="text-muted">{m.label}</span>
      <div class="h-1.5 overflow-hidden rounded-full bg-sunken" role="meter" aria-label="{label}: {m.label.toLowerCase()}" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(m.ratio * 100)} aria-valuetext="{m.text}, resets {m.resets}">
        <div class="h-full rounded-full {fill[m.tone]}" style:width="{Math.max(m.ratio > 0 ? 2 : 0, m.ratio * 100)}%"></div>
      </div>
      <span class="col-start-2 text-right tabular-nums sm:col-start-auto">
        <span class="mono {m.tone === 'bad' ? 'text-bad' : 'text-fg'}">{m.used}</span><span class="text-muted">&nbsp;/ {m.limit}</span>
        <span class="text-faint"> · resets {m.resets}</span>
      </span>
    </li>
  {/each}
</ul>
{#if reserved}
  <p class="mt-1 text-[13px] text-faint">Reserved by calls in flight: {money(use.reserved, currency)}, {use.reserved_tokens.toLocaleString('en-US')} tokens.</p>
{/if}
