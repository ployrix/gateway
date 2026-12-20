<script lang="ts">
  import { api } from '../../lib/api';
  import { aiFailure } from '../../lib/aigw';
  import { nowSecs } from '../../lib/format';
  import BudgetMeters from './BudgetMeters.svelte';

  // The AI budget of one consumer, in its drawer under API Gateway: live use, and a link to
  // the Budgets page (filtered to this consumer) to add or change it.
  let { consumer }: { consumer: string } = $props();

  const request = $derived(api.aiBudgets(consumer));
  const href = $derived(`#/ai-gateway/budgets?consumer=${encodeURIComponent(consumer)}`);
</script>

<section aria-labelledby="cons-ai" class="flex flex-col gap-2.5">
  <div class="flex items-center justify-between gap-3">
    <h3 id="cons-ai" class="h2">AI budget</h3>
    <a class="btn btn-sm" {href}>Budgets</a>
  </div>
  {#await request}
    <p class="text-[13px] text-faint" role="status">Reading budget…</p>
  {:then report}
    {#if report.budgets.length === 0}
      <p class="text-[13px] text-muted">No AI budget: this consumer's AI calls are limited only by its quota and rate limit.</p>
    {:else}
      {#each report.budgets as b (b.id)}
        <BudgetMeters use={b} currency={report.currency ?? ''} now={report.now_unix ?? nowSecs()} label="AI budget {b.id}" />
      {/each}
    {/if}
  {:catch e}
    <p class="text-[13px] text-muted" role="status">Budget unavailable: {aiFailure(e).message}</p>
  {/await}
</section>
