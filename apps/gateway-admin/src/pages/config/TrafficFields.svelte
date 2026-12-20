<script lang="ts">
  // A forward route's retry policy and traffic mirror (lib/routeTraffic).
  import CheckGroup from '../../components/CheckGroup.svelte';
  import Field from '../../components/Field.svelte';
  import { MIRROR_METHODS, MIRROR_NEVER_COPIED, RETRY_METHODS, type TrafficErrors, type TrafficForm } from '../../lib/routeTraffic';

  let { f = $bindable(), errors, upstreams }: { f: TrafficForm; errors: TrafficErrors; upstreams: string[] } = $props();
</script>

<div class="flex flex-col gap-5">
  <section class="flex flex-col gap-2.5" aria-label="Retries">
    <label class="flex items-center gap-2 font-medium"><input type="checkbox" bind:checked={f.retry} /> Retry failed attempts</label>
    {#if f.retry}
      <p class="text-xs text-muted">Only requests without a body and with an idempotent method are retried, before anything reaches the client. Retries are capped per route (the budget below), so a failing upstream does not get its load multiplied. Each retry tries another target when there is one.</p>
      <div class="grid gap-3.5 sm:grid-cols-3">
        <Field id="tr-att" label="Attempts" error={errors.attempts} hint="In all, the first included."><input id="tr-att" class="input mono" inputmode="numeric" bind:value={f.attempts} placeholder="2" autocomplete="off" aria-invalid={!!errors.attempts} /></Field>
        <Field id="tr-per" label="Per attempt (s)" error={errors.perTry} hint="Wait for response headers."><input id="tr-per" class="input mono" inputmode="decimal" bind:value={f.perTry} placeholder="upstream's" autocomplete="off" aria-invalid={!!errors.perTry} /></Field>
        <Field id="tr-dl" label="Deadline (s)" error={errors.deadline} hint="All attempts together."><input id="tr-dl" class="input mono" inputmode="decimal" bind:value={f.deadline} placeholder="upstream's" autocomplete="off" aria-invalid={!!errors.deadline} /></Field>
      </div>
      <CheckGroup legend="Methods" options={[...RETRY_METHODS]} bind:selected={f.retryMethods} error={errors.retryMethods ?? ''} hint="POST and PATCH are never retried." />
      <fieldset class="m-0 flex min-w-0 flex-col gap-1.5 border-0 p-0">
        <legend class="label">Retry when</legend>
        <label class="flex items-center gap-2"><input type="checkbox" bind:checked={f.onConnect} /> The target cannot be reached or closes before answering</label>
        <label class="flex items-center gap-2"><input type="checkbox" bind:checked={f.onTimeout} /> An attempt takes longer than its own time</label>
      </fieldset>
      <Field id="tr-st" label="Retry these statuses" error={errors.statuses} hint="429 and 500-599, separated by commas. The last attempt's answer is returned as it is."><input id="tr-st" class="input mono" bind:value={f.statuses} placeholder="502, 503" autocomplete="off" aria-invalid={!!errors.statuses} /></Field>
      <div class="grid gap-3.5 sm:grid-cols-2">
        <Field id="tr-bud" label="Budget (%)" error={errors.budget} hint="Retries per 10 s, as a share of the route's requests."><input id="tr-bud" class="input mono" inputmode="numeric" bind:value={f.budget} placeholder="20" autocomplete="off" aria-invalid={!!errors.budget} /></Field>
        <Field id="tr-min" label="Always allowed per second" error={errors.minPerSecond} hint="Retries allowed whatever the share."><input id="tr-min" class="input mono" inputmode="numeric" bind:value={f.minPerSecond} placeholder="3" autocomplete="off" aria-invalid={!!errors.minPerSecond} /></Field>
      </div>
    {/if}
  </section>

  <section class="flex flex-col gap-2.5" aria-label="Mirror">
    <label class="flex items-center gap-2 font-medium"><input type="checkbox" bind:checked={f.mirror} /> Mirror a share of the traffic</label>
    {#if f.mirror}
      <p class="text-xs text-muted">A copy of sampled requests goes to a second upstream; its answers are thrown away and the client never waits for it. Copies never carry {MIRROR_NEVER_COPIED.join(', ')}, and carry X-Ployrix-Mirror: 1.</p>
      <div class="grid gap-3.5 sm:grid-cols-3">
        <Field id="tr-mup" label="Upstream" error={errors.upstream}>
          <select id="tr-mup" class="input mono" bind:value={f.upstream} aria-invalid={!!errors.upstream}>
            <option value="">Choose…</option>
            {#each upstreams as u (u)}<option value={u}>{u}</option>{/each}
          </select>
        </Field>
        <Field id="tr-pct" label="Share (%)" error={errors.percent}><input id="tr-pct" class="input mono" inputmode="numeric" bind:value={f.percent} placeholder="10" autocomplete="off" aria-invalid={!!errors.percent} /></Field>
        <Field id="tr-mto" label="Timeout (s)" error={errors.timeout} hint="Per copy."><input id="tr-mto" class="input mono" inputmode="decimal" bind:value={f.timeout} placeholder="2" autocomplete="off" aria-invalid={!!errors.timeout} /></Field>
      </div>
      <CheckGroup legend="Methods" options={[...MIRROR_METHODS]} bind:selected={f.mirrorMethods} error={errors.mirrorMethods ?? ''} />
      <div class="flex flex-col gap-1.5">
        <label class="flex items-center gap-2"><input type="checkbox" bind:checked={f.allowWrites} /> Allow writes (the mirror receives POST, PUT, PATCH, DELETE)</label>
        <label class="flex items-center gap-2"><input type="checkbox" bind:checked={f.body} /> Copy request bodies of a known size</label>
        <label class="flex items-center gap-2"><input type="checkbox" bind:checked={f.includeQuery} /> Keep the query string (it may carry tokens)</label>
      </div>
      <div class="grid gap-3.5 sm:grid-cols-2">
        {#if f.body}
          <Field id="tr-mb" label="Largest body (bytes)" error={errors.maxBody} hint="Larger bodies are not mirrored."><input id="tr-mb" class="input mono" inputmode="numeric" bind:value={f.maxBody} placeholder="65536" autocomplete="off" aria-invalid={!!errors.maxBody} /></Field>
        {/if}
        <Field id="tr-mif" label="Copies in flight" error={errors.maxInFlight} hint="More are dropped."><input id="tr-mif" class="input mono" inputmode="numeric" bind:value={f.maxInFlight} placeholder="32" autocomplete="off" aria-invalid={!!errors.maxInFlight} /></Field>
      </div>
      <Field id="tr-ex" label="Other headers not copied" error={errors.exclude} hint="Lower case, separated by commas."><input id="tr-ex" class="input mono" bind:value={f.exclude} placeholder="x-session, x-csrf-token" autocomplete="off" aria-invalid={!!errors.exclude} /></Field>
    {/if}
  </section>
</div>
