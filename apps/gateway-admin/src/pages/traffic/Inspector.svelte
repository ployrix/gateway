<script lang="ts">
  import ErrorBanner from '../../components/ErrorBanner.svelte';
  import Field from '../../components/Field.svelte';
  import Panel from '../../components/Panel.svelte';
  import StatusBadge from '../../components/StatusBadge.svelte';
  import { api, errorMessage, type InspectAnswer } from '../../lib/api';
  import { conditions, question } from '../../lib/inspect';
  import { LABELS, PHASES } from '../../lib/pipeline';

  // Asks the running gateway which route a request gets: the answer comes
  // from its live routers, the same lookup traffic uses. Nothing changes.
  const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'];
  let target = $state('');
  let method = $state('GET');
  let headers = $state('');
  let busy = $state(false);
  let error = $state('');
  let answer = $state<InspectAnswer | null>(null);

  const q = $derived(question(target, method, headers));
  let tried = $state(false);
  const inputError = $derived(tried && typeof q === 'string' ? q : '');

  async function inspect(e: SubmitEvent) {
    e.preventDefault();
    tried = true;
    if (typeof q === 'string') return;
    busy = true;
    error = '';
    try {
      answer = await api.inspect(q);
    } catch (err) {
      answer = null;
      error = errorMessage(err);
    } finally {
      busy = false;
    }
  }

  const shown = (v: unknown): string => (v == null ? '' : typeof v === 'string' ? v : JSON.stringify(v));
</script>

<Panel title="Route Inspector" description="Which route the running gateway gives a request. Read from its live routers; nothing is changed.">
  <form class="flex flex-col gap-3" onsubmit={inspect} novalidate>
    <div class="grid gap-3 sm:grid-cols-[7rem_1fr_auto] sm:items-end">
      <Field id="insp-method" label="Method">
        <select id="insp-method" class="input mono" bind:value={method}>
          {#each METHODS as m (m)}<option value={m}>{m}</option>{/each}
        </select>
      </Field>
      <Field id="insp-target" label="URL or host and path" error={inputError}>
        <input id="insp-target" class="input mono" bind:value={target} placeholder="https://shop.example.com/api/orders" autocomplete="off" spellcheck="false" autocapitalize="off" aria-invalid={!!inputError} aria-describedby={inputError ? 'insp-target-error' : undefined} />
      </Field>
      <button type="submit" class="btn btn-primary" disabled={busy}>{busy ? 'Inspecting…' : 'Inspect'}</button>
    </div>
    <details>
      <summary class="cursor-pointer text-sm text-muted">Request headers (for routes that match on headers)</summary>
      <div class="mt-2">
        <Field id="insp-headers" label="One per line, name: value" hint="Sent only to the gateway's inspector; never stored.">
          <textarea id="insp-headers" class="input mono h-20" bind:value={headers} spellcheck="false" autocapitalize="off"></textarea>
        </Field>
      </div>
    </details>
  </form>

  {#if error}<div class="mt-3"><ErrorBanner message={error} /></div>{/if}

  {#if answer}
    <div class="mt-4 flex flex-col gap-3" aria-live="polite">
      <p class="text-sm text-muted">
        <span class="mono">{answer.method} {answer.host}{answer.path}</span> against configuration generation {answer.generation}
      </p>
      {#each answer.listeners as l (l.listener)}
        <div class="rounded-lg border border-line p-3">
          <div class="flex flex-wrap items-center gap-2">
            <span class="font-medium">{l.listener}</span>
            <span class="chip">{l.protocol}</span>
            {#if l.protocol === 'tcp' || l.protocol === 'udp'}
              <span class="text-sm text-muted">{l.note}</span>
            {:else if l.chosen}
              <StatusBadge tone="ok" text="route {l.chosen.id}" />
            {:else if l.route}
              <StatusBadge tone="ok" text="route {l.route}" />
            {:else}
              <StatusBadge tone="warn" text="no route: 404" />
            {/if}
          </div>
          {#if l.acme_challenge}
            <p class="mt-1 text-sm text-muted">Answered by the ACME HTTP-01 responder before routing when it holds this token.</p>
          {/if}
          {#if l.chosen}
            <p class="mt-2 text-sm"><span class="mono">{l.chosen.action}</span> → <span class="mono break-words">{shown(l.chosen.target)}</span> · tenant {l.chosen.tenant}</p>
            <p class="text-[13px] text-muted">{conditions(l.chosen)}</p>
            {#if l.chosen.middlewares.length}
              <div class="mt-1 flex flex-wrap gap-1">{#each l.chosen.middlewares as m (m)}<span class="chip">{m}</span>{/each}</div>
            {/if}
            {#if l.chosen.pipeline?.length}
              <p class="mt-2 text-[13px] font-medium text-muted">Runs in this order</p>
              <ol class="mt-1 flex flex-wrap items-center gap-1 text-[13px]" aria-label="Effective execution order of {l.chosen.id}">
                {#each l.chosen.pipeline as s, i (i)}
                  <li class="inline-flex items-center gap-1">
                    {#if i > 0}<span class="text-faint" aria-hidden="true">›</span>{/if}
                    <span class="chip {s.disabled ? 'text-faint line-through' : ''}" title="{PHASES[s.phase] ?? s.phase}{s.disabled ? ' · switched off' : ''}">{LABELS[s.step] ?? s.step}</span>
                  </li>
                {/each}
              </ol>
            {/if}
            {#if l.chosen.retry || l.chosen.mirror}
              <p class="mt-1 text-[13px] text-muted">
                {#if l.chosen.retry}Retries: up to {l.chosen.retry.attempts} attempts{l.chosen.retry.statuses.length ? `, on ${l.chosen.retry.statuses.join(', ')}` : ''}{l.chosen.retry.on_timeout ? ', on slow attempts' : ''} (bodyless idempotent requests, within the route's budget).{/if}
                {#if l.chosen.mirror}Mirror: {l.chosen.mirror.percent} % copied to <span class="mono">{l.chosen.mirror.upstream}</span>.{/if}
              </p>
            {/if}
          {/if}
          {#if l.candidates?.some((c) => !c.chosen)}
            <p class="mt-2 text-[13px] font-medium text-muted">Other routes for this host on {l.listener}</p>
            <ul class="mt-1 flex flex-col gap-0.5 text-[13px]">
              {#each l.candidates.filter((c) => !c.chosen) as c (c.id)}
                <li><span class="mono">{c.id}</span> <span class="text-muted">needs {conditions(c)}</span></li>
              {/each}
            </ul>
          {/if}
        </div>
      {/each}
    </div>
  {/if}
</Panel>
