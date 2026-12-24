<script lang="ts">
  import { onMount } from 'svelte';
  import ComboInput from '../components/ComboInput.svelte';
  import DataTable from '../components/DataTable.svelte';
  import ErrorBanner from '../components/ErrorBanner.svelte';
  import Field from '../components/Field.svelte';
  import PageHeader from '../components/PageHeader.svelte';
  import StatusBadge, { type Tone } from '../components/StatusBadge.svelte';
  import { api, errorMessage } from '../lib/api';
  import { session } from '../lib/session.svelte';
  import { clock, emptyForm, RequestWatch, statusTone, toFilter, UNMATCHED, type SeenRequest, type WatchMode, type WatchState } from '../lib/requests';
  import type { Column } from '../lib/table';
  import { ms } from '../lib/traffic';

  // Requests as one gateway answers them. It keeps them only while this page asks.
  let view = $state.raw<WatchState>({ mode: 'connecting', requests: [], missed: 0, problem: null });
  let form = $state(emptyForm());
  let node = $state('');
  let paused = $state(false);
  let nodes = $state.raw<string[]>([]);
  let routes = $state.raw<string[]>([]);
  const filter = $derived(toFilter(form));
  const problem = $derived(typeof filter === 'string' ? filter : '');

  const watch = new RequestWatch({ ask: (q) => api.requests(q), onChange: (s) => (view = s), message: errorMessage });

  onMount(() => {
    watch.setHidden(document.hidden);
    watch.watch(node, {});
    // Only suggestions: the page works without them (a token or role may lack `read`).
    if (session.can('read')) {
      void api.nodes().then((n) => (nodes = n.nodes.map((x) => x.name))).catch(() => undefined);
      void api.config().then((c) => (routes = (c.document?.routes ?? []).map((r) => r.id))).catch(() => undefined);
    }
    return () => watch.stop();
  });

  let applied = JSON.stringify(['', {}]);
  function apply() {
    if (typeof filter === 'string') return;
    // Leaving a field without a change is no new filter.
    const now = JSON.stringify([node, filter]);
    if (now === applied) return;
    applied = now;
    watch.watch(node, filter);
  }

  function reset() {
    form = emptyForm();
    apply();
  }

  function pause() {
    paused = !paused;
    watch.setPaused(paused);
  }

  const badge: Record<WatchMode, { tone: Tone; text: string }> = {
    connecting: { tone: 'busy', text: 'connecting' },
    live: { tone: 'ok', text: 'watching' },
    paused: { tone: 'neutral', text: 'paused' },
    hidden: { tone: 'neutral', text: 'paused while hidden' },
  };

  const cols: Column<SeenRequest>[] = [
    { id: 'time', label: 'Time', class: 'whitespace-nowrap' },
    { id: 'status', label: 'Answer' },
    { id: 'request', label: 'Request' },
    { id: 'client', label: 'Client', class: 'hidden md:table-cell' },
    { id: 'ms', label: 'Took', end: true, sort: (r) => r.ms, class: 'whitespace-nowrap' },
    { id: 'route', label: 'Route', class: 'hidden sm:table-cell' },
  ];
  const methods = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'];
</script>

<svelte:document onvisibilitychange={() => watch.setHidden(document.hidden)} />

<PageHeader title="Live requests" description="Requests as the gateway answers them, with the reason of every refusal. Nothing is recorded while nobody looks; query strings, headers and bodies are never shown." />

<div class="flex flex-col gap-4">
  <form class="card p-4" onchange={apply} onsubmit={(e) => { e.preventDefault(); apply(); }} novalidate aria-label="Filter requests">
    <div class="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
      {#if nodes.length}
        <Field id="rq-node" label="Gateway">
          <select id="rq-node" class="input" bind:value={node}>
            <option value="">This gateway</option>
            {#each nodes as n (n)}<option value={n}>{n}</option>{/each}
          </select>
        </Field>
      {/if}
      <Field id="rq-host" label="Host contains">
        <input id="rq-host" class="input mono" bind:value={form.host} placeholder="shop.example.com" autocomplete="off" spellcheck="false" autocapitalize="off" />
      </Field>
      <Field id="rq-path" label="Path contains">
        <input id="rq-path" class="input mono" bind:value={form.path} placeholder="/api/" autocomplete="off" spellcheck="false" autocapitalize="off" />
      </Field>
      <Field id="rq-route" label="Route">
        <ComboInput id="rq-route" bind:value={form.route} suggestions={[UNMATCHED, ...routes]} onpick={apply} />
      </Field>
      <Field id="rq-status" label="Status">
        <ComboInput id="rq-status" bind:value={form.status} suggestions={['2xx', '3xx', '4xx', '5xx', '401', '403', '404', '429', '502', '503', '504']} mode="prefix" placeholder="5xx or 404" onpick={apply} />
      </Field>
      <Field id="rq-client" label="Client address or network">
        <input id="rq-client" class="input mono" bind:value={form.client} placeholder="203.0.113.0/24" autocomplete="off" spellcheck="false" />
      </Field>
      <Field id="rq-method" label="Method">
        <select id="rq-method" class="input" bind:value={form.method}>
          <option value="">Any</option>
          {#each methods as m (m)}<option value={m}>{m}</option>{/each}
        </select>
      </Field>
      <Field id="rq-slower" label="Slower than (ms)">
        <input id="rq-slower" class="input mono" bind:value={form.slower} inputmode="numeric" placeholder="500" autocomplete="off" />
      </Field>
    </div>
    <div class="mt-3 flex flex-wrap items-center gap-3">
      <label class="flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={form.refused} /> Only what the gateway refused or could not deliver</label>
      <button type="button" class="btn ml-auto" onclick={reset}>Clear filter</button>
      <button type="submit" class="btn btn-primary">Apply</button>
    </div>
    {#if problem}<p class="mt-2 text-sm text-bad" role="alert">{problem}</p>{/if}
  </form>

  {#if view.problem}<ErrorBanner message={view.problem} />{/if}

  <section aria-labelledby="rq-h">
    <DataTable label="Requests" rows={view.requests} columns={cols} key={(r) => String(r.seq)} pageSize={50} storageKey="requests-columns"
      empty={{ icon: 'eye', title: view.mode === 'live' ? 'Waiting for a request' : view.mode === 'connecting' ? 'Asking the gateway' : 'Paused', text: 'Only requests answered from now on appear here.' }}>
      {#snippet toolbar()}
        <h2 id="rq-h" class="sr-only">Requests</h2>
        <StatusBadge tone={badge[view.mode].tone} text={badge[view.mode].text} />
        <button type="button" class="btn" onclick={pause}>{paused ? 'Go on' : 'Pause'}</button>
        <button type="button" class="btn" onclick={() => watch.clear()} disabled={!view.requests.length}>Empty the list</button>
        {#if view.missed}<span class="text-[13px] text-muted">{view.missed.toLocaleString()} more not shown: a filter shows fewer requests completely</span>{/if}
      {/snippet}
      {#snippet cell(r, c)}
        {#if c.id === 'time'}<span class="mono tabular-nums">{clock(r.at_ms)}</span>
        {:else if c.id === 'status'}<StatusBadge tone={statusTone(r.status)} text={String(r.status)} />{#if r.reason}<p class="mt-0.5 min-w-[9rem] text-[13px] text-muted">{r.reason}</p>{/if}
        {:else if c.id === 'request'}<span class="mono inline-block min-w-[12rem] [overflow-wrap:anywhere]">{r.method} {r.host}{r.path}</span><p class="text-[13px] text-muted">{r.version}{r.tls ? ', encrypted' : ''} on {r.listener}{#if r.request_id}, id <span class="mono">{r.request_id}</span>{/if}<span class="md:hidden">, from <span class="mono">{r.client}</span></span></p>
        {:else if c.id === 'client'}<span class="mono [overflow-wrap:anywhere]">{r.client}</span>{#if r.consumer}<p class="text-[13px] text-muted">consumer {r.consumer}</p>{/if}
        {:else if c.id === 'ms'}<span class="tabular-nums">{ms(r.ms)}</span>
        {:else}
          {#if r.route}<span class="mono [overflow-wrap:anywhere]">{r.route}</span>{:else}<span class="text-muted italic">{UNMATCHED}</span>{/if}
          <p class="text-[13px] text-muted">{#if r.target}<span class="mono [overflow-wrap:anywhere]">{r.upstream} → {r.target}</span>{:else if r.upstream}<span class="mono">{r.upstream}</span>{:else}answered by the gateway{/if}{#if r.cache}, cache {r.cache}{/if}</p>
        {/if}
      {/snippet}
    </DataTable>
  </section>
</div>
