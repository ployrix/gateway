<script lang="ts">
  import { onMount } from 'svelte';
  import DataTable from '../../components/DataTable.svelte';
  import ErrorBanner from '../../components/ErrorBanner.svelte';
  import Field from '../../components/Field.svelte';
  import Icon from '../../components/Icon.svelte';
  import Modal from '../../components/Modal.svelte';
  import PageHeader from '../../components/PageHeader.svelte';
  import {
    emptyPriceForm, entryErrors, formToPrice, inForce, money, problemsText, unpricedTargets, upstreamModels, utcText, validatePrice, validatePricingKey, versionsByTime,
    type ModelPricing, type PriceForm, type PriceVersion,
  } from '../../lib/aigw';
  import { AiStore, liveAiDeps } from '../../lib/aigw.svelte';
  import type { Failure } from '../../lib/apigw';
  import { confirmAction, toast } from '../../lib/dialogs.svelte';
  import { nowSecs } from '../../lib/format';
  import { session } from '../../lib/session.svelte';
  import type { Column } from '../../lib/table';
  import { hasErrors } from '../../lib/validation';
  import ChangeBanners from './ChangeBanners.svelte';

  // Prices per million tokens for each (provider, upstream model), kept as versions: a new
  // price starts at its `since` and earlier calls keep the price they were made at.
  const store = new AiStore(liveAiDeps());
  onMount(() => void store.loader.run());
  const canWrite = $derived(session.can('config_write'));
  let now = $state(nowSecs());
  const keyOf = (p: Pick<ModelPricing, 'provider' | 'model'>) => `${p.provider}\u0000${p.model}`;
  const unpriced = $derived(unpricedTargets(store.section));

  // ---- one table's history (drawer) ----
  let historyKey = $state<string | null>(null);
  const current = $derived(store.pricing.find((p) => keyOf(p) === historyKey) ?? null);
  let vf = $state<PriceForm>(emptyPriceForm());
  let vTried = $state(false);
  let vServer = $state<Record<string, string>>({});
  let vError = $state('');
  let busy = $state(false);
  const vErrors = $derived(current ? validatePrice(vf, current.versions, now) : {});
  const vShown = $derived<Record<string, string>>({ ...(vTried ? vErrors : {}), ...vServer });

  function openHistory(p: ModelPricing) {
    now = nowSecs();
    historyKey = keyOf(p);
    vf = emptyPriceForm();
    const live = inForce(p.versions, now);
    if (live) vf = { ...vf, input: live.input, output: live.output, cached_input: live.cached_input ?? '' };
    vTried = false;
    vServer = {};
    vError = '';
  }

  /** The failure of a whole-table save shown on the form that made it. */
  function failureText(failure: Failure, index: number): { fields: Record<string, string>; text: string } {
    if (failure.kind !== 'invalid') return { fields: {}, text: failure.kind === 'error' ? failure.message : '' };
    const { errors, rest } = entryErrors(failure.problems, 'pricing', index);
    const fields: Record<string, string> = {};
    const other: string[] = [];
    for (const [k, m] of Object.entries(errors)) {
      const v = /^versions\.\d+\.(since|note)$/.exec(k);
      if (v?.[1]) fields[v[1]] = m;
      else other.push(k ? `${k}: ${m}` : m);
    }
    return { fields, text: [...other, rest.length ? `The gateway refused the configuration: ${problemsText(rest)}` : ''].filter(Boolean).join(' ') };
  }

  async function addVersion(e: SubmitEvent) {
    e.preventDefault();
    if (!current) return;
    now = nowSecs();
    vTried = true;
    vServer = {};
    vError = '';
    if (hasErrors(vErrors)) return;
    busy = true;
    const v = formToPrice(vf, now);
    const index = store.pricing.findIndex((p) => keyOf(p) === historyKey);
    const r = await store.savePricing({ ...current, versions: [...current.versions, v] });
    busy = false;
    if (r.ok) {
      toast(`New price for ${current.model} from ${utcText(v.since)}, configuration version ${r.value}.`);
      vf = { ...emptyPriceForm(), input: v.input, output: v.output, cached_input: v.cached_input ?? '' };
      vTried = false;
      return;
    }
    const t = failureText(r.failure, index);
    vServer = t.fields;
    vError = t.text;
  }
  async function removeVersion(v: PriceVersion) {
    if (!current) return;
    if (current.versions.length === 1) {
      await removeTable(current);
      return;
    }
    if (!(await confirmAction({ title: `Delete the price from ${utcText(v.since)}?`, message: 'Calls at that time are then priced by the version before it (estimates already counted do not change).', confirmLabel: 'Delete version', danger: true }))) return;
    busy = true;
    const r = await store.savePricing({ ...current, versions: current.versions.filter((x) => x.since !== v.since) });
    busy = false;
    if (r.ok) toast(`Price version deleted, configuration version ${r.value}.`);
    else if (r.failure.kind === 'invalid' || r.failure.kind === 'error') toast(r.failure.message, 'error');
  }
  async function removeTable(p: ModelPricing) {
    if (!(await confirmAction({ title: `Delete all prices of ${p.provider} / ${p.model}?`, message: 'Its calls then count no cost, and a spend budget refuses them (unpriced model).', confirmLabel: 'Delete prices', danger: true }))) return;
    busy = true;
    const r = await store.removePricing(p.provider, p.model);
    busy = false;
    if (r.ok) {
      toast(`Prices of ${p.model} deleted.`);
      if (historyKey === keyOf(p)) historyKey = null;
    } else if (r.failure.kind === 'invalid' || r.failure.kind === 'error') toast(r.failure.message, 'error');
  }

  // ---- a new table ----
  let newOpen = $state(false);
  let nProvider = $state('');
  let nModel = $state('');
  let nf = $state<PriceForm>(emptyPriceForm('start'));
  let nTried = $state(false);
  let nServer = $state<Record<string, string>>({});
  let nError = $state('');
  const nErrors = $derived({ ...validatePricingKey(nProvider, nModel, store.section), ...validatePrice(nf, [], now) });
  const nShown = $derived<Record<string, string>>({ ...(nTried ? nErrors : {}), ...nServer });
  const nDirty = $derived(newOpen && (nModel !== '' || nf.input !== '' || nf.output !== ''));

  function openNew(preset?: { provider: string; model: string }) {
    now = nowSecs();
    nProvider = preset?.provider ?? store.providers[0]?.id ?? '';
    nModel = preset?.model ?? '';
    nf = emptyPriceForm('start');
    nTried = false;
    nServer = {};
    nError = '';
    newOpen = true;
  }
  async function create(e: SubmitEvent) {
    e.preventDefault();
    now = nowSecs();
    nTried = true;
    nServer = {};
    nError = '';
    if (hasErrors(nErrors)) return;
    busy = true;
    const p: ModelPricing = { provider: nProvider, model: nModel.trim(), versions: [formToPrice(nf, now)] };
    const r = await store.savePricing(p);
    busy = false;
    if (r.ok) {
      newOpen = false;
      toast(`Prices of ${p.model} saved as configuration version ${r.value}.`);
      return;
    }
    const t = failureText(r.failure, store.pricing.length);
    nServer = t.fields;
    nError = t.text;
  }

  const cols: Column<ModelPricing>[] = [
    { id: 'model', label: 'Upstream model', sort: (p) => p.model },
    { id: 'input', label: 'Input', end: true, sort: (p) => Number(inForce(p.versions, now)?.input ?? -1) },
    { id: 'output', label: 'Output', end: true, sort: (p) => Number(inForce(p.versions, now)?.output ?? -1) },
    { id: 'cached', label: 'Cached input', end: true, class: 'hidden md:table-cell', hideable: true },
    { id: 'since', label: 'In force since', class: 'hidden lg:table-cell', hideable: true },
    { id: 'actions', label: '', end: true },
  ];
</script>

<PageHeader title="Pricing" crumbs={[{ label: 'AI Gateway', href: '#/ai-gateway/overview' }]}
  description="Prices per million tokens, per provider and upstream model, in {store.currency}. Spend shown in the panel is estimated from these tables, never an invoice.">
  {#snippet actions()}
    <button class="btn btn-sm" onclick={() => store.reload()} disabled={store.loader.loading}><Icon name="refresh" class="size-3.5" />Reload</button>
    {#if canWrite}<button class="btn btn-sm btn-primary" onclick={() => openNew()} disabled={!store.providers.length} title={store.providers.length ? undefined : 'Add a provider first'}><Icon name="plus" class="size-3.5" />Add prices</button>{/if}
  {/snippet}
</PageHeader>

<div class="flex flex-col gap-4">
  <ChangeBanners {store} />
  {#if unpriced.length && store.loader.data}
    <div class="flex flex-col gap-2 rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="status">
      <p class="flex items-start gap-2"><Icon name="alert" class="mt-0.5 size-4 shrink-0 text-warn" /><span>Models route to {unpriced.length === 1 ? 'an upstream model' : `${unpriced.length} upstream models`} without a price. Their calls add nothing to the estimated spend, and a spend budget refuses them.</span></p>
      <div class="flex flex-wrap gap-1.5 pl-6">
        {#each unpriced as u (`${u.provider}/${u.model}`)}
          {#if canWrite}<button class="btn btn-sm" onclick={() => openNew(u)}><Icon name="plus" class="size-3.5" /><span class="mono">{u.provider} / {u.model}</span></button>
          {:else}<span class="chip font-mono">{u.provider} / {u.model}</span>{/if}
        {/each}
      </div>
    </div>
  {/if}

  <DataTable label="Price tables" rows={store.pricing} columns={cols} key={keyOf} text={(p) => `${p.provider} ${p.model}`} searchPlaceholder="Search prices…"
    loading={store.loader.loading && !store.loader.data} error={store.loader.data ? '' : store.loader.message} onretry={() => store.loader.run()}
    empty={{ icon: 'tag', title: 'No prices', text: 'Without prices the gateway counts tokens but no spend, and spend budgets cannot be enforced. Add the prices from your provider\'s price list.' }}>
    {#snippet cell(p, c)}
      {const v = $derived(inForce(p.versions, now))}
      {#if c.id === 'model'}
        <span class="mono block font-medium text-fg">{p.model}</span>
        <span class="block text-[13px] text-muted"><span class="mono">{p.provider}</span> · {p.versions.length} version{p.versions.length === 1 ? '' : 's'}</span>
      {:else if c.id === 'input'}{#if v}<span class="mono tabular-nums">{money(v.input)}</span>{:else}<span class="text-faint">not yet</span>{/if}
      {:else if c.id === 'output'}{#if v}<span class="mono tabular-nums">{money(v.output)}</span>{:else}<span class="text-faint">not yet</span>{/if}
      {:else if c.id === 'cached'}{#if v}<span class="mono tabular-nums">{money(v.cached_input ?? v.input)}</span>{#if !v.cached_input}<span class="block text-[12px] text-faint">= input</span>{/if}{:else}<span class="text-faint">—</span>{/if}
      {:else if c.id === 'since'}{#if v}<span class="tabular-nums">{utcText(v.since)}</span>{:else}<span class="text-faint">First version starts later</span>{/if}
      {:else}
        <div class="flex justify-end gap-2">
          <button class="btn btn-sm" onclick={() => openHistory(p)}>{canWrite ? 'History and new price' : 'History'}</button>
          {#if canWrite}<button class="btn btn-sm btn-danger" onclick={() => removeTable(p)} disabled={busy}>Delete</button>{/if}
        </div>
      {/if}
    {/snippet}
  </DataTable>
  <p class="text-[13px] text-faint">Prices are per million tokens in {store.currency}. Cached input defaults to the input price. A call is priced with the newest version that started before it.</p>
</div>

<Modal bind:open={() => historyKey !== null, (v) => { if (!v) historyKey = null; }} size="drawer" title={current ? current.model : ''} description={current ? `Prices on provider ${current.provider}, per million tokens in ${store.currency}` : undefined}>
  {#if current}
    <div class="flex flex-col gap-5">
      <section aria-labelledby="pr-hist">
        <h3 id="pr-hist" class="h2 mb-2">Version history</h3>
        <ol class="m-0 flex list-none flex-col divide-y divide-line rounded-lg border border-line p-0">
          {#each versionsByTime(current.versions) as v (v.since)}
            {const live = $derived(inForce(current.versions, now)?.since === v.since)}
            <li class="flex flex-wrap items-start gap-x-4 gap-y-1 px-3 py-2">
              <div class="min-w-[9rem] flex-1">
                <span class="block tabular-nums text-fg">{utcText(v.since)}</span>
                <span class="block text-[13px] {live ? 'text-ok' : v.since > now ? 'text-busy' : 'text-faint'}">{live ? 'In force' : v.since > now ? 'Scheduled' : 'Earlier'}</span>
              </div>
              <dl class="m-0 grid grid-cols-[auto_auto] gap-x-3 text-[13px]">
                <dt class="text-muted">Input</dt><dd class="mono m-0 text-right tabular-nums">{money(v.input)}</dd>
                <dt class="text-muted">Output</dt><dd class="mono m-0 text-right tabular-nums">{money(v.output)}</dd>
                <dt class="text-muted">Cached</dt><dd class="mono m-0 text-right tabular-nums">{money(v.cached_input ?? v.input)}</dd>
              </dl>
              {#if canWrite}<button class="btn btn-sm" onclick={() => removeVersion(v)} disabled={busy} aria-label="Delete the version from {utcText(v.since)}"><Icon name="trash" class="size-3.5" /></button>{/if}
              {#if v.note}<p class="w-full text-[13px] text-muted">{v.note}</p>{/if}
            </li>
          {/each}
        </ol>
      </section>

      {#if canWrite}
        <section aria-labelledby="pr-new">
          <h3 id="pr-new" class="h2 mb-1">New price</h3>
          <p class="mb-3 text-[13px] text-muted">Added as a version: calls before it keep their price.</p>
          <form class="flex flex-col gap-3" onsubmit={addVersion} novalidate>
            {@render priceFields(vf, vShown, 'pv')}
            <ErrorBanner message={vError} />
            <div class="flex justify-end"><button type="submit" class="btn btn-primary" disabled={busy}>{busy ? 'Saving…' : 'Add version'}</button></div>
          </form>
        </section>
      {/if}
    </div>
  {/if}
</Modal>

<Modal bind:open={newOpen} dirty={nDirty} size="md" title="Add prices" description="Prices of one upstream model on one provider. Saved as a new configuration version right away.">
  <form class="flex flex-col gap-3.5" onsubmit={create} novalidate>
    <div class="grid gap-3.5 sm:grid-cols-2">
      <Field id="pn-provider" label="Provider" error={nShown.provider ?? ''}>
        <select id="pn-provider" class="input" bind:value={nProvider} aria-invalid={!!nShown.provider}>
          {#each store.providers as p (p.id)}<option value={p.id}>{p.id}</option>{/each}
        </select>
      </Field>
      <Field id="pn-model" label="Upstream model" error={nShown.model ?? ''} hint="The provider's own name, as in a model's target.">
        <input id="pn-model" class="input mono" bind:value={nModel} list="pn-models" autocomplete="off" spellcheck="false" aria-invalid={!!nShown.model} />
        <datalist id="pn-models">{#each upstreamModels(store.section, nProvider) as u (u)}<option value={u}></option>{/each}</datalist>
      </Field>
    </div>
    {@render priceFields(nf, nShown, 'pn')}
    <ErrorBanner message={nError} />
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (newOpen = false)} disabled={busy}>Cancel</button>
      <button type="submit" class="btn btn-primary" disabled={busy}>{busy ? 'Saving…' : 'Save prices'}</button>
    </div>
  </form>
</Modal>

{#snippet priceFields(form: PriceForm, shown: Record<string, string>, p: string)}
  <fieldset class="m-0 min-w-0 border-0 p-0">
    <legend class="label">Applies from</legend>
    <div class="flex flex-wrap gap-x-4 gap-y-1">
      <label class="flex items-center gap-2"><input type="radio" name="{p}-since" value="start" checked={form.since_mode === 'start'} onchange={() => (form.since_mode = 'start')} /> The start (every call)</label>
      <label class="flex items-center gap-2"><input type="radio" name="{p}-since" value="now" checked={form.since_mode === 'now'} onchange={() => (form.since_mode = 'now')} /> Now</label>
      <label class="flex items-center gap-2"><input type="radio" name="{p}-since" value="at" checked={form.since_mode === 'at'} onchange={() => (form.since_mode = 'at')} /> A date (UTC)</label>
    </div>
    {#if form.since_mode === 'at'}
      <label class="sr-only" for="{p}-at">Start date and time, UTC</label>
      <input id="{p}-at" type="datetime-local" class="input mono mt-2 max-w-[16rem]" bind:value={form.since_at} aria-invalid={!!shown.since} />
    {/if}
    {#if shown.since}<p class="field-error">{shown.since}</p>{/if}
  </fieldset>
  <div class="grid gap-3 sm:grid-cols-3">
    <Field id="{p}-in" label="Input" error={shown.input ?? ''} hint="Per 1M prompt tokens."><input id="{p}-in" class="input mono" inputmode="decimal" bind:value={form.input} placeholder="2.50" autocomplete="off" aria-invalid={!!shown.input} /></Field>
    <Field id="{p}-out" label="Output" error={shown.output ?? ''} hint="Per 1M completion tokens."><input id="{p}-out" class="input mono" inputmode="decimal" bind:value={form.output} placeholder="10.00" autocomplete="off" aria-invalid={!!shown.output} /></Field>
    <Field id="{p}-cached" label="Cached input" error={shown.cached_input ?? ''} hint="Optional. Empty: the input price."><input id="{p}-cached" class="input mono" inputmode="decimal" bind:value={form.cached_input} placeholder="1.25" autocomplete="off" aria-invalid={!!shown.cached_input} /></Field>
  </div>
  <Field id="{p}-note" label="Note" error={shown.note ?? ''} hint="Optional: where the price comes from (price list, contract)."><input id="{p}-note" class="input" bind:value={form.note} autocomplete="off" maxlength={256} aria-invalid={!!shown.note} /></Field>
{/snippet}
