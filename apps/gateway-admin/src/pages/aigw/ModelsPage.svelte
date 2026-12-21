<script lang="ts">
  import { onMount } from 'svelte';
  import DataTable from '../../components/DataTable.svelte';
  import ErrorBanner from '../../components/ErrorBanner.svelte';
  import Field from '../../components/Field.svelte';
  import Icon from '../../components/Icon.svelte';
  import Modal from '../../components/Modal.svelte';
  import PageHeader from '../../components/PageHeader.svelte';
  import {
    CAPABILITIES, entryErrors, fallbackChoices, formToModel, MAX_FALLBACKS, MAX_TARGETS, modelToForm, modelUses, move, problemsText, upstreamModels, validateModel, weightShares,
    type AiModel, type Capability, type ModelForm,
  } from '../../lib/aigw';
  import { AiStore, liveAiDeps } from '../../lib/aigw.svelte';
  import { confirmAction, toast } from '../../lib/dialogs.svelte';
  import { isObject, list } from '../../lib/gwconfig';
  import { Loader } from '../../lib/loader.svelte';
  import { session } from '../../lib/session.svelte';
  import type { Column } from '../../lib/table';
  import { hasErrors } from '../../lib/validation';
  import ChangeBanners from './ChangeBanners.svelte';

  // Models are the names clients send as `model`: where each runs (weighted targets), what it
  // can do, and which other models are tried, in order, when none of its targets answers.
  const deps = liveAiDeps();
  const store = new AiStore(deps);
  // Routes of the document, to tell what uses a model before it is removed.
  const doc = new Loader(() => deps.config());
  onMount(() => {
    void store.loader.run();
    void doc.run();
  });
  const canWrite = $derived(session.can('config_write'));
  const routes = $derived(isObject(doc.data?.document) ? list(doc.data.document, 'routes') : []);

  let open = $state(false);
  let editing = $state<AiModel | null>(null);
  let f = $state<ModelForm>(modelToForm(null));
  let opened = $state('');
  let tried = $state(false);
  let server = $state<Record<string, string>>({});
  let formError = $state('');
  let busy = $state(false);
  let addFallback = $state('');
  const errors = $derived(validateModel(f, store.section, editing?.name ?? null));
  const shown = $derived<Record<string, string>>({ ...(tried ? errors : {}), ...server });
  const err = (k: string) => shown[k] ?? '';
  const dirty = $derived(open && JSON.stringify(f) !== opened);
  const choices = $derived(fallbackChoices(store.section, f.name.trim(), f.tenant).filter((n) => !f.fallbacks.includes(n)));
  const shares = $derived(weightShares(f.targets.map((t) => ({ provider: t.provider, model: t.model, weight: /^\d+$/.test(t.weight.trim()) ? Number(t.weight) : 1 }))));

  function edit(m: AiModel | null) {
    editing = m;
    f = modelToForm(m);
    if (!m && store.providers.length === 1) f.targets = [{ provider: store.providers[0]?.id ?? '', model: '', weight: '' }];
    opened = JSON.stringify(f);
    tried = false;
    server = {};
    formError = '';
    addFallback = '';
    open = true;
  }
  function toggleCap(c: Capability, on: boolean) {
    f.capabilities = on ? [...f.capabilities.filter((x) => x !== c), c] : f.capabilities.filter((x) => x !== c);
  }
  async function save(e: SubmitEvent) {
    e.preventDefault();
    tried = true;
    server = {};
    formError = '';
    if (hasErrors(errors)) return;
    busy = true;
    const m = formToModel(f);
    const index = editing ? store.models.findIndex((x) => x.name === editing?.name) : store.models.length;
    const r = await store.saveModel(m);
    busy = false;
    if (r.ok) {
      open = false;
      toast(`Model ${m.name} saved as configuration version ${r.value}.`);
      return;
    }
    if (r.failure.kind === 'invalid') {
      const { errors: fe, rest } = entryErrors(r.failure.problems, 'models', index);
      server = fe;
      formError = [fe[''] ?? '', rest.length ? `The gateway refused the configuration: ${problemsText(rest)}` : ''].filter(Boolean).join(' ');
    } else if (r.failure.kind === 'error') formError = r.failure.message;
    else open = false;
  }
  async function remove(m: AiModel) {
    const uses = modelUses(store.section, routes, m.name);
    if (uses.models.length || uses.routes.length) {
      await confirmAction({
        title: `Model ${m.name} is in use`,
        message: [uses.models.length ? `Models ${uses.models.join(', ')} fall back to it.` : '', uses.routes.length ? `Routes ${uses.routes.join(', ')} list it (Configuration → Routes).` : ''].filter(Boolean).join(' ') + ' Remove those references first.',
        confirmLabel: 'OK',
      });
      return;
    }
    if (!(await confirmAction({ title: `Remove model ${m.name}?`, message: 'Clients calling this name get an error. Usage already counted stays.', confirmLabel: 'Remove model', danger: true }))) return;
    busy = true;
    const r = await store.removeModel(m.name);
    busy = false;
    if (r.ok) toast(`Model ${m.name} removed.`);
    else if (r.failure.kind === 'invalid' || r.failure.kind === 'error') toast(r.failure.message, 'error');
  }

  const capLabel = (c: string) => CAPABILITIES.find((x) => x.id === c)?.label ?? c;
  const cols: Column<AiModel>[] = [
    { id: 'name', label: 'Model', sort: (m) => m.name },
    { id: 'targets', label: 'Targets' },
    { id: 'caps', label: 'Capabilities', class: 'hidden lg:table-cell', hideable: true },
    { id: 'fallbacks', label: 'Fallbacks', class: 'hidden md:table-cell', hideable: true },
    { id: 'tenant', label: 'Tenant', sort: (m) => m.tenant ?? '', class: 'hidden xl:table-cell', hideable: true },
    { id: 'actions', label: '', end: true },
  ];
</script>

<PageHeader title="Models" crumbs={[{ label: 'AI Gateway', href: '#/ai-gateway/overview' }]}
  description="The names clients send as model, where each one runs, what it can do and what is tried when it cannot answer.">
  {#snippet actions()}
    <button class="btn btn-sm" onclick={() => store.reload()} disabled={store.loader.loading}><Icon name="refresh" class="size-3.5" />Reload</button>
    {#if canWrite}<button class="btn btn-sm btn-primary" onclick={() => edit(null)} disabled={!store.providers.length} title={store.providers.length ? undefined : 'Add a provider first'}><Icon name="plus" class="size-3.5" />Add model</button>{/if}
  {/snippet}
</PageHeader>

<div class="flex flex-col gap-4">
  <ChangeBanners {store} />
  {#if store.loader.data && !store.providers.length}
    <p class="flex items-start gap-2 rounded-lg border border-line bg-sunken px-3 py-2.5 text-muted"><Icon name="info" class="mt-0.5 size-4 shrink-0" /><span>A model runs on a provider. <a class="link" href="#/ai-gateway/providers">Add a provider</a> first.</span></p>
  {/if}
  <DataTable label="AI models" rows={store.models} columns={cols} key={(m) => m.name} text={(m) => `${m.name} ${m.tenant ?? ''} ${m.targets.map((t) => `${t.provider} ${t.model}`).join(' ')}`} searchPlaceholder="Search models…"
    loading={store.loader.loading && !store.loader.data} error={store.loader.data ? '' : store.loader.message} onretry={() => store.loader.run()}
    empty={{ icon: 'boxes', title: 'No models', text: canWrite ? 'Add a model: the name clients call, and the provider and upstream model that serve it.' : 'Someone with the configuration permission adds models.' }}>
    {#snippet cell(m, c)}
      {#if c.id === 'name'}
        <span class="mono block font-medium text-fg">{m.name}</span>
        <span class="block text-[13px] text-muted">max {(m.max_output_tokens ?? 4096).toLocaleString('en-US')} output tokens</span>
      {:else if c.id === 'targets'}
        {const sh = $derived(weightShares(m.targets))}
        <ul class="flex flex-col gap-0.5 text-[13px]">
          {#each m.targets as t, j (j)}
            <li><span class="mono text-fg">{t.provider}</span><span class="text-faint"> / </span><span class="mono">{t.model}</span>{#if m.targets.length > 1}<span class="text-muted tabular-nums"> · {Math.round((sh[j] ?? 0) * 100)}%</span>{/if}</li>
          {/each}
        </ul>
      {:else if c.id === 'caps'}
        {#each m.capabilities as cap (cap)}<span class="chip mr-1">{capLabel(cap)}</span>{/each}
      {:else if c.id === 'fallbacks'}
        {#if m.fallbacks?.length}<span class="mono text-[13px]">{m.fallbacks.join(' → ')}</span>{:else}<span class="text-faint">None</span>{/if}
      {:else if c.id === 'tenant'}
        {#if m.tenant}<span class="mono">{m.tenant}</span>{:else}<span class="text-faint">Any</span>{/if}
      {:else}
        <div class="flex justify-end gap-2">
          <button class="btn btn-sm" onclick={() => edit(m)}>{canWrite ? 'Edit' : 'View'}</button>
          {#if canWrite}<button class="btn btn-sm btn-danger" onclick={() => remove(m)} disabled={busy}>Remove</button>{/if}
        </div>
      {/if}
    {/snippet}
  </DataTable>
</div>

<Modal bind:open dirty={canWrite && dirty} size="lg" title={editing ? `${canWrite ? 'Edit' : 'Model'} ${editing.name}` : 'Add model'}
  description={canWrite ? 'Saved as a new configuration version right away.' : 'Read-only: changing models needs the configuration permission.'}>
  <form class="flex flex-col gap-3.5" onsubmit={save} novalidate>
    <fieldset class="m-0 flex min-w-0 flex-col gap-3.5 border-0 p-0" disabled={!canWrite}>
      <div class="grid gap-3.5 sm:grid-cols-2">
        <Field id="am-name" label="Name" error={err('name')} hint={editing ? 'Fixed: clients, routes and fallbacks use this name.' : 'What clients send as model, e.g. smart or gpt-4o.'}>
          <input id="am-name" class="input mono" bind:value={f.name} readonly={editing !== null} autocomplete="off" spellcheck="false" aria-invalid={!!shown.name} />
        </Field>
        <Field id="am-tenant" label="Tenant" error={err('tenant')} hint="Optional: only routes of this tenant serve it.">
          <input id="am-tenant" class="input mono" bind:value={f.tenant} autocomplete="off" spellcheck="false" aria-invalid={!!shown.tenant} />
        </Field>
      </div>

      <fieldset class="m-0 min-w-0 border-0 p-0" aria-describedby="am-caps-hint">
        <legend class="label">Capabilities</legend>
        <div class="grid grid-cols-2 gap-1.5 sm:grid-cols-3">
          {#each CAPABILITIES as cap (cap.id)}
            <label class="flex items-center gap-2"><input type="checkbox" checked={f.capabilities.includes(cap.id)} onchange={(e) => toggleCap(cap.id, e.currentTarget.checked)} />{cap.label} <span class="text-[12px] text-faint">{cap.hint}</span></label>
          {/each}
        </div>
        <p id="am-caps-hint" class="field-hint">A request that needs a capability the model lacks is refused, and fallbacks without it are skipped.</p>
        {#if err('capabilities')}<p class="field-error">{err('capabilities')}</p>{/if}
      </fieldset>

      <fieldset class="m-0 min-w-0 border-0 p-0">
        <legend class="label">Targets</legend>
        <p class="mb-2 text-xs text-muted">Where the model runs. With several, calls are spread by weight (round robin), healthy providers first.</p>
        <div class="flex flex-col gap-2">
          {#each f.targets as t, j (j)}
            <div class="grid grid-cols-[minmax(0,1fr)_auto] gap-2 rounded-lg border border-line p-2.5 sm:grid-cols-[minmax(0,10rem)_minmax(0,1fr)_5.5rem_auto]">
              <div>
                <label class="label" for="am-t{j}-p">Provider</label>
                <select id="am-t{j}-p" class="input" bind:value={t.provider} aria-invalid={!!shown[`targets.${j}.provider`]}>
                  <option value="">Choose…</option>
                  {#each store.providers as p (p.id)}<option value={p.id}>{p.id}</option>{/each}
                  {#if t.provider && !store.providers.some((p) => p.id === t.provider)}<option value={t.provider}>{t.provider} (missing)</option>{/if}
                </select>
                {#if err(`targets.${j}.provider`)}<p class="field-error">{err(`targets.${j}.provider`)}</p>{/if}
              </div>
              <div class="col-span-2 row-start-2 sm:col-span-1 sm:row-start-auto">
                <label class="label" for="am-t{j}-m">Upstream model</label>
                <input id="am-t{j}-m" class="input mono" bind:value={t.model} list="am-t{j}-list" placeholder="gpt-4o-mini" autocomplete="off" spellcheck="false" aria-invalid={!!shown[`targets.${j}.model`]} />
                <datalist id="am-t{j}-list">{#each upstreamModels(store.section, t.provider) as u (u)}<option value={u}></option>{/each}</datalist>
                {#if err(`targets.${j}.model`)}<p class="field-error">{err(`targets.${j}.model`)}</p>{/if}
              </div>
              <div class="row-start-3 sm:row-start-auto">
                <label class="label" for="am-t{j}-w">Weight</label>
                <input id="am-t{j}-w" class="input mono" inputmode="numeric" bind:value={t.weight} placeholder="1" autocomplete="off" aria-invalid={!!shown[`targets.${j}.weight`]} />
                {#if err(`targets.${j}.weight`)}<p class="field-error">{err(`targets.${j}.weight`)}</p>{:else if f.targets.length > 1}<p class="mt-1 text-[12px] text-muted tabular-nums">{Math.round((shares[j] ?? 0) * 100)}% of calls</p>{/if}
              </div>
              <div class="col-start-2 row-start-1 flex items-start justify-end sm:col-start-auto sm:row-start-auto sm:items-end sm:pb-0.5">
                <button type="button" class="btn btn-sm" aria-label="Remove target {j + 1}" onclick={() => (f.targets = f.targets.filter((_, i) => i !== j))} disabled={f.targets.length <= 1}><Icon name="trash" class="size-3.5" /></button>
              </div>
            </div>
          {/each}
        </div>
        {#if err('targets')}<p class="field-error">{err('targets')}</p>{/if}
        {#if f.targets.length < MAX_TARGETS}<button type="button" class="btn btn-sm mt-2" onclick={() => (f.targets = [...f.targets, { provider: '', model: '', weight: '' }])}><Icon name="plus" class="size-3.5" />Add target</button>{/if}
      </fieldset>

      <fieldset class="m-0 min-w-0 border-0 p-0">
        <legend class="label">Fallback chain</legend>
        <p class="mb-2 text-xs text-muted">Tried in this order when every target failed before anything billable happened (not reached, 429 or 5xx). A started answer is never switched. At most {MAX_FALLBACKS}.</p>
        {#if f.fallbacks.length}
          <ol class="m-0 flex list-none flex-col gap-1.5 p-0">
            {#each f.fallbacks as fb, j (fb)}
              <li class="flex flex-wrap items-center gap-2 rounded-lg border border-line px-2.5 py-1.5">
                <span class="w-5 text-[13px] text-faint tabular-nums">{j + 1}.</span>
                <span class="mono flex-1 text-fg">{fb}</span>
                <button type="button" class="btn btn-sm" aria-label="Move {fb} up" onclick={() => (f.fallbacks = move(f.fallbacks, j, -1))} disabled={j === 0}><Icon name="chevron-up" class="size-3.5" /></button>
                <button type="button" class="btn btn-sm" aria-label="Move {fb} down" onclick={() => (f.fallbacks = move(f.fallbacks, j, 1))} disabled={j === f.fallbacks.length - 1}><Icon name="chevron" class="size-3.5" /></button>
                <button type="button" class="btn btn-sm" aria-label="Remove fallback {fb}" onclick={() => (f.fallbacks = f.fallbacks.filter((x) => x !== fb))}><Icon name="close" class="size-3.5" /></button>
                {#if err(`fallbacks.${j}`)}<p class="field-error w-full">{err(`fallbacks.${j}`)}</p>{/if}
              </li>
            {/each}
          </ol>
        {:else}
          <p class="text-[13px] text-faint">No fallback: when no target answers, the client gets the error.</p>
        {/if}
        {#if err('fallbacks')}<p class="field-error">{err('fallbacks')}</p>{/if}
        {#if f.fallbacks.length < MAX_FALLBACKS && choices.length}
          <div class="mt-2 flex gap-2">
            <label class="sr-only" for="am-addfb">Add a fallback model</label>
            <select id="am-addfb" class="input input-sm max-w-xs" bind:value={addFallback}>
              <option value="">Add a fallback model…</option>
              {#each choices as n (n)}<option value={n}>{n}</option>{/each}
            </select>
            <button type="button" class="btn btn-sm" disabled={!addFallback} onclick={() => { f.fallbacks = [...f.fallbacks, addFallback]; addFallback = ''; }}>Add</button>
          </div>
        {/if}
      </fieldset>

      <Field id="am-max" label="Max output tokens" error={err('max_output_tokens')} hint="1 to 10,000,000. Empty: 4,096. Sent when the client sets none, the most a client may ask for, and what a budget reserves.">
        <input id="am-max" class="input mono max-w-[12rem]" inputmode="numeric" bind:value={f.max_output_tokens} placeholder="4096" autocomplete="off" aria-invalid={!!shown.max_output_tokens} />
      </Field>
    </fieldset>
    <ErrorBanner message={formError} />
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (open = false)} disabled={busy}>{canWrite ? 'Cancel' : 'Close'}</button>
      {#if canWrite}<button type="submit" class="btn btn-primary" disabled={busy}>{busy ? 'Saving…' : 'Save model'}</button>{/if}
    </div>
  </form>
</Modal>
