<script lang="ts">
  import { onMount } from 'svelte';
  import DataTable from '../../components/DataTable.svelte';
  import ErrorBanner from '../../components/ErrorBanner.svelte';
  import Field from '../../components/Field.svelte';
  import Icon from '../../components/Icon.svelte';
  import Modal from '../../components/Modal.svelte';
  import PageHeader from '../../components/PageHeader.svelte';
  import StatusBadge from '../../components/StatusBadge.svelte';
  import {
    aiFailure, DEFAULT_BASE_URL, entryErrors, formToProvider, kindLabel, needsKey, problemsText, PROVIDER_KINDS, providerHealth, providerToForm, providerUses, testSummary, validateProvider,
    type AiProvider, type ProviderForm, type ProviderTest,
  } from '../../lib/aigw';
  import { AiStore, liveAiDeps } from '../../lib/aigw.svelte';
  import { canEditProviders } from '../../lib/apigw';
  import { confirmAction, toast } from '../../lib/dialogs.svelte';
  import { relative } from '../../lib/format';
  import { Loader } from '../../lib/loader.svelte';
  import { session } from '../../lib/session.svelte';
  import type { Column } from '../../lib/table';
  import { hasErrors } from '../../lib/validation';
  import PrivateAddressWarning from '../apigw/PrivateAddressWarning.svelte';
  import SecretFileField from '../apigw/SecretFileField.svelte';
  import ChangeBanners from './ChangeBanners.svelte';

  // Providers make the gateway call endpoints and read key files: owners change them; others
  // see them read-only. The key never passes through the panel: the document names a file.
  const deps = liveAiDeps();
  const store = new AiStore(deps);
  const states = new Loader(() => deps.states());
  onMount(() => {
    void store.loader.run();
    void states.run();
    const t = setInterval(() => void states.run(true), 15_000);
    return () => clearInterval(t);
  });
  const owner = $derived(canEditProviders(session.me?.user.role));
  const canTest = $derived(session.can('config_write'));
  const stateOf = (id: string) => states.data?.providers.find((p) => p.id === id);

  // ---- the editor ----
  let open = $state(false);
  let editing = $state<AiProvider | null>(null);
  let f = $state<ProviderForm>(providerToForm(null));
  let opened = $state('');
  let tried = $state(false);
  let server = $state<Record<string, string>>({});
  let formError = $state('');
  let busy = $state(false);
  const taken = $derived(store.providers.map((p) => p.id).filter((id) => id !== editing?.id));
  const errors = $derived(validateProvider(f, taken));
  const shown = $derived<Record<string, string>>({ ...(tried ? errors : {}), ...server });
  const err = (k: string) => shown[k] ?? '';
  const dirty = $derived(open && JSON.stringify(f) !== opened);
  const defaultUrl = $derived(DEFAULT_BASE_URL[f.kind]);

  function edit(p: AiProvider | null) {
    editing = p;
    f = providerToForm(p);
    opened = JSON.stringify(f);
    tried = false;
    server = {};
    formError = '';
    open = true;
  }
  async function save(e: SubmitEvent) {
    e.preventDefault();
    tried = true;
    server = {};
    formError = '';
    if (hasErrors(errors)) return;
    busy = true;
    const p = formToProvider(f);
    const index = editing ? store.providers.findIndex((x) => x.id === editing?.id) : store.providers.length;
    const r = await store.saveProvider(p);
    busy = false;
    if (r.ok) {
      open = false;
      toast(`Provider ${p.id} saved as configuration version ${r.value}.`);
      void states.run(true);
      return;
    }
    if (r.failure.kind === 'invalid') {
      const { errors: fe, rest } = entryErrors(r.failure.problems, 'providers', index);
      server = fe;
      formError = [fe[''] ?? '', rest.length ? `The gateway refused the configuration: ${problemsText(rest)}` : ''].filter(Boolean).join(' ');
    } else if (r.failure.kind === 'error') formError = r.failure.message;
    else open = false;
  }
  async function remove(p: AiProvider) {
    const uses = providerUses(store.section, p.id);
    if (uses.models.length) {
      await confirmAction({ title: `Provider ${p.id} is in use`, message: `Models ${uses.models.join(', ')} route to it. Change or remove those targets first (Models).`, confirmLabel: 'OK' });
      return;
    }
    const prices = uses.pricing.length ? ` Its price tables (${uses.pricing.join(', ')}) must be removed first.` : '';
    if (prices) {
      await confirmAction({ title: `Provider ${p.id} has prices`, message: `${prices.trim()} (Pricing).`, confirmLabel: 'OK' });
      return;
    }
    if (!(await confirmAction({ title: `Remove provider ${p.id}?`, message: 'The gateway stops calling it. Usage already counted stays.', confirmLabel: 'Remove provider', danger: true }))) return;
    busy = true;
    const r = await store.removeProvider(p.id);
    busy = false;
    if (r.ok) toast(`Provider ${p.id} removed.`);
    else if (r.failure.kind === 'invalid' || r.failure.kind === 'error') toast(r.failure.message, 'error');
  }

  // ---- connection test ----
  let testing = $state<string | null>(null);
  let tests = $state<Record<string, ProviderTest | { error: string }>>({});
  async function test(id: string) {
    testing = id;
    try {
      tests = { ...tests, [id]: await deps.test(id) };
      void states.run(true);
    } catch (e) {
      tests = { ...tests, [id]: { error: aiFailure(e).message } };
    } finally {
      testing = null;
    }
  }

  const cols: Column<AiProvider>[] = [
    { id: 'id', label: 'Provider', sort: (p) => p.id },
    { id: 'health', label: 'Health', sort: (p) => providerHealth(stateOf(p.id)).text },
    { id: 'url', label: 'Base URL', sort: (p) => p.base_url ?? DEFAULT_BASE_URL[p.kind] ?? '', class: 'hidden md:table-cell' },
    { id: 'key', label: 'Key file', class: 'hidden lg:table-cell', hideable: true },
    { id: 'load', label: 'In flight', end: true, class: 'hidden xl:table-cell', hideable: true },
    { id: 'actions', label: '', end: true },
  ];
</script>

<PageHeader title="Providers" crumbs={[{ label: 'AI Gateway', href: '#/ai-gateway/overview' }]}
  description="Where models run: OpenAI, Anthropic, Gemini, Ollama and OpenAI-compatible servers, how the gateway reaches them and the file that holds each API key.">
  {#snippet actions()}
    <button class="btn btn-sm" onclick={() => { void store.reload(); void states.run(true); }} disabled={store.loader.loading}><Icon name="refresh" class="size-3.5" />Reload</button>
    {#if owner}<button class="btn btn-sm btn-primary" onclick={() => edit(null)}><Icon name="plus" class="size-3.5" />Add provider</button>{/if}
  {/snippet}
</PageHeader>

<div class="flex flex-col gap-4">
  <ChangeBanners {store} />
  {#if !owner}
    <p class="flex items-start gap-2 rounded-lg border border-line bg-sunken px-3 py-2.5 text-muted">
      <Icon name="lock" class="mt-0.5 size-4 shrink-0" />
      <span>Only owners can add or change AI providers: they make the gateway call endpoints, possibly on your private network, and read API key files from disk. You can see them here and use them in models.</span>
    </p>
  {/if}
  {#if states.error}<p class="rounded-lg border border-line bg-sunken px-3 py-2.5 text-muted" role="status">Live state unavailable: {states.message}</p>{/if}

  <DataTable label="AI providers" rows={store.providers} columns={cols} key={(p) => p.id} text={(p) => `${p.id} ${p.kind} ${p.base_url ?? ''}`} searchPlaceholder="Search providers…"
    loading={store.loader.loading && !store.loader.data} error={store.loader.data ? '' : store.loader.message} onretry={() => store.loader.run()}
    empty={{ icon: 'server', title: 'No AI providers', text: owner ? 'Add a provider: the API it speaks, its address and the file with its API key.' : 'An owner adds AI providers.' }}>
    {#snippet cell(p, c)}
      {const st = $derived(stateOf(p.id))}
      {const h = $derived(providerHealth(st))}
      {const res = $derived(tests[p.id])}
      {#if c.id === 'id'}
        <span class="mono block font-medium text-fg">{p.id}</span>
        <span class="block text-[13px] text-muted">{kindLabel(p.kind)}{#if p.allow_private_addresses} · <span class="text-warn">private addresses allowed</span>{/if}</span>
      {:else if c.id === 'health'}
        <StatusBadge tone={h.tone} text={h.text} />
        {#if st?.last_ok_unix}<span class="block text-[13px] text-muted">last success {relative(st.last_ok_unix)}</span>{/if}
        {#if st?.last_error}<span class="block max-w-[20rem] truncate text-[13px] text-bad" title={st.last_error.error}>{st.last_error.error}</span>{/if}
      {:else if c.id === 'url'}
        <span class="mono block max-w-[22rem] truncate" title={p.base_url ?? DEFAULT_BASE_URL[p.kind] ?? ''}>{p.base_url ?? DEFAULT_BASE_URL[p.kind] ?? '—'}</span>
        {#if !p.base_url}<span class="block text-[13px] text-faint">default of the kind</span>{/if}
      {:else if c.id === 'key'}
        {#if p.api_key_file}<span class="mono block max-w-[18rem] truncate text-[13px]" title={p.api_key_file}>{p.api_key_file}</span>
        {:else if p.api_key_file_set}<span class="text-muted">Set</span> <span class="block text-[12px] text-faint">path visible to owners</span>
        {:else}<span class="text-faint">{needsKey(p.kind) ? 'Missing' : 'None'}</span>{/if}
      {:else if c.id === 'load'}
        <span class="tabular-nums">{st ? `${st.in_flight} / ${st.max_concurrency}` : '—'}</span>
      {:else}
        <div class="flex flex-col items-end gap-1">
          <div class="flex justify-end gap-2">
            {#if canTest}<button class="btn btn-sm" onclick={() => test(p.id)} disabled={testing !== null} title="Asks the provider for its model list (GET /models). Not billable for any supported kind; the answer confirms it.">{testing === p.id ? 'Testing…' : 'Test connection'}</button>{/if}
            <button class="btn btn-sm" onclick={() => edit(p)}>{owner ? 'Edit' : 'View'}</button>
            {#if owner}<button class="btn btn-sm btn-danger" onclick={() => remove(p)} disabled={busy}>Remove</button>{/if}
          </div>
          {#if res}
            {#if 'ok' in res}
              {const s = $derived(testSummary(res))}
              <div class="max-w-[24rem] text-right text-[13px]" role="status">
                <span class={s.tone === 'ok' ? 'text-ok' : 'text-bad'}>{s.text}</span>
                <span class="block {res.billable ? 'text-warn' : 'text-muted'}">{s.billing}</span>
              </div>
            {:else}
              <span class="max-w-[24rem] text-right text-[13px] text-bad" role="status">Test failed: {res.error}</span>
            {/if}
          {/if}
        </div>
      {/if}
    {/snippet}
  </DataTable>
  {#if canTest && store.providers.length}
    <p class="text-[13px] text-muted">Test connection asks the provider for its model list (GET /models) with the configured key. That is free for every supported kind: no prompt is sent and no tokens are used. The answer states whether the call was billable.</p>
  {/if}
</div>

<Modal bind:open dirty={owner && dirty} size="lg" title={editing ? `${owner ? 'Edit' : 'Provider'} ${editing.id}` : 'Add AI provider'}
  description={owner ? 'Saved as a new configuration version right away.' : 'Read-only: only owners change providers.'}>
  <form class="flex flex-col gap-3.5" onsubmit={save} novalidate>
    <fieldset class="m-0 flex min-w-0 flex-col gap-3.5 border-0 p-0" disabled={!owner}>
      <div class="grid gap-3.5 sm:grid-cols-2">
        <Field id="ap-id" label="Id" error={err('id')} hint={editing ? 'Fixed: models and prices name the provider by it.' : 'Models and prices name the provider by this id.'}>
          <input id="ap-id" class="input mono" bind:value={f.id} readonly={editing !== null} autocomplete="off" spellcheck="false" aria-invalid={!!shown.id} />
        </Field>
        <Field id="ap-kind" label="Kind" error={err('kind')} hint="The API the provider speaks.">
          <select id="ap-kind" class="input" bind:value={f.kind}>
            {#each PROVIDER_KINDS as k (k.id)}<option value={k.id}>{k.label}</option>{/each}
          </select>
        </Field>
      </div>
      <Field id="ap-url" label="Base URL" error={err('base_url')} hint={defaultUrl ? `Empty: ${defaultUrl}. The API root, ending before /chat/completions.` : 'Required: the API root, e.g. https://llm.example.com/v1 (ending before /chat/completions).'}>
        <input id="ap-url" class="input mono" bind:value={f.base_url} placeholder={defaultUrl ?? 'https://llm.example.com/v1'} autocomplete="off" spellcheck="false" inputmode="url" aria-invalid={!!shown.base_url} />
      </Field>
      {#if !owner && editing?.api_key_file_set}
        <p class="rounded-lg border border-line bg-sunken px-3 py-2 text-[13px] text-muted">An API key file is set. Its path, and the path part of the base URL, are shown to owners only.</p>
      {:else}
      <SecretFileField id="ap-key" label="API key file" bind:value={f.api_key_file} error={err('api_key_file')} what="API key" optional={!needsKey(f.kind)} placeholder="/srv/ployrix-gateway/secrets/{f.kind === 'openai_compatible' ? 'llm' : f.kind}.key" />
      {/if}
      <div class="flex flex-col gap-2">
        <label class="flex items-center gap-2"><input type="checkbox" bind:checked={f.allow_private_addresses} /> Allow private network addresses (local servers such as Ollama or vLLM)</label>
        {#if f.allow_private_addresses}
          <PrivateAddressWarning />
          <p class="text-xs text-muted">With this on, an http:// provider may only resolve to non-public addresses, so the key never travels in clear text to a public host.</p>
        {/if}
      </div>
      <details class="rounded-lg border border-line px-3 py-2">
        <summary class="cursor-pointer font-medium">Advanced</summary>
        <div class="mt-3 grid gap-3.5 sm:grid-cols-2">
          <Field id="ap-ca" label="CA bundle" error={err('ca_bundle')} hint="Optional PEM file on the gateway host for a private CA."><input id="ap-ca" class="input mono" bind:value={f.ca_bundle} autocomplete="off" spellcheck="false" placeholder="/srv/ployrix-gateway/llm-ca.pem" aria-invalid={!!shown.ca_bundle} /></Field>
          <Field id="ap-conc" label="Max calls in flight" error={err('max_concurrency')} hint="1 to 10,000. Empty: 64. A full provider is skipped like an unavailable one."><input id="ap-conc" class="input mono" inputmode="numeric" bind:value={f.max_concurrency} autocomplete="off" aria-invalid={!!shown.max_concurrency} /></Field>
          <Field id="ap-connect" label="Connect timeout (ms)" error={err('connect_timeout_ms')} hint="100 to 60,000. Empty: 5,000."><input id="ap-connect" class="input mono" inputmode="numeric" bind:value={f.connect_timeout_ms} autocomplete="off" aria-invalid={!!shown.connect_timeout_ms} /></Field>
          <Field id="ap-first" label="First byte timeout (ms)" error={err('first_byte_timeout_ms')} hint="1,000 to 600,000. Empty: 120,000."><input id="ap-first" class="input mono" inputmode="numeric" bind:value={f.first_byte_timeout_ms} autocomplete="off" aria-invalid={!!shown.first_byte_timeout_ms} /></Field>
          <Field id="ap-idle" label="Idle timeout (ms)" error={err('idle_timeout_ms')} hint="1,000 to 600,000. Empty: 120,000. Longest pause inside an answer or stream."><input id="ap-idle" class="input mono" inputmode="numeric" bind:value={f.idle_timeout_ms} autocomplete="off" aria-invalid={!!shown.idle_timeout_ms} /></Field>
        </div>
      </details>
    </fieldset>
    <ErrorBanner message={formError} />
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (open = false)} disabled={busy}>{owner ? 'Cancel' : 'Close'}</button>
      {#if owner}<button type="submit" class="btn btn-primary" disabled={busy}>{busy ? 'Saving…' : 'Save provider'}</button>{/if}
    </div>
  </form>
</Modal>
