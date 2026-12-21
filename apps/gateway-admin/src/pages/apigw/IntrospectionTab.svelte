<script lang="ts">
  import DataTable from '../../components/DataTable.svelte';
  import ErrorBanner from '../../components/ErrorBanner.svelte';
  import Field from '../../components/Field.svelte';
  import Icon from '../../components/Icon.svelte';
  import Modal from '../../components/Modal.svelte';
  import StatusBadge from '../../components/StatusBadge.svelte';
  import type { ProvidersStore } from '../../lib/apigw.svelte';
  import { confirmAction, toast } from '../../lib/dialogs.svelte';
  import { str, type Item } from '../../lib/gwconfig';
  import {
    allIds, formToIntrospection, introspectionHealth, introspectionToForm, itemErrors, usesOf, validateIntrospection, type IntrospectionForm,
  } from '../../lib/idproviders';
  import type { Column } from '../../lib/table';
  import { hasErrors } from '../../lib/validation';
  import PrivateAddressWarning from './PrivateAddressWarning.svelte';
  import SecretFileField from './SecretFileField.svelte';

  // OAuth 2.0 token introspection endpoints (RFC 7662) for opaque access tokens.
  let { store, owner }: { store: ProvidersStore; owner: boolean } = $props();

  type Row = { index: number; item: Item };
  const rows = $derived<Row[]>(store.listOf('introspection_providers').map((item, index) => ({ index, item })));
  const statusOf = (id: string) => store.status?.introspection_providers.find((s) => s.id === id);

  let open = $state(false);
  let editing = $state<Row | null>(null);
  let f = $state<IntrospectionForm>(introspectionToForm(null));
  let opened = $state('');
  let tried = $state(false);
  let server = $state<Record<string, string>>({});
  let formError = $state('');
  let busy = $state(false);
  const taken = $derived(allIds(store.doc).filter((id) => id !== (editing ? str(editing.item, 'id') : null)));
  const errors = $derived(validateIntrospection(f, taken));
  const shown = $derived<Record<string, string>>({ ...(tried ? errors : {}), ...server });
  const err = (k: string) => shown[k] ?? '';
  const dirty = $derived(open && JSON.stringify(f) !== opened);
  const live = $derived(editing ? statusOf(str(editing.item, 'id')) : undefined);
  const FIELDS = Object.keys(introspectionToForm(null));

  function edit(row: Row | null) {
    editing = row;
    f = introspectionToForm(row?.item ?? null);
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
    const index = editing?.index ?? null;
    const r = await store.save(formToIntrospection(editing?.item ?? null, f), index, 'introspection_providers');
    busy = false;
    if (r.ok) {
      open = false;
      toast(`Introspection provider ${f.id.trim()} saved as configuration version ${r.value}.`);
      return;
    }
    if (r.failure.kind === 'invalid') {
      const { errors: fe, rest } = itemErrors(r.failure.problems, 'introspection_providers', index ?? rows.length, FIELDS);
      server = fe;
      formError = rest.length ? `The gateway refused the configuration: ${rest.map((p) => (p.path ? `${p.path}: ${p.message}` : p.message)).join('; ')}` : '';
    } else if (r.failure.kind === 'error') formError = r.failure.message;
    else open = false;
  }
  async function remove(row: Row) {
    const id = str(row.item, 'id');
    const uses = usesOf(store.doc, 'introspection_providers', id);
    if (uses.routes.length || uses.consumers.length) {
      await confirmAction({
        title: `Provider ${id} is in use`,
        message: [uses.routes.length ? `Routes ${uses.routes.join(', ')} check tokens with it.` : '', uses.consumers.length ? `Consumers ${uses.consumers.join(', ')} have subjects of it.` : ''].filter(Boolean).join(' ') + ' Remove those first.',
        confirmLabel: 'OK',
      });
      return;
    }
    if (!(await confirmAction({ title: `Remove introspection provider ${id}?`, message: 'Its tokens are no longer accepted. The secret file stays on disk.', confirmLabel: 'Remove provider', danger: true }))) return;
    busy = true;
    const r = await store.remove(row.index, 'introspection_providers');
    busy = false;
    if (r.ok) toast(`Introspection provider ${id} removed.`);
    else if (r.failure.kind === 'invalid' || r.failure.kind === 'error') toast(r.failure.message, 'error');
  }

  const cols: Column<Row>[] = [
    { id: 'id', label: 'Provider', sort: (r) => str(r.item, 'id') },
    { id: 'health', label: 'State' },
    { id: 'url', label: 'Endpoint', sort: (r) => str(r.item, 'introspection_url'), class: 'hidden md:table-cell' },
    { id: 'calls', label: 'Calls', sort: (r) => statusOf(str(r.item, 'id'))?.calls ?? -1, end: true, class: 'hidden sm:table-cell' },
    { id: 'tenant', label: 'Tenant', sort: (r) => str(r.item, 'tenant'), class: 'hidden lg:table-cell' },
    { id: 'actions', label: '', end: true },
  ];
</script>

<div class="flex flex-col gap-3">
  <div class="flex flex-wrap items-center justify-between gap-3">
    <p class="text-muted">For opaque access tokens: the gateway asks the authorization server whether a token is active and caches the answer.</p>
    {#if owner}<button class="btn btn-sm btn-primary" onclick={() => edit(null)}><Icon name="plus" class="size-3.5" />Add introspection provider</button>{/if}
  </div>
  <DataTable label="Introspection providers" {rows} columns={cols} key={(r) => `${r.index}-${str(r.item, 'id')}`} text={(r) => `${str(r.item, 'id')} ${str(r.item, 'introspection_url')} ${str(r.item, 'tenant')}`} searchPlaceholder="Search providers…"
    loading={store.loader.loading && !store.loader.data} error={store.loader.data ? '' : store.loader.message} onretry={() => store.loader.run()}
    empty={{ icon: 'key', title: 'No introspection providers', text: owner ? 'Add your authorization server\'s introspection endpoint to accept its opaque tokens on routes.' : 'An owner adds introspection providers.' }}>
    {#snippet cell(r, c)}
      {const st = $derived(statusOf(str(r.item, 'id')))}
      {#if c.id === 'id'}
        <span class="mono block font-medium text-fg">{str(r.item, 'id')}</span>
        <span class="mono block text-[13px] text-muted">{str(r.item, 'client_id')}</span>
      {:else if c.id === 'health'}
        <StatusBadge tone={introspectionHealth(st).tone} text={introspectionHealth(st).text} />
        {#if st?.last_error}<span class="block max-w-[22rem] truncate text-[13px] text-bad" title={st.last_error}>{st.last_error}</span>{/if}
      {:else if c.id === 'url'}<span class="mono block max-w-[24rem] truncate" title={str(r.item, 'introspection_url')}>{str(r.item, 'introspection_url')}</span>
      {:else if c.id === 'calls'}
        {#if st}<span class="tabular-nums">{st.calls.toLocaleString('en-US')}</span><span class="block text-[13px] text-muted">{st.cache_hits.toLocaleString('en-US')} cached · {st.failures.toLocaleString('en-US')} failed</span>{:else}<span class="text-faint">—</span>{/if}
      {:else if c.id === 'tenant'}{#if str(r.item, 'tenant')}<span class="mono">{str(r.item, 'tenant')}</span>{:else}<span class="text-faint">Any</span>{/if}
      {:else}
        <div class="flex justify-end gap-2">
          <button class="btn btn-sm" onclick={() => edit(r)}>{owner ? 'Edit' : 'View'}</button>
          {#if owner}<button class="btn btn-sm btn-danger" onclick={() => remove(r)} disabled={busy}>Remove</button>{/if}
        </div>
      {/if}
    {/snippet}
  </DataTable>
</div>

<Modal bind:open dirty={owner && dirty} size="lg" title={editing ? `${owner ? 'Edit' : 'Introspection provider'} ${str(editing.item, 'id')}` : 'Add introspection provider'}
  description={owner ? 'Saved as a new configuration version right away.' : 'Read-only: only owners change providers.'}>
  <form class="flex flex-col gap-3.5" onsubmit={save} novalidate>
    {#if live}
      <dl class="facts rounded-lg border border-line px-3 py-2">
        <dt>State</dt><dd><StatusBadge tone={introspectionHealth(live).tone} text={introspectionHealth(live).text} /></dd>
        <dt>Calls</dt><dd class="tabular-nums">{live.calls.toLocaleString('en-US')} · {live.cache_hits.toLocaleString('en-US')} answered from cache · {live.failures.toLocaleString('en-US')} failed · {live.cached.toLocaleString('en-US')} answers cached now (active and inactive)</dd>
        {#if live.last_error}<dt>Last error</dt><dd class="text-bad">{live.last_error}</dd>{/if}
      </dl>
    {/if}
    <fieldset class="m-0 flex min-w-0 flex-col gap-3.5 border-0 p-0" disabled={!owner}>
      <div class="grid gap-3.5 sm:grid-cols-2">
        <Field id="ip-id" label="Id" error={err('id')} hint="Routes name the provider by this id."><input id="ip-id" class="input mono" bind:value={f.id} autocomplete="off" spellcheck="false" aria-invalid={!!shown.id} /></Field>
        <Field id="ip-tenant" label="Tenant" error={err('tenant')} hint="Optional: only routes of this tenant may use it."><input id="ip-tenant" class="input mono" bind:value={f.tenant} autocomplete="off" spellcheck="false" aria-invalid={!!shown.tenant} /></Field>
      </div>
      <Field id="ip-url" label="Introspection endpoint" error={err('introspection_url')} hint="https:// URL of the authorization server's introspection endpoint (RFC 7662). No redirects are followed.">
        <input id="ip-url" class="input mono" bind:value={f.introspection_url} autocomplete="off" spellcheck="false" inputmode="url" aria-invalid={!!shown.introspection_url} />
      </Field>
      <div class="grid gap-3.5 sm:grid-cols-2">
        <Field id="ip-client" label="Client id" error={err('client_id')} hint="The gateway's own client at the authorization server."><input id="ip-client" class="input mono" bind:value={f.client_id} autocomplete="off" spellcheck="false" aria-invalid={!!shown.client_id} /></Field>
        <Field id="ip-auth" label="Client authentication">
          <select id="ip-auth" class="input" bind:value={f.client_auth}>
            <option value="basic">HTTP Basic (client_secret_basic)</option>
            <option value="post">In the form (client_secret_post)</option>
          </select>
        </Field>
      </div>
      <SecretFileField id="ip-secret" label="Client secret file" bind:value={f.client_secret_file} error={err('client_secret_file')} what="client secret" placeholder="/srv/ployrix-gateway/secrets/introspection-secret" />
      <div class="grid gap-3.5 sm:grid-cols-2">
        <Field id="ip-iss" label="Issuer" error={err('issuer')} hint="Optional: the answer's iss must equal it."><input id="ip-iss" class="input mono" bind:value={f.issuer} autocomplete="off" spellcheck="false" aria-invalid={!!shown.issuer} /></Field>
        <Field id="ip-aud" label="Audiences" error={err('audiences')} hint="One per line, 1 to 16: the answer's aud must contain one. Required unless you accept any audience below."><textarea id="ip-aud" class="input mono h-10" bind:value={f.audiences} disabled={f.accept_any_audience} spellcheck="false" autocapitalize="off" aria-invalid={!!shown.audiences}></textarea></Field>
      </div>
      <div class="flex flex-col gap-2">
        <label class="flex items-center gap-2"><input type="checkbox" bind:checked={f.accept_any_audience} /> Accept tokens for any audience</label>
        {#if f.accept_any_audience}<p class="field-error">An authorization server answers active for tokens of every resource it serves. Tick this only if it issues tokens for this API alone; otherwise a token issued for another API would pass.</p>{/if}
      </div>
      <div class="flex flex-col gap-2">
        <label class="flex items-center gap-2"><input type="checkbox" bind:checked={f.allow_private_addresses} /> Allow private network addresses for the endpoint</label>
        {#if f.allow_private_addresses}<PrivateAddressWarning />{/if}
      </div>
      <details class="rounded-lg border border-line px-3 py-2">
        <summary class="cursor-pointer font-medium">Caching, timeouts and claims</summary>
        <div class="mt-3 grid gap-3.5 sm:grid-cols-2">
          <Field id="ip-cache" label="Cache active answers (seconds)" error={err('cache_seconds')} hint="0 to 3600, never past the token's exp. 0 asks every time. Empty: 60."><input id="ip-cache" class="input mono" inputmode="numeric" bind:value={f.cache_seconds} autocomplete="off" /></Field>
          <Field id="ip-neg" label="Cache inactive answers (seconds)" error={err('negative_cache_seconds')} hint="0 to 30. Failures are never cached. Empty: 5."><input id="ip-neg" class="input mono" inputmode="numeric" bind:value={f.negative_cache_seconds} autocomplete="off" /></Field>
          <Field id="ip-max" label="Cached answers at most" error={err('max_cache_entries')} hint="100 to 100000, kept by a hash of the token. Empty: 10000."><input id="ip-max" class="input mono" inputmode="numeric" bind:value={f.max_cache_entries} autocomplete="off" /></Field>
          <Field id="ip-timeout" label="Timeout (ms)" error={err('timeout_ms')} hint="100 to 10000; longer is 503. Empty: 3000."><input id="ip-timeout" class="input mono" inputmode="numeric" bind:value={f.timeout_ms} autocomplete="off" /></Field>
          <Field id="ip-leeway" label="Clock leeway (seconds)" error={err('leeway')} hint="0 to 300. Empty: 30."><input id="ip-leeway" class="input mono" inputmode="numeric" bind:value={f.leeway} autocomplete="off" /></Field>
          <Field id="ip-ca" label="CA bundle" error={err('ca_bundle')} hint="Optional PEM file for a private CA."><input id="ip-ca" class="input mono" bind:value={f.ca_bundle} autocomplete="off" spellcheck="false" /></Field>
          <Field id="ip-cclaim" label="Consumer claim" error={err('consumer_claim')} hint="Mapped through consumers' subjects. Empty: sub."><input id="ip-cclaim" class="input mono" bind:value={f.consumer_claim} autocomplete="off" spellcheck="false" /></Field>
          <Field id="ip-sclaim" label="Scope claim" error={err('scope_claim')} hint="Empty: scope."><input id="ip-sclaim" class="input mono" bind:value={f.scope_claim} autocomplete="off" spellcheck="false" /></Field>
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
