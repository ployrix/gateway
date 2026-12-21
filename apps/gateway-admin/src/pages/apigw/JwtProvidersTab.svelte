<script lang="ts">
  import DataTable from '../../components/DataTable.svelte';
  import ErrorBanner from '../../components/ErrorBanner.svelte';
  import Field from '../../components/Field.svelte';
  import Icon from '../../components/Icon.svelte';
  import Modal from '../../components/Modal.svelte';
  import StatusBadge from '../../components/StatusBadge.svelte';
  import { formToProvider, JWT_ALGORITHMS, providerToForm, validateProvider, type ProviderForm } from '../../lib/apigw';
  import type { ProvidersStore } from '../../lib/apigw.svelte';
  import { confirmAction, toast } from '../../lib/dialogs.svelte';
  import { relative } from '../../lib/format';
  import { str, strs, type Item } from '../../lib/gwconfig';
  import { allIds, itemErrors, jwtHealth, usesOf } from '../../lib/idproviders';
  import type { Column } from '../../lib/table';
  import { hasErrors } from '../../lib/validation';
  import PrivateAddressWarning from './PrivateAddressWarning.svelte';

  let { store, owner }: { store: ProvidersStore; owner: boolean } = $props();

  type Row = { index: number; item: Item };
  const rows = $derived<Row[]>(store.listOf('jwt_providers').map((item, index) => ({ index, item })));
  const statusOf = (id: string) => store.status?.jwt_providers.find((s) => s.id === id);

  let open = $state(false);
  let editing = $state<Row | null>(null);
  let f = $state<ProviderForm>(providerToForm(null));
  let opened = $state('');
  let tried = $state(false);
  let server = $state<Record<string, string>>({});
  let formError = $state('');
  let busy = $state(false);
  const taken = $derived(allIds(store.doc).filter((id) => id !== (editing ? str(editing.item, 'id') : null)));
  const errors = $derived(validateProvider(f, taken));
  const shown = $derived<Record<string, string>>({ ...(tried ? errors : {}), ...server });
  const err = (k: string) => shown[k] ?? '';
  const dirty = $derived(open && JSON.stringify(f) !== opened);
  const live = $derived(editing ? statusOf(str(editing.item, 'id')) : undefined);
  const FIELDS = ['id', 'tenant', 'issuer', 'audiences', 'jwks_url', 'algorithms', 'allow_private_addresses', 'ca_bundle', 'leeway', 'refresh', 'min_refetch', 'max_stale', 'consumer_claim', 'scope_claim'];

  function edit(row: Row | null) {
    editing = row;
    f = providerToForm(row?.item ?? null);
    opened = JSON.stringify(f);
    tried = false;
    server = {};
    formError = '';
    open = true;
  }
  function toggleAlg(a: string, on: boolean) {
    f.algorithms = on ? [...f.algorithms.filter((x) => x !== a), a] : f.algorithms.filter((x) => x !== a);
  }
  async function save(e: SubmitEvent) {
    e.preventDefault();
    tried = true;
    server = {};
    formError = '';
    if (hasErrors(errors)) return;
    busy = true;
    const index = editing?.index ?? null;
    const r = await store.save(formToProvider(editing?.item ?? null, f), index, 'jwt_providers');
    busy = false;
    if (r.ok) {
      open = false;
      toast(`Provider ${f.id.trim()} saved as configuration version ${r.value}.`);
      return;
    }
    if (r.failure.kind === 'invalid') {
      const { errors: fe, rest } = itemErrors(r.failure.problems, 'jwt_providers', index ?? rows.length, FIELDS);
      server = fe;
      formError = rest.length ? `The gateway refused the configuration: ${rest.map((p) => (p.path ? `${p.path}: ${p.message}` : p.message)).join('; ')}` : '';
    } else if (r.failure.kind === 'error') formError = r.failure.message;
    else open = false;
  }
  async function remove(row: Row) {
    const id = str(row.item, 'id');
    const uses = usesOf(store.doc, 'jwt_providers', id);
    if (uses.routes.length || uses.consumers.length) {
      await confirmAction({
        title: `Provider ${id} is in use`,
        message: [uses.routes.length ? `Routes ${uses.routes.join(', ')} accept its tokens (change them under Configuration → Routes).` : '', uses.consumers.length ? `Consumers ${uses.consumers.join(', ')} have JWT subjects of it.` : ''].filter(Boolean).join(' ') + ' Remove those first.',
        confirmLabel: 'OK',
      });
      return;
    }
    if (!(await confirmAction({ title: `Remove provider ${id}?`, message: 'Its tokens are no longer accepted.', confirmLabel: 'Remove provider', danger: true }))) return;
    busy = true;
    const r = await store.remove(row.index, 'jwt_providers');
    busy = false;
    if (r.ok) toast(`Provider ${id} removed.`);
    else if (r.failure.kind === 'invalid' || r.failure.kind === 'error') toast(r.failure.message, 'error');
  }

  const cols: Column<Row>[] = [
    { id: 'id', label: 'Provider', sort: (r) => str(r.item, 'id') },
    { id: 'health', label: 'Keys', sort: (r) => statusOf(str(r.item, 'id'))?.state ?? '' },
    { id: 'issuer', label: 'Issuer', sort: (r) => str(r.item, 'issuer'), class: 'hidden md:table-cell' },
    { id: 'aud', label: 'Audiences', class: 'hidden xl:table-cell' },
    { id: 'tenant', label: 'Tenant', sort: (r) => str(r.item, 'tenant'), class: 'hidden lg:table-cell' },
    { id: 'actions', label: '', end: true },
  ];
</script>

<div class="flex flex-col gap-3">
  <div class="flex flex-wrap items-center justify-between gap-3">
    <p class="text-muted">Tokens are checked with the keys each issuer publishes (JWKS), found through its OpenID discovery document or a fixed URL.</p>
    {#if owner}<button class="btn btn-sm btn-primary" onclick={() => edit(null)}><Icon name="plus" class="size-3.5" />Add JWT provider</button>{/if}
  </div>
  <DataTable label="JWT providers" {rows} columns={cols} key={(r) => `${r.index}-${str(r.item, 'id')}`} text={(r) => `${str(r.item, 'id')} ${str(r.item, 'issuer')} ${str(r.item, 'tenant')}`} searchPlaceholder="Search providers…"
    loading={store.loader.loading && !store.loader.data} error={store.loader.data ? '' : store.loader.message} onretry={() => store.loader.run()}
    empty={{ icon: 'key', title: 'No JWT providers', text: owner ? 'Add your identity provider (Keycloak, Auth0, Entra ID…) to accept its tokens on routes.' : 'An owner adds identity providers.' }}>
    {#snippet cell(r, c)}
      {const st = $derived(statusOf(str(r.item, 'id')))}
      {#if c.id === 'id'}
        <span class="mono block font-medium text-fg">{str(r.item, 'id')}</span>
        <span class="block text-[13px] text-muted">{str(r.item, 'jwks_url') ? 'Fixed JWKS URL' : 'OpenID discovery'}{r.item.allow_private_addresses === true ? ' · ' : ''}{#if r.item.allow_private_addresses === true}<span class="text-warn">private addresses allowed</span>{/if}</span>
      {:else if c.id === 'health'}
        <StatusBadge tone={jwtHealth(st).tone} text={jwtHealth(st).text} />
        {#if st}<span class="block text-[13px] text-muted">{st.keys} key{st.keys === 1 ? '' : 's'}{st.fetched_at_unix ? ` · fetched ${relative(st.fetched_at_unix)}` : ''}</span>{/if}
        {#if st?.last_error}<span class="block max-w-[22rem] truncate text-[13px] text-bad" title={st.last_error}>{st.last_error}</span>{/if}
      {:else if c.id === 'issuer'}<span class="mono block max-w-[24rem] truncate" title={str(r.item, 'issuer')}>{str(r.item, 'issuer')}</span>
      {:else if c.id === 'aud'}{#each strs(r.item, 'audiences') as a (a)}<span class="chip mr-1 font-mono">{a}</span>{/each}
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

<Modal bind:open dirty={owner && dirty} size="lg" title={editing ? `${owner ? 'Edit' : 'Provider'} ${str(editing.item, 'id')}` : 'Add JWT provider'}
  description={owner ? 'Saved as a new configuration version right away.' : 'Read-only: only owners change providers.'}>
  <form class="flex flex-col gap-3.5" onsubmit={save} novalidate>
    {#if live}
      <dl class="facts rounded-lg border border-line px-3 py-2">
        <dt>State</dt><dd><StatusBadge tone={jwtHealth(live).tone} text={jwtHealth(live).text} /></dd>
        <dt>JWKS URL in use</dt><dd class="mono break-all">{live.jwks_url ?? '—'}{#if live.discovery}<span class="ml-1 font-sans text-muted">(discovered)</span>{/if}</dd>
        <dt>Keys</dt><dd>{live.keys}{live.fetched_at_unix ? `, fetched ${relative(live.fetched_at_unix)}` : ''} · {live.fetches} fetches, {live.failures} failed</dd>
        {#if live.last_error}<dt>Last error</dt><dd class="text-bad">{live.last_error}</dd>{/if}
      </dl>
    {/if}
    <fieldset class="m-0 flex min-w-0 flex-col gap-3.5 border-0 p-0" disabled={!owner}>
      <div class="grid gap-3.5 sm:grid-cols-2">
        <Field id="jp-id" label="Id" error={err('id')} hint="Routes name the provider by this id."><input id="jp-id" class="input mono" bind:value={f.id} autocomplete="off" spellcheck="false" aria-invalid={!!shown.id} /></Field>
        <Field id="jp-tenant" label="Tenant" error={err('tenant')} hint="Optional: only routes of this tenant may use it."><input id="jp-tenant" class="input mono" bind:value={f.tenant} autocomplete="off" spellcheck="false" aria-invalid={!!shown.tenant} /></Field>
      </div>
      <Field id="jp-issuer" label="Issuer" error={err('issuer')} hint="Compared exactly with the token's iss claim, e.g. https://sso.example.com/realms/main.">
        <input id="jp-issuer" class="input mono" bind:value={f.issuer} autocomplete="off" spellcheck="false" aria-invalid={!!shown.issuer} />
      </Field>
      <fieldset class="m-0 min-w-0 border-0 p-0">
        <legend class="label">Signing keys</legend>
        <div class="flex flex-col gap-1">
          <label class="flex items-start gap-2"><input type="radio" class="mt-1" name="jp-disc" value={true} bind:group={f.discovery} /> <span>Discover from the issuer: <code class="mono text-[13px]">{f.issuer.trim() || '<issuer>'}/.well-known/openid-configuration</code></span></label>
          <label class="flex items-start gap-2"><input type="radio" class="mt-1" name="jp-disc" value={false} bind:group={f.discovery} /> <span>A fixed JWKS URL</span></label>
        </div>
        {#if f.discovery}<p class="field-hint">The discovery document must name exactly this issuer; its jwks_uri is used and shown here once fetched.</p>{/if}
      </fieldset>
      {#if !f.discovery}
        <Field id="jp-jwks" label="JWKS URL" error={err('jwks_url')} hint="https:// address of the provider's public keys (jwks_uri in its OpenID discovery document). No redirects are followed.">
          <input id="jp-jwks" class="input mono" bind:value={f.jwks_url} autocomplete="off" spellcheck="false" inputmode="url" aria-invalid={!!shown.jwks_url} />
        </Field>
      {/if}
      <Field id="jp-aud" label="Audiences" error={err('audiences')} hint="One per line. A token's aud must contain one of them.">
        <textarea id="jp-aud" class="input mono h-16" bind:value={f.audiences} spellcheck="false" autocapitalize="off" aria-invalid={!!shown.audiences}></textarea>
      </Field>
      <fieldset class="m-0 min-w-0 border-0 p-0">
        <legend class="label">Allowed algorithms</legend>
        <div class="grid grid-cols-3 gap-1.5 sm:grid-cols-5">
          {#each JWT_ALGORITHMS as a (a)}
            <label class="flex items-center gap-2"><input type="checkbox" checked={f.algorithms.includes(a)} onchange={(e) => toggleAlg(a, e.currentTarget.checked)} /><code class="mono">{a}</code></label>
          {/each}
        </div>
        <p class="field-hint">Only what your provider signs with. HMAC (HS256) and "none" are never accepted.</p>
        {#if err('algorithms')}<p class="field-error">{err('algorithms')}</p>{/if}
      </fieldset>
      <div class="grid gap-3.5 sm:grid-cols-2">
        <Field id="jp-leeway" label="Clock leeway (seconds)" error={err('leeway')} hint="0 to 300. Empty: 30."><input id="jp-leeway" class="input mono" inputmode="numeric" bind:value={f.leeway} autocomplete="off" aria-invalid={!!shown.leeway} /></Field>
        <Field id="jp-ca" label="CA bundle" error={err('ca_bundle')} hint="Optional PEM file on the gateway host for a private CA."><input id="jp-ca" class="input mono" bind:value={f.ca_bundle} autocomplete="off" spellcheck="false" placeholder="/srv/ployrix-gateway/idp-ca.pem" aria-invalid={!!shown.ca_bundle} /></Field>
      </div>
      <div class="flex flex-col gap-2">
        <label class="flex items-center gap-2"><input type="checkbox" bind:checked={f.allow_private_addresses} /> Allow private network addresses for the provider's endpoints</label>
        {#if f.allow_private_addresses}<PrivateAddressWarning />{/if}
      </div>
      <details class="rounded-lg border border-line px-3 py-2">
        <summary class="cursor-pointer font-medium">Advanced</summary>
        <div class="mt-3 grid gap-3.5 sm:grid-cols-2">
          <Field id="jp-refresh" label="Refresh keys every (seconds)" error={err('refresh')} hint="60 to 86400. Empty: 3600."><input id="jp-refresh" class="input mono" inputmode="numeric" bind:value={f.refresh} autocomplete="off" /></Field>
          <Field id="jp-stale" label="Use stale keys for (seconds)" error={err('max_stale')} hint="While the provider is down. Empty: 86400."><input id="jp-stale" class="input mono" inputmode="numeric" bind:value={f.max_stale} autocomplete="off" /></Field>
          <Field id="jp-refetch" label="Refetch at most every (seconds)" error={err('min_refetch')} hint="For tokens with an unknown key. Empty: 30."><input id="jp-refetch" class="input mono" inputmode="numeric" bind:value={f.min_refetch} autocomplete="off" /></Field>
          <Field id="jp-cclaim" label="Consumer claim" error={err('consumer_claim')} hint="Mapped through consumers' JWT subjects. Empty: sub."><input id="jp-cclaim" class="input mono" bind:value={f.consumer_claim} autocomplete="off" spellcheck="false" /></Field>
          <Field id="jp-sclaim" label="Scope claim" error={err('scope_claim')} hint="Space-separated string or array. Empty: scope."><input id="jp-sclaim" class="input mono" bind:value={f.scope_claim} autocomplete="off" spellcheck="false" /></Field>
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
