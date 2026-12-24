<script lang="ts">
  import DataTable from '../../components/DataTable.svelte';
  import ErrorBanner from '../../components/ErrorBanner.svelte';
  import Field from '../../components/Field.svelte';
  import Icon from '../../components/Icon.svelte';
  import Modal from '../../components/Modal.svelte';
  import StatusBadge from '../../components/StatusBadge.svelte';
  import { JWT_ALGORITHMS } from '../../lib/apigw';
  import type { ProvidersStore } from '../../lib/apigw.svelte';
  import { confirmAction, toast } from '../../lib/dialogs.svelte';
  import { str, type Item } from '../../lib/gwconfig';
  import { allIds, callbackUrl, formToOidc, itemErrors, oidcHealth, oidcToForm, usesOf, validateOidc, type OidcForm } from '../../lib/idproviders';
  import type { Column } from '../../lib/table';
  import { hasErrors } from '../../lib/validation';
  import PrivateAddressWarning from './PrivateAddressWarning.svelte';
  import SecretFileField from './SecretFileField.svelte';

  // OpenID Connect clients for browser logins (authorization code with PKCE) on routes.
  let { store, owner }: { store: ProvidersStore; owner: boolean } = $props();

  type Row = { index: number; item: Item };
  const rows = $derived<Row[]>(store.listOf('oidc_clients').map((item, index) => ({ index, item })));
  const statusOf = (id: string) => store.status?.oidc_clients.find((s) => s.id === id);

  let open = $state(false);
  let editing = $state<Row | null>(null);
  let f = $state<OidcForm>(oidcToForm(null));
  let opened = $state('');
  let tried = $state(false);
  let server = $state<Record<string, string>>({});
  let formError = $state('');
  let busy = $state(false);
  const taken = $derived(allIds(store.doc).filter((id) => id !== (editing ? str(editing.item, 'id') : null)));
  const errors = $derived(validateOidc(f, taken));
  const shown = $derived<Record<string, string>>({ ...(tried ? errors : {}), ...server });
  const err = (k: string) => shown[k] ?? '';
  const dirty = $derived(open && JSON.stringify(f) !== opened);
  const live = $derived(editing ? statusOf(str(editing.item, 'id')) : undefined);
  const FIELDS = Object.keys(oidcToForm(null));

  function edit(row: Row | null) {
    editing = row;
    f = oidcToForm(row?.item ?? null);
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
    const r = await store.save(formToOidc(editing?.item ?? null, f), index, 'oidc_clients');
    busy = false;
    if (r.ok) {
      open = false;
      toast(`OIDC client ${f.id.trim()} saved as configuration version ${r.value}.`);
      return;
    }
    if (r.failure.kind === 'invalid') {
      const { errors: fe, rest } = itemErrors(r.failure.problems, 'oidc_clients', index ?? rows.length, FIELDS);
      server = fe;
      formError = rest.length ? `The gateway refused the configuration: ${rest.map((p) => (p.path ? `${p.path}: ${p.message}` : p.message)).join('; ')}` : '';
    } else if (r.failure.kind === 'error') formError = r.failure.message;
    else open = false;
  }
  async function remove(row: Row) {
    const id = str(row.item, 'id');
    const uses = usesOf(store.doc, 'oidc_clients', id);
    if (uses.routes.length || uses.consumers.length) {
      await confirmAction({
        title: `Client ${id} is in use`,
        message: [uses.routes.length ? `Routes ${uses.routes.join(', ')} log visitors in with it.` : '', uses.consumers.length ? `Consumers ${uses.consumers.join(', ')} have subjects of it.` : ''].filter(Boolean).join(' ') + ' Remove those first.',
        confirmLabel: 'OK',
      });
      return;
    }
    if (!(await confirmAction({ title: `Remove OIDC client ${id}?`, message: 'Its sessions end and visitors are no longer logged in through it. Secret files stay on disk.', confirmLabel: 'Remove client', danger: true }))) return;
    busy = true;
    const r = await store.remove(row.index, 'oidc_clients');
    busy = false;
    if (r.ok) toast(`OIDC client ${id} removed.`);
    else if (r.failure.kind === 'invalid' || r.failure.kind === 'error') toast(r.failure.message, 'error');
  }

  const cols: Column<Row>[] = [
    { id: 'id', label: 'Client', sort: (r) => str(r.item, 'id') },
    { id: 'health', label: 'State' },
    { id: 'issuer', label: 'Issuer', sort: (r) => str(r.item, 'issuer'), class: 'hidden md:table-cell' },
    { id: 'sessions', label: 'Sessions', sort: (r) => statusOf(str(r.item, 'id'))?.sessions ?? -1, end: true, class: 'hidden sm:table-cell' },
    { id: 'tenant', label: 'Tenant', sort: (r) => str(r.item, 'tenant'), class: 'hidden lg:table-cell' },
    { id: 'actions', label: '', end: true },
  ];
</script>

<div class="flex flex-col gap-3">
  <div class="flex flex-wrap items-center justify-between gap-3">
    <p class="text-muted">Browser logins in front of a route: visitors sign in at your identity provider and get a session cookie from the gateway.</p>
    {#if owner}<button class="btn btn-sm btn-primary" onclick={() => edit(null)}><Icon name="plus" class="size-3.5" />Add OIDC client</button>{/if}
  </div>
  <DataTable label="OIDC clients" {rows} columns={cols} key={(r) => `${r.index}-${str(r.item, 'id')}`} text={(r) => `${str(r.item, 'id')} ${str(r.item, 'issuer')} ${str(r.item, 'tenant')}`} searchPlaceholder="Search clients…"
    loading={store.loader.loading && !store.loader.data} error={store.loader.data ? '' : store.loader.message} onretry={() => store.loader.run()}
    empty={{ icon: 'users', title: 'No OIDC clients', text: owner ? 'Add a client registered at your identity provider to require a login on routes.' : 'An owner adds OIDC clients.' }}>
    {#snippet cell(r, c)}
      {const st = $derived(statusOf(str(r.item, 'id')))}
      {#if c.id === 'id'}
        <span class="mono block font-medium text-fg">{str(r.item, 'id')}</span>
        <span class="block text-[13px] text-muted">{str(r.item, 'client_secret_file') ? 'Confidential client' : 'Public client (PKCE only)'}</span>
      {:else if c.id === 'health'}
        <StatusBadge tone={oidcHealth(st).tone} text={oidcHealth(st).text} />
        {#if st?.provider?.last_error}<span class="block max-w-[22rem] truncate text-[13px] text-bad" title={st.provider.last_error}>{st.provider.last_error}</span>{/if}
      {:else if c.id === 'issuer'}<span class="mono block max-w-[24rem] truncate" title={str(r.item, 'issuer')}>{str(r.item, 'issuer')}</span>
      {:else if c.id === 'sessions'}
        {#if st}<span class="tabular-nums">{st.sessions.toLocaleString('en-US')}</span><span class="block text-[13px] text-muted">{st.logins.toLocaleString('en-US')} logins · {st.failed_logins.toLocaleString('en-US')} failed</span>{:else}<span class="text-faint">—</span>{/if}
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

<Modal bind:open dirty={owner && dirty} size="lg" title={editing ? `${owner ? 'Edit' : 'OIDC client'} ${str(editing.item, 'id')}` : 'Add OIDC client'}
  description={owner ? 'Saved as a new configuration version right away.' : 'Read-only: only owners change OIDC clients.'}>
  <form class="flex flex-col gap-3.5" onsubmit={save} novalidate>
    {#if live}
      <dl class="facts rounded-lg border border-line px-3 py-2">
        <dt>State</dt><dd><StatusBadge tone={oidcHealth(live).tone} text={oidcHealth(live).text} /></dd>
        <dt>Discovery</dt><dd>{live.discovered ? 'Done' : 'Not yet'}{#if live.provider?.jwks_url}<span class="mono ml-1 break-all text-muted">{live.provider.jwks_url}</span>{/if}</dd>
        <dt>Sessions</dt><dd class="tabular-nums">{live.sessions.toLocaleString('en-US')} active · {live.used_logins.toLocaleString('en-US')} used logins remembered</dd>
        <dt>Logins</dt><dd class="tabular-nums">{live.logins.toLocaleString('en-US')} completed · {live.failed_logins.toLocaleString('en-US')} failed</dd>
        <dt>Confirmed</dt><dd class="tabular-nums">{live.renewals.toLocaleString('en-US')} times at the provider · {live.ended_by_provider.toLocaleString('en-US')} sessions ended by it</dd>
        {#if live.provider?.last_error}<dt>Last error</dt><dd class="text-bad">{live.provider.last_error}</dd>{/if}
      </dl>
    {/if}
    <fieldset class="m-0 flex min-w-0 flex-col gap-3.5 border-0 p-0" disabled={!owner}>
      <div class="grid gap-3.5 sm:grid-cols-2">
        <Field id="oc-id" label="Id" error={err('id')} hint="Routes name the client by this id; also part of the cookie names."><input id="oc-id" class="input mono" bind:value={f.id} autocomplete="off" spellcheck="false" aria-invalid={!!shown.id} /></Field>
        <Field id="oc-tenant" label="Tenant" error={err('tenant')} hint="Optional: only routes of this tenant may use it."><input id="oc-tenant" class="input mono" bind:value={f.tenant} autocomplete="off" spellcheck="false" aria-invalid={!!shown.tenant} /></Field>
      </div>
      <Field id="oc-issuer" label="Issuer" error={err('issuer')} hint="https://, no query. Endpoints and keys are discovered from <issuer>/.well-known/openid-configuration, which must name exactly this issuer.">
        <input id="oc-issuer" class="input mono" bind:value={f.issuer} autocomplete="off" spellcheck="false" inputmode="url" aria-invalid={!!shown.issuer} />
      </Field>
      <div class="grid gap-3.5 sm:grid-cols-2">
        <Field id="oc-client" label="Client id" error={err('client_id')} hint="Also the ID token's required audience."><input id="oc-client" class="input mono" bind:value={f.client_id} autocomplete="off" spellcheck="false" aria-invalid={!!shown.client_id} /></Field>
        <Field id="oc-auth" label="Client authentication">
          <select id="oc-auth" class="input" bind:value={f.client_auth} disabled={!f.client_secret_file.trim()}>
            <option value="basic">HTTP Basic (client_secret_basic)</option>
            <option value="post">In the form (client_secret_post)</option>
          </select>
        </Field>
      </div>
      <SecretFileField id="oc-secret" label="Client secret file" bind:value={f.client_secret_file} error={err('client_secret_file')} what="client secret" optional placeholder="/srv/ployrix-gateway/secrets/oidc-secret" />
      <p class="-mt-2 text-xs text-muted">Empty: a public client that relies on PKCE alone.</p>
      <SecretFileField id="oc-cookie" label="Cookie key file" bind:value={f.cookie_key_file} error={err('cookie_key_file')} what="cookie key" optional placeholder="/srv/ployrix-gateway/secrets/oidc-cookie-key" />
      <p class="-mt-2 text-xs text-muted">The file holds 32 to 4096 bytes. Set it so a login that has begun can finish after a restart or on another node. Empty: a random key at each start.</p>
      <Field id="oc-scopes" label="Scopes" error={err('scopes')} hint="One per line; must contain openid. Add email for the e-mail header, and offline_access where the provider needs it to give a refresh token (Entra ID, Okta, Auth0, Authentik).">
        <textarea id="oc-scopes" class="input mono h-16" bind:value={f.scopes} spellcheck="false" autocapitalize="off" aria-invalid={!!shown.scopes}></textarea>
      </Field>
      <div class="grid gap-3.5 sm:grid-cols-3">
        <Field id="oc-redirect" label="Redirect path" error={err('redirect_path')} hint="Empty: /_oidc/callback."><input id="oc-redirect" class="input mono" bind:value={f.redirect_path} placeholder="/_oidc/callback" autocomplete="off" spellcheck="false" aria-invalid={!!shown.redirect_path} /></Field>
        <Field id="oc-logout" label="Logout path" error={err('logout_path')} hint="Empty: /_oidc/logout."><input id="oc-logout" class="input mono" bind:value={f.logout_path} placeholder="/_oidc/logout" autocomplete="off" spellcheck="false" aria-invalid={!!shown.logout_path} /></Field>
        <Field id="oc-after" label="After logout" error={err('post_logout_path')} hint="Empty: /."><input id="oc-after" class="input mono" bind:value={f.post_logout_path} placeholder="/" autocomplete="off" spellcheck="false" aria-invalid={!!shown.post_logout_path} /></Field>
      </div>
      <label class="flex items-start gap-2"><input type="checkbox" class="mt-1" bind:checked={f.provider_logout} /> <span>Log out at the provider too, when it offers that. Otherwise the next visit logs the same user in again without asking.</span></label>
      <Field id="oc-groups" label="Groups claim" error={err('groups_claim')} hint="Where the ID token names the user's groups; dots lead into a claim (realm_access.roles). Empty: groups.">
        <input id="oc-groups" class="input mono" bind:value={f.groups_claim} placeholder="groups" autocomplete="off" spellcheck="false" aria-invalid={!!shown.groups_claim} />
      </Field>
      <p class="rounded-lg border border-line bg-sunken px-3 py-2 text-[13px] text-muted">Register <code class="mono text-fg">{callbackUrl('', f)}</code> at the provider for each host of the routes that use this client{#if f.provider_logout && f.post_logout_path.trim()}, and <code class="mono text-fg">https://&lt;host&gt;{f.post_logout_path.trim()}</code> as the address after a logout{/if}. Routes with a browser login must listen only on https.</p>
      <div class="flex flex-col gap-2">
        <label class="flex items-center gap-2"><input type="checkbox" bind:checked={f.allow_private_addresses} /> Allow private network addresses for the provider's endpoints</label>
        {#if f.allow_private_addresses}<PrivateAddressWarning />{/if}
      </div>
      <details class="rounded-lg border border-line px-3 py-2">
        <summary class="cursor-pointer font-medium">Sessions and tokens</summary>
        <div class="mt-3 flex flex-col gap-3.5">
          <div class="grid gap-3.5 sm:grid-cols-2">
            <Field id="oc-session" label="Session length (seconds)" error={err('session_seconds')} hint="300 to 604800. Empty: 28800 (8 h). With a refresh token the provider is asked at least every hour whether the user may stay."><input id="oc-session" class="input mono" inputmode="numeric" bind:value={f.session_seconds} autocomplete="off" /></Field>
            <Field id="oc-maxs" label="Sessions at most" error={err('max_sessions')} hint="10 to 100000. When full of live sessions a new login is refused (503). Empty: 10000."><input id="oc-maxs" class="input mono" inputmode="numeric" bind:value={f.max_sessions} autocomplete="off" /></Field>
            <Field id="oc-maxsub" label="Sessions per user at most" error={err('max_sessions_per_subject')} hint="1 to 100; a further login ends that user's oldest session. Empty: 5."><input id="oc-maxsub" class="input mono" inputmode="numeric" bind:value={f.max_sessions_per_subject} autocomplete="off" /></Field>
            <Field id="oc-maxp" label="Used logins remembered at most" error={err('max_pending')} hint="10 to 10000 used logins, each remembered for its 10 minutes so a replayed callback is refused. Empty: 1000."><input id="oc-maxp" class="input mono" inputmode="numeric" bind:value={f.max_pending} autocomplete="off" /></Field>
          </div>
          <fieldset class="m-0 min-w-0 border-0 p-0">
            <legend class="label">ID token algorithms</legend>
            <div class="grid grid-cols-3 gap-1.5 sm:grid-cols-5">
              {#each JWT_ALGORITHMS as a (a)}
                <label class="flex items-center gap-2"><input type="checkbox" checked={f.algorithms.includes(a)} onchange={(e) => toggleAlg(a, e.currentTarget.checked)} /><code class="mono">{a}</code></label>
              {/each}
            </div>
            {#if err('algorithms')}<p class="field-error">{err('algorithms')}</p>{/if}
          </fieldset>
          <div class="grid gap-3.5 sm:grid-cols-2">
            <Field id="oc-leeway" label="Clock leeway (seconds)" error={err('leeway')} hint="0 to 300. Empty: 30."><input id="oc-leeway" class="input mono" inputmode="numeric" bind:value={f.leeway} autocomplete="off" /></Field>
            <Field id="oc-ca" label="CA bundle" error={err('ca_bundle')} hint="Optional PEM file for a private CA."><input id="oc-ca" class="input mono" bind:value={f.ca_bundle} autocomplete="off" spellcheck="false" /></Field>
          </div>
        </div>
      </details>
    </fieldset>
    <ErrorBanner message={formError} />
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (open = false)} disabled={busy}>{owner ? 'Cancel' : 'Close'}</button>
      {#if owner}<button type="submit" class="btn btn-primary" disabled={busy}>{busy ? 'Saving…' : 'Save client'}</button>{/if}
    </div>
  </form>
</Modal>
