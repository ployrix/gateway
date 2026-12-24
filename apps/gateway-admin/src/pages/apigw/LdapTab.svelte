<script lang="ts">
  import DataTable from '../../components/DataTable.svelte';
  import ErrorBanner from '../../components/ErrorBanner.svelte';
  import Field from '../../components/Field.svelte';
  import Icon from '../../components/Icon.svelte';
  import Modal from '../../components/Modal.svelte';
  import StatusBadge from '../../components/StatusBadge.svelte';
  import type { ProvidersStore } from '../../lib/apigw.svelte';
  import { confirmAction, toast } from '../../lib/dialogs.svelte';
  import { str, strs, type Item } from '../../lib/gwconfig';
  import { ACTIVE_DIRECTORY, allIds, formToLdap, introspectionHealth, itemErrors, ldapReadable, ldapToForm, usesOf, validateLdap, type LdapForm } from '../../lib/idproviders';
  import type { Column } from '../../lib/table';
  import { hasErrors } from '../../lib/validation';
  import SecretFileField from './SecretFileField.svelte';

  // LDAP directories (OpenLDAP, Active Directory, …) that check visitors' names and passwords.
  let { store, owner }: { store: ProvidersStore; owner: boolean } = $props();

  type Row = { index: number; item: Item };
  const rows = $derived<Row[]>(store.listOf('ldap_directories').map((item, index) => ({ index, item })));
  const statusOf = (id: string) => store.status?.ldap_directories?.find((s) => s.id === id);

  let open = $state(false);
  let editing = $state<Row | null>(null);
  let f = $state<LdapForm>(ldapToForm(null));
  let opened = $state('');
  let tried = $state(false);
  let server = $state<Record<string, string>>({});
  let formError = $state('');
  let busy = $state(false);
  const taken = $derived(allIds(store.doc).filter((id) => id !== (editing ? str(editing.item, 'id') : null)));
  const errors = $derived(validateLdap(f, taken));
  const shown = $derived<Record<string, string>>({ ...(tried ? errors : {}), ...server });
  const err = (k: string) => shown[k] ?? '';
  const dirty = $derived(open && JSON.stringify(f) !== opened);
  const live = $derived(editing ? statusOf(str(editing.item, 'id')) : undefined);
  const FIELDS = Object.keys(ldapToForm(null));

  function edit(row: Row | null) {
    editing = row;
    f = ldapToForm(row?.item ?? null);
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
    const r = await store.save(formToLdap(editing?.item ?? null, f), index, 'ldap_directories');
    busy = false;
    if (r.ok) {
      open = false;
      toast(`LDAP directory ${f.id.trim()} saved as configuration version ${r.value}.`);
      return;
    }
    if (r.failure.kind === 'invalid') {
      const { errors: fe, rest } = itemErrors(r.failure.problems, 'ldap_directories', index ?? rows.length, FIELDS);
      server = fe;
      formError = rest.length ? `The gateway refused the configuration: ${rest.map((p) => (p.path ? `${p.path}: ${p.message}` : p.message)).join('; ')}` : '';
    } else if (r.failure.kind === 'error') formError = r.failure.message;
    else open = false;
  }
  async function remove(row: Row) {
    const id = str(row.item, 'id');
    const uses = usesOf(store.doc, 'ldap_directories', id);
    if (uses.routes.length || uses.consumers.length) {
      await confirmAction({
        title: `Directory ${id} is in use`,
        message: [uses.routes.length ? `Routes ${uses.routes.join(', ')} check passwords with it.` : '', uses.consumers.length ? `Consumers ${uses.consumers.join(', ')} have subjects of it.` : ''].filter(Boolean).join(' ') + ' Remove those first.',
        confirmLabel: 'OK',
      });
      return;
    }
    if (!(await confirmAction({ title: `Remove LDAP directory ${id}?`, message: 'The gateway forgets it. Its password file stays on disk.', confirmLabel: 'Remove directory', danger: true }))) return;
    busy = true;
    const r = await store.remove(row.index, 'ldap_directories');
    busy = false;
    if (r.ok) toast(`LDAP directory ${id} removed.`);
    else if (r.failure.kind === 'invalid' || r.failure.kind === 'error') toast(r.failure.message, 'error');
  }

  const cols: Column<Row>[] = [
    { id: 'id', label: 'Directory', sort: (r) => str(r.item, 'id') },
    { id: 'health', label: 'State' },
    { id: 'urls', label: 'Servers', class: 'hidden md:table-cell' },
    { id: 'calls', label: 'Sign-ins', sort: (r) => statusOf(str(r.item, 'id'))?.calls ?? -1, end: true, class: 'hidden sm:table-cell' },
    { id: 'tenant', label: 'Tenant', sort: (r) => str(r.item, 'tenant'), class: 'hidden lg:table-cell' },
    { id: 'actions', label: '', end: true },
  ];
</script>

<div class="flex flex-col gap-3">
  <div class="flex flex-wrap items-center justify-between gap-3">
    <p class="text-muted">Names and passwords of your own directory in front of a route: OpenLDAP, Active Directory and others that speak LDAP.</p>
    {#if owner}<button class="btn btn-sm btn-primary" onclick={() => edit(null)}><Icon name="plus" class="size-3.5" />Add LDAP directory</button>{/if}
  </div>
  <DataTable label="LDAP directories" {rows} columns={cols} key={(r) => `${r.index}-${str(r.item, 'id')}`} text={(r) => `${str(r.item, 'id')} ${strs(r.item, 'urls').join(' ')} ${str(r.item, 'tenant')}`} searchPlaceholder="Search directories…"
    loading={store.loader.loading && !store.loader.data} error={store.loader.data ? '' : store.loader.message} onretry={() => store.loader.run()}
    empty={{ icon: 'users', title: 'No LDAP directories', text: owner ? 'Add your directory to let its users sign in to routes with their own password.' : 'An owner adds LDAP directories.' }}>
    {#snippet cell(r, c)}
      {const st = $derived(statusOf(str(r.item, 'id')))}
      {#if c.id === 'id'}
        <span class="mono block font-medium text-fg">{str(r.item, 'id')}</span>
        <span class="block text-[13px] text-muted">{str(r.item, 'user_dn') ? 'Signs in by name' : str(r.item, 'bind_dn') ? 'Looks users up' : 'Looks users up without an account'}</span>
      {:else if c.id === 'health'}
        <StatusBadge tone={introspectionHealth(st).tone} text={introspectionHealth(st).text} />
        {#if st?.last_error}<span class="block max-w-[22rem] truncate text-[13px] text-bad" title={st.last_error}>{st.last_error}</span>{/if}
      {:else if c.id === 'urls'}
        {#each strs(r.item, 'urls') as u (u)}<span class="mono block max-w-[24rem] truncate" title={u}>{u}</span>{/each}
      {:else if c.id === 'calls'}
        {#if st}<span class="tabular-nums">{st.calls.toLocaleString('en-US')}</span><span class="block text-[13px] text-muted">{st.refused.toLocaleString('en-US')} refused</span>{:else}<span class="text-faint">—</span>{/if}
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

<Modal bind:open dirty={owner && dirty} size="lg" title={editing ? `${owner ? 'Edit' : 'LDAP directory'} ${str(editing.item, 'id')}` : 'Add LDAP directory'}
  description={owner ? 'Saved as a new configuration version right away.' : 'Read-only: only owners change LDAP directories.'}>
  <form class="flex flex-col gap-3.5" onsubmit={save} novalidate>
    {#if live}
      <dl class="facts rounded-lg border border-line px-3 py-2">
        <dt>State</dt><dd><StatusBadge tone={introspectionHealth(live).tone} text={introspectionHealth(live).text} /></dd>
        <dt>Asked</dt><dd class="tabular-nums">{live.calls.toLocaleString('en-US')} times · {live.refused.toLocaleString('en-US')} refused · {live.failures.toLocaleString('en-US')} failed</dd>
        <dt>Remembered</dt><dd class="tabular-nums">{live.cached.toLocaleString('en-US')} sign-ins now · used {live.cache_hits.toLocaleString('en-US')} times</dd>
        {#if live.last_error}<dt>Last error</dt><dd class="text-bad">{live.last_error}</dd>{/if}
      </dl>
    {/if}
    <fieldset class="m-0 flex min-w-0 flex-col gap-3.5 border-0 p-0" disabled={!owner}>
      <div class="grid gap-3.5 sm:grid-cols-2">
        <Field id="ld-id" label="Id" error={err('id')} hint="Routes name the directory by this id."><input id="ld-id" class="input mono" bind:value={f.id} autocomplete="off" spellcheck="false" aria-invalid={!!shown.id} /></Field>
        <Field id="ld-tenant" label="Tenant" error={err('tenant')} hint="Optional: only routes of this tenant may use it."><input id="ld-tenant" class="input mono" bind:value={f.tenant} autocomplete="off" spellcheck="false" aria-invalid={!!shown.tenant} /></Field>
      </div>
      <Field id="ld-urls" label="Servers" error={err('urls')} hint="One per line, up to 4 of the same directory; the next one is asked when one cannot be reached. ldaps://dc1.example.com, or ldap://… which is encrypted with StartTLS first.">
        <textarea id="ld-urls" class="input mono h-16" bind:value={f.urls} spellcheck="false" autocapitalize="off" placeholder="ldaps://dc1.example.com" aria-invalid={!!shown.urls}></textarea>
      </Field>
      <div class="flex flex-col gap-2">
        <label class="flex items-start gap-2"><input type="checkbox" class="mt-1" bind:checked={f.start_tls} /> <span>Encrypt <code class="mono">ldap://</code> servers with StartTLS</span></label>
        {#if err('start_tls')}<p class="field-error">{err('start_tls')}</p>{/if}
        {#if ldapReadable(f)}
          <p class="flex items-start gap-2 rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="alert">
            <Icon name="alert" class="mt-0.5 size-4 shrink-0 text-warn" />
            <span>Passwords cross the network readable. The gateway does this only for private addresses.</span>
          </p>
        {/if}
      </div>
      <Field id="ld-ca" label="CA bundle" error={err('ca_bundle')} hint="Optional PEM file on the gateway host with your own CA; it alone is trusted then. The server's certificate must be signed by it, not be the CA itself.">
        <input id="ld-ca" class="input mono" bind:value={f.ca_bundle} autocomplete="off" spellcheck="false" placeholder="/srv/ployrix-gateway/ldap-ca.pem" aria-invalid={!!shown.ca_bundle} />
      </Field>

      <fieldset class="m-0 min-w-0 border-0 p-0">
        <legend class="label">How a visitor is signed in</legend>
        <div class="flex flex-col gap-1">
          <label class="flex items-start gap-2"><input type="radio" class="mt-1" name="ld-mode" value="search" bind:group={f.mode} /> <span>Look the user up, then try their password</span></label>
          <label class="flex items-start gap-2"><input type="radio" class="mt-1" name="ld-mode" value="direct" bind:group={f.mode} /> <span>Try the password under a name made from what they typed (no account needed)</span></label>
        </div>
      </fieldset>
      {#if f.mode === 'search'}
        <Field id="ld-bind" label="Account that looks users up" error={err('bind_dn')} hint="A read-only account of the directory. Empty: the directory is asked without signing in, where it allows that.">
          <input id="ld-bind" class="input mono" bind:value={f.bind_dn} autocomplete="off" spellcheck="false" placeholder="cn=gateway,ou=services,dc=example,dc=com" aria-invalid={!!shown.bind_dn} />
        </Field>
        <SecretFileField id="ld-pw" label="Its password file" bind:value={f.bind_password_file} error={err('bind_password_file')} what="account's password" optional placeholder="/srv/ployrix-gateway/secrets/ldap-password" />
      {:else}
        <Field id="ld-userdn" label="Name to sign in with" error={err('user_dn')} hint={'{user} is what the visitor typed: uid={user},ou=people,dc=example,dc=com, or {user}@corp.example.com for Active Directory.'}>
          <input id="ld-userdn" class="input mono" bind:value={f.user_dn} autocomplete="off" spellcheck="false" placeholder={'uid={user},ou=people,dc=example,dc=com'} aria-invalid={!!shown.user_dn} />
        </Field>
      {/if}
      <Field id="ld-base" label="Users are below" error={err('base_dn')} hint={f.mode === 'direct' ? 'Needed with a login name such as {user}@corp.example.com; optional otherwise.' : 'Everything below this entry is searched.'}>
        <input id="ld-base" class="input mono" bind:value={f.base_dn} autocomplete="off" spellcheck="false" placeholder="ou=people,dc=example,dc=com" aria-invalid={!!shown.base_dn} />
      </Field>
      <div class="grid gap-3.5 sm:grid-cols-2">
        <Field id="ld-filter" label="User filter" error={err('user_filter')} hint={'Must match one entry at most. Empty: (uid={user}).'}><input id="ld-filter" class="input mono" bind:value={f.user_filter} autocomplete="off" spellcheck="false" placeholder={'(uid={user})'} aria-invalid={!!shown.user_filter} /></Field>
        <Field id="ld-attr" label="Name attribute" error={err('user_attribute')} hint="Names the user to the application, in limits and in quotas. Empty: uid."><input id="ld-attr" class="input mono" bind:value={f.user_attribute} autocomplete="off" spellcheck="false" placeholder="uid" aria-invalid={!!shown.user_attribute} /></Field>
      </div>
      <div><button type="button" class="btn btn-sm" onclick={() => Object.assign(f, ACTIVE_DIRECTORY)}>Fill in for Active Directory</button></div>

      <details class="rounded-lg border border-line px-3 py-2" open={!!(f.group_base_dn || err('group_filter') || err('group_attribute'))}>
        <summary class="cursor-pointer font-medium">Groups, e-mail and timing</summary>
        <div class="mt-3 flex flex-col gap-3.5">
          <div class="grid gap-3.5 sm:grid-cols-2">
            <Field id="ld-gattr" label="Groups attribute" error={err('group_attribute')} hint="Of the user's entry. Empty: memberOf."><input id="ld-gattr" class="input mono" bind:value={f.group_attribute} autocomplete="off" spellcheck="false" placeholder="memberOf" aria-invalid={!!shown.group_attribute} /></Field>
            <Field id="ld-mail" label="E-mail attribute" error={err('email_attribute')} hint="Empty: mail."><input id="ld-mail" class="input mono" bind:value={f.email_attribute} autocomplete="off" spellcheck="false" placeholder="mail" aria-invalid={!!shown.email_attribute} /></Field>
          </div>
          <Field id="ld-gbase" label="Look groups up below" error={err('group_base_dn')} hint="For directories that keep no list of groups with the user (OpenLDAP without the memberof overlay). Used instead of the attribute.">
            <input id="ld-gbase" class="input mono" bind:value={f.group_base_dn} autocomplete="off" spellcheck="false" placeholder="ou=groups,dc=example,dc=com" aria-invalid={!!shown.group_base_dn} />
          </Field>
          <Field id="ld-gfilter" label="Group filter" error={err('group_filter')} hint={"{dn} is the user's entry, {user} their name. Empty: groups that list them as member, uniqueMember or memberUid. Groups within groups in Active Directory: (member:1.2.840.113556.1.4.1941:={dn})."}>
            <input id="ld-gfilter" class="input mono" bind:value={f.group_filter} autocomplete="off" spellcheck="false" disabled={!f.group_base_dn.trim()} aria-invalid={!!shown.group_filter} />
          </Field>
          <div class="grid gap-3.5 sm:grid-cols-2">
            <Field id="ld-cache" label="Remember a sign-in (seconds)" error={err('cache_seconds')} hint="0 to 3600: how long a changed password or a disabled account may still get in. Empty: 60."><input id="ld-cache" class="input mono" inputmode="numeric" bind:value={f.cache_seconds} autocomplete="off" aria-invalid={!!shown.cache_seconds} /></Field>
            <Field id="ld-timeout" label="Longest wait (ms)" error={err('timeout_ms')} hint="100 to 30000, over all servers together. Empty: 5000."><input id="ld-timeout" class="input mono" inputmode="numeric" bind:value={f.timeout_ms} autocomplete="off" aria-invalid={!!shown.timeout_ms} /></Field>
          </div>
        </div>
      </details>
    </fieldset>
    <ErrorBanner message={formError} />
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (open = false)} disabled={busy}>{owner ? 'Cancel' : 'Close'}</button>
      {#if owner}<button type="submit" class="btn btn-primary" disabled={busy}>{busy ? 'Saving…' : 'Save directory'}</button>{/if}
    </div>
  </form>
</Modal>
