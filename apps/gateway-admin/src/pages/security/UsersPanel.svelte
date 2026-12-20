<script lang="ts">
  import { onMount } from 'svelte';
  import ConfirmDelete from '../../components/ConfirmDelete.svelte';
  import DataTable from '../../components/DataTable.svelte';
  import ErrorBanner from '../../components/ErrorBanner.svelte';
  import Field from '../../components/Field.svelte';
  import Icon from '../../components/Icon.svelte';
  import Modal from '../../components/Modal.svelte';
  import PasswordInput from '../../components/PasswordInput.svelte';
  import StatusBadge from '../../components/StatusBadge.svelte';
  import { api, errorMessage } from '../../lib/api';
  import { confirmAction, toast } from '../../lib/dialogs.svelte';
  import { dateTime } from '../../lib/format';
  import { Loader } from '../../lib/loader.svelte';
  import { session } from '../../lib/session.svelte';
  import type { Column } from '../../lib/table';
  import { ROLES, type Role, type User } from '../../lib/types';

  const users = new Loader<User[]>(() => api.users());
  onMount(() => void users.run());

  // Owners give and manage every role; everyone else only roles below their own
  // (the server enforces the same). ROLES is ordered from most to least powerful.
  const rank = (r: Role) => ROLES.length - 1 - ROLES.indexOf(r);
  const myRole = $derived(session.me?.user.role ?? 'viewer');
  const grantable = $derived(ROLES.filter((r) => myRole === 'owner' || rank(r) < rank(myRole)));
  const canTouch = (u: User) => u.id !== session.me?.user.id && grantable.includes(u.role);

  let createOpen = $state(false);
  let email = $state('');
  let password = $state('');
  let role = $state<Role>('viewer');
  let formError = $state('');
  let editOpen = $state(false);
  let editing = $state<User | null>(null);
  let editRole = $state<Role>('viewer');
  let deleteOpen = $state(false);
  let toDelete = $state<User | null>(null);

  const createDirty = $derived(createOpen && (email !== '' || password !== '' || role !== 'viewer'));
  const editDirty = $derived(editOpen && editing !== null && editRole !== editing.role);

  function openCreate() {
    email = '';
    password = '';
    role = 'viewer';
    formError = '';
    createOpen = true;
  }
  async function create(e: SubmitEvent) {
    e.preventDefault();
    formError = '';
    try {
      await api.createUser(email.trim(), password, role);
      createOpen = false;
      toast(`Created ${email.trim()}. They set up two-factor at first sign-in.`);
      await users.run(true);
    } catch (err) {
      formError = errorMessage(err);
    }
  }
  async function saveRole(e: SubmitEvent) {
    e.preventDefault();
    if (!editing) return;
    formError = '';
    try {
      await api.updateUser(editing.id, { role: editRole });
      toast('Role changed; their sessions were ended.');
      editOpen = false;
      await users.run(true);
    } catch (err) {
      formError = errorMessage(err);
    }
  }
  async function act(title: string, message: string, confirmLabel: string, run: () => Promise<unknown>, danger = true) {
    if (!(await confirmAction({ title, message, confirmLabel, danger }))) return;
    try {
      await run();
      await users.run(true);
    } catch (err) {
      toast(errorMessage(err), 'error');
    }
  }
  async function remove() {
    if (!toDelete) return;
    await api.deleteUser(toDelete.id);
    toast(`Deleted ${toDelete.email}.`);
    await users.run(true);
  }

  const cols: Column<User>[] = [
    { id: 'email', label: 'Email', sort: (u) => u.email, class: 'whitespace-nowrap' },
    { id: 'role', label: 'Role', sort: (u) => rank(u.role), class: 'whitespace-nowrap' },
    { id: 'mfa', label: 'Two-factor', sort: (u) => Number(u.mfa_enabled), class: 'hidden md:table-cell' },
    { id: 'status', label: 'Status', sort: (u) => Number(u.disabled) },
    { id: 'created', label: 'Created', sort: (u) => u.created_at, class: 'hidden whitespace-nowrap 2xl:table-cell' },
    { id: 'actions', label: '', end: true },
  ];
</script>

<DataTable label="Users" rows={users.data ?? []} columns={cols} key={(u) => String(u.id)} text={(u) => `${u.email} ${u.role}`} searchPlaceholder="Search users…"
  loading={users.loading && !users.data} error={users.data ? '' : users.message} onretry={() => users.run()} empty={{ icon: 'users', title: 'No users' }}>
  {#snippet toolbar()}
    <button class="btn btn-sm btn-primary ml-auto" onclick={openCreate}><Icon name="plus" class="size-3.5" />New user</button>
  {/snippet}
  {#snippet cell(u, c)}
    {#if c.id === 'email'}<span class="break-words">{u.email}</span>{#if u.id === session.me?.user.id}<span class="chip ml-2">you</span>{/if}
    {:else if c.id === 'role'}<span class="capitalize">{u.role}</span>
    {:else if c.id === 'mfa'}<StatusBadge tone={u.mfa_enabled ? 'ok' : 'warn'} text={u.mfa_enabled ? 'Enrolled' : 'Not set up'} />
    {:else if c.id === 'status'}<StatusBadge tone={u.disabled ? 'bad' : 'ok'} text={u.disabled ? 'Disabled' : 'Active'} />
    {:else if c.id === 'created'}{dateTime(u.created_at)}
    {:else if canTouch(u)}
      <span class="inline-flex flex-wrap justify-end gap-1.5">
        <button class="btn btn-sm" onclick={() => ((editing = u), (editRole = u.role), (formError = ''), (editOpen = true))}>Role</button>
        <button class="btn btn-sm" onclick={() => act(u.disabled ? 'Enable account' : 'Disable account', u.disabled ? `Let ${u.email} sign in again?` : `${u.email} is signed out and cannot sign in until enabled.`, u.disabled ? 'Enable' : 'Disable', () => api.updateUser(u.id, { disabled: !u.disabled }), !u.disabled)}>{u.disabled ? 'Enable' : 'Disable'}</button>
        <button class="btn btn-sm" onclick={() => act('Reset two-factor', `Remove the authenticator of ${u.email}? They must set up a new one at the next sign-in.`, 'Reset 2FA', () => api.updateUser(u.id, { reset_mfa: true }))}>Reset 2FA</button>
        <button class="btn btn-sm" onclick={() => act('End sessions', `Sign ${u.email} out everywhere?`, 'End sessions', () => api.revokeUserSessions(u.id))}>Sign out</button>
        <button class="btn btn-sm btn-danger" onclick={() => ((toDelete = u), (deleteOpen = true))}>Delete</button>
      </span>
    {/if}
  {/snippet}
</DataTable>

<Modal bind:open={createOpen} dirty={createDirty} title="New user" description="They set up two-factor authentication at their first sign-in.">
  <form class="flex flex-col gap-3.5" onsubmit={create} novalidate>
    <Field id="user-email" label="Email"><input id="user-email" class="input" type="email" bind:value={email} required /></Field>
    <Field id="user-pw" label="Initial password" hint="At least 12 characters. Share it safely.">
      <PasswordInput id="user-pw" autocomplete="new-password" bind:value={password} required />
    </Field>
    <Field id="user-role" label="Role">
      <select id="user-role" class="input" bind:value={role}>{#each grantable as r (r)}<option value={r}>{r}</option>{/each}</select>
    </Field>
    <ErrorBanner message={formError} />
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (createOpen = false)}>Cancel</button>
      <button type="submit" class="btn btn-primary" disabled={!email || !password}>Create user</button>
    </div>
  </form>
</Modal>

<Modal bind:open={editOpen} dirty={editDirty} size="sm" title="Role of {editing?.email ?? ''}" description="Changing the role ends all their sessions.">
  <form class="flex flex-col gap-3.5" onsubmit={saveRole} novalidate>
    <Field id="edit-role" label="Role">
      <select id="edit-role" class="input" bind:value={editRole}>{#each grantable as r (r)}<option value={r}>{r}</option>{/each}</select>
    </Field>
    <ErrorBanner message={formError} />
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (editOpen = false)}>Cancel</button>
      <button type="submit" class="btn btn-primary" disabled={editRole === editing?.role}>Save</button>
    </div>
  </form>
</Modal>

{#if toDelete}
  <ConfirmDelete bind:open={deleteOpen} name={toDelete.email} what="account" consequence="The account and its sessions and API tokens are removed." onconfirm={remove} />
{/if}
