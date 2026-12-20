<script lang="ts">
  import { onMount } from 'svelte';
  import DataTable from '../../components/DataTable.svelte';
  import ErrorBanner from '../../components/ErrorBanner.svelte';
  import Field from '../../components/Field.svelte';
  import Modal from '../../components/Modal.svelte';
  import { api, errorMessage } from '../../lib/api';
  import { confirmAction, toast } from '../../lib/dialogs.svelte';
  import { dateTime, relative } from '../../lib/format';
  import { Loader } from '../../lib/loader.svelte';
  import type { Column } from '../../lib/table';
  import type { PasskeyInfo, PasskeyList } from '../../lib/types';
  import { creationOptions, passkeysSupported, promptError, registrationJson } from '../../lib/webauthn';

  const list = new Loader<PasskeyList>(() => api.passkeys());
  onMount(() => void list.run());

  const supported = passkeysSupported();
  let adding = $state(false);
  let name = $state('');
  let error = $state('');
  let busy = $state(false);

  const full = $derived((list.data?.passkeys.length ?? 0) >= (list.data?.max ?? 10));
  const blocked = $derived(list.data?.unavailable ?? (supported ? null : 'This browser does not support passkeys.'));

  function open() {
    name = '';
    error = '';
    adding = true;
  }

  async function add(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    error = '';
    try {
      const options = await api.passkeyBegin();
      let cred: Credential | null;
      try {
        cred = await navigator.credentials.create(creationOptions(options));
      } catch (err) {
        error = promptError(err);
        return;
      }
      if (!cred) {
        error = 'No passkey was created.';
        return;
      }
      await api.passkeyFinish(name.trim(), registrationJson(cred as PublicKeyCredential));
      adding = false;
      toast(`Passkey “${name.trim()}” added.`);
      await list.run(true);
    } catch (err) {
      error = errorMessage(err);
    } finally {
      busy = false;
    }
  }

  async function remove(k: PasskeyInfo) {
    if (!(await confirmAction({ title: `Remove “${k.name}”?`, message: 'This passkey can no longer be used to sign in. Your authenticator app and recovery codes keep working.', confirmLabel: 'Remove', danger: true }))) return;
    try {
      await api.removePasskey(k.id);
      toast('Passkey removed.');
      await list.run(true);
    } catch (e) {
      toast(errorMessage(e), 'error');
    }
  }

  const cols: Column<PasskeyInfo>[] = [
    { id: 'name', label: 'Name', sort: (k) => k.name },
    { id: 'added', label: 'Added', sort: (k) => k.created_at, class: 'hidden sm:table-cell whitespace-nowrap' },
    { id: 'used', label: 'Last used', sort: (k) => k.last_used_at ?? 0, class: 'whitespace-nowrap' },
    { id: 'actions', label: '', end: true },
  ];
</script>

<DataTable
  label="Passkeys"
  rows={list.data?.passkeys ?? []}
  columns={cols}
  key={(k) => String(k.id)}
  loading={list.loading && !list.data}
  error={list.data ? '' : list.message}
  onretry={() => list.run()}
  empty={{ title: 'No passkeys', text: blocked ?? 'Sign in with Touch ID, Windows Hello, a phone or a security key instead of typing a code.' }}
>
  {#snippet toolbar()}
    <div class="min-w-0">
      <h2 class="h2">Passkeys</h2>
      <p class="text-xs text-muted">Sign in with your device instead of typing the 6-digit code. Up to {list.data?.max ?? 10}.</p>
    </div>
    <button class="btn btn-sm btn-primary ml-auto" onclick={open} disabled={!!blocked || full} title={blocked ?? (full ? 'Remove a passkey first' : undefined)}>Add passkey</button>
  {/snippet}
  {#snippet cell(k, c)}
    {#if c.id === 'name'}<span class="break-words">{k.name}</span>
    {:else if c.id === 'added'}{dateTime(k.created_at)}
    {:else if c.id === 'used'}{k.last_used_at ? relative(k.last_used_at) : 'never'}
    {:else}<button class="btn btn-sm btn-danger" onclick={() => remove(k)}>Remove</button>{/if}
  {/snippet}
</DataTable>

<Modal bind:open={adding} size="sm" title="Add a passkey" description="Your browser asks you to confirm with your device (fingerprint, face, PIN or security key).">
  <form class="flex flex-col gap-3.5" onsubmit={add} novalidate>
    <Field id="pk-name" label="Name" hint="To recognise it later, e.g. “Work laptop”.">
      <input id="pk-name" class="input" bind:value={name} maxlength="64" autocomplete="off" required />
    </Field>
    <ErrorBanner message={error} />
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (adding = false)}>Cancel</button>
      <button class="btn btn-primary" disabled={busy || !name.trim()}>{busy ? 'Waiting for the device…' : 'Continue'}</button>
    </div>
  </form>
</Modal>
