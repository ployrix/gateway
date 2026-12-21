<script lang="ts">
  import { onMount } from 'svelte';
  import DataTable from '../../components/DataTable.svelte';
  import ErrorBanner from '../../components/ErrorBanner.svelte';
  import Field from '../../components/Field.svelte';
  import Icon from '../../components/Icon.svelte';
  import Modal from '../../components/Modal.svelte';
  import SecretReveal from '../../components/SecretReveal.svelte';
  import StatusBadge, { type Tone } from '../../components/StatusBadge.svelte';
  import { api, errorMessage } from '../../lib/api';
  import { confirmAction, toast } from '../../lib/dialogs.svelte';
  import { dateTime, nowSecs } from '../../lib/format';
  import { Loader } from '../../lib/loader.svelte';
  import { scopeLabel } from '../../lib/scopes';
  import { session } from '../../lib/session.svelte';
  import type { Column } from '../../lib/table';
  import { PERMISSIONS, type ApiToken, type Permission } from '../../lib/types';

  const tokens = new Loader<ApiToken[]>(() => api.tokens());
  onMount(() => void tokens.run());

  const mine = $derived(PERMISSIONS.filter((p) => session.can(p)));
  let createOpen = $state(false);
  let name = $state('');
  let days = $state(30);
  let scopes = $state<Permission[]>(['read']);
  let formError = $state('');
  let freshOpen = $state(false);
  let fresh = $state<{ name: string; token: string; expires: number } | null>(null);

  const createDirty = $derived(createOpen && (name !== '' || days !== 30 || scopes.length !== 1 || scopes[0] !== 'read'));

  function openCreate() {
    name = '';
    days = 30;
    scopes = ['read'];
    formError = '';
    createOpen = true;
  }
  function toggle(p: Permission, on: boolean) {
    scopes = on ? [...scopes, p] : scopes.filter((s) => s !== p);
  }
  async function create(e: SubmitEvent) {
    e.preventDefault();
    formError = '';
    try {
      const r = await api.createToken(name.trim(), scopes, days);
      fresh = { name: name.trim(), token: r.token, expires: r.expires_at };
      createOpen = false;
      freshOpen = true;
      await tokens.run(true);
    } catch (err) {
      formError = errorMessage(err);
    }
  }
  async function revoke(t: ApiToken) {
    if (!(await confirmAction({ title: `Revoke “${t.name}”?`, message: 'Anything using this token stops working.', confirmLabel: 'Revoke', danger: true }))) return;
    try {
      await api.revokeToken(t.id);
      toast(`Token ${t.name} revoked.`);
      await tokens.run(true);
    } catch (err) {
      toast(errorMessage(err), 'error');
    }
  }
  const tokenState = (t: ApiToken): [Tone, string] =>
    t.revoked_at ? ['bad', 'Revoked'] : t.expires_at && t.expires_at < nowSecs() ? ['warn', 'Expired'] : ['ok', 'Active'];

  const cols: Column<ApiToken>[] = [
    { id: 'name', label: 'Name', sort: (t) => t.name },
    { id: 'owner', label: 'Owner', sort: (t) => t.owner, class: 'hidden md:table-cell whitespace-nowrap' },
    { id: 'scopes', label: 'Scopes', class: 'hidden sm:table-cell' },
    { id: 'state', label: 'State', sort: (t) => tokenState(t)[1], class: 'whitespace-nowrap' },
    { id: 'expires', label: 'Expires', sort: (t) => t.expires_at, class: 'hidden lg:table-cell whitespace-nowrap' },
    { id: 'used', label: 'Last used', sort: (t) => t.last_used_at, class: 'hidden lg:table-cell whitespace-nowrap' },
    { id: 'actions', label: '', end: true },
  ];
</script>

<DataTable label="API tokens" rows={tokens.data ?? []} columns={cols} key={(t) => String(t.id)} text={(t) => `${t.name} ${t.owner}`} searchPlaceholder="Search tokens…"
  loading={tokens.loading && !tokens.data} error={tokens.data ? '' : tokens.message} onretry={() => tokens.run()} empty={{ icon: 'key', title: 'No API tokens', text: 'Create a token with the narrowest scope your automation needs.' }}>
  {#snippet toolbar()}
    <button class="btn btn-sm btn-primary ml-auto" onclick={openCreate}><Icon name="plus" class="size-3.5" />New token</button>
  {/snippet}
  {#snippet cell(t, c)}
    {#if c.id === 'name'}<span class="break-words">{t.name}</span>
    {:else if c.id === 'owner'}<span class="break-words">{t.owner}</span>
    {:else if c.id === 'scopes'}{#each t.scopes as s (s)}<span class="chip mr-1 font-mono">{s}</span>{/each}
    {:else if c.id === 'state'}{const [tone, label] = $derived(tokenState(t))}<StatusBadge {tone} text={label} />
    {:else if c.id === 'expires'}{dateTime(t.expires_at)}
    {:else if c.id === 'used'}{dateTime(t.last_used_at)}
    {:else if !t.revoked_at}<button class="btn btn-sm btn-danger" onclick={() => revoke(t)}>Revoke</button>{/if}
  {/snippet}
</DataTable>

<Modal bind:open={createOpen} dirty={createDirty} title="Create an API token" description="Shown once on creation. Prefer the narrowest scopes.">
  <form class="flex flex-col gap-3.5" onsubmit={create} novalidate>
    <Field id="tok-name" label="Token name"><input id="tok-name" class="input" bind:value={name} required maxlength="80" autocomplete="off" /></Field>
    <Field id="tok-days" label="Expires after (days)" hint="1 to 365. Tokens always expire.">
      <input id="tok-days" class="input w-32!" type="number" min="1" max="365" bind:value={days} required />
    </Field>
    <fieldset>
      <legend class="label">Scopes</legend>
      <div class="grid gap-1.5 sm:grid-cols-2">
        {#each mine as p (p)}
          <label class="flex items-center gap-2"><input type="checkbox" aria-label={scopeLabel(p)} checked={scopes.includes(p)} onchange={(e) => toggle(p, e.currentTarget.checked)} /><code class="mono">{p}</code></label>
        {/each}
      </div>
    </fieldset>
    <ErrorBanner message={formError} />
    <div class="flex justify-end gap-2 border-t border-line pt-3">
      <button type="button" class="btn" onclick={() => (createOpen = false)}>Cancel</button>
      <button type="submit" class="btn btn-primary" disabled={!name.trim() || scopes.length === 0}>Create token</button>
    </div>
  </form>
</Modal>

<Modal bind:open={freshOpen} title="API token “{fresh?.name ?? ''}”" dismissable={false} description="Copy this token now. It is hashed on the server and will never be shown again.">
  {#if fresh}
    <div class="flex flex-col gap-3.5">
      <SecretReveal id="tok-value" label="Secret token" value={fresh.token} what="API token" />
      <p class="text-xs text-muted">Expires {dateTime(fresh.expires)}.</p>
      <div class="flex justify-end"><button class="btn btn-primary" onclick={() => ((freshOpen = false), (fresh = null))}>Done</button></div>
    </div>
  {/if}
</Modal>
