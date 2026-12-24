<script lang="ts">
  import { onMount } from 'svelte';
  import DataTable from '../../components/DataTable.svelte';
  import Field from '../../components/Field.svelte';
  import Modal from '../../components/Modal.svelte';
  import Panel from '../../components/Panel.svelte';
  import SecretReveal from '../../components/SecretReveal.svelte';
  import StatusBadge from '../../components/StatusBadge.svelte';
  import { api, errorMessage, type NodeState } from '../../lib/api';
  import { confirmAction, toast } from '../../lib/dialogs.svelte';
  import { Loader } from '../../lib/loader.svelte';
  import { addressProblem, certificate, contentState, limitsState, nodeState, remoteNameProblem, syncSummary } from '../../lib/nodes';
  import { session } from '../../lib/session.svelte';
  import type { Column } from '../../lib/table';

  // Further gateway nodes this panel feeds. Local nodes are added on the panel's host
  // (`node add`); remote nodes are invited here and enroll themselves over mutual TLS.
  // Each applied version reaches them one at a time; drift is synced.
  const nodes = new Loader(() => api.nodes());
  const canWrite = $derived(session.can('config_write'));
  const canManage = $derived(session.can('settings'));
  let busy = $state(false);

  let inviting = $state(false);
  let name = $state('');
  let address = $state('');
  let touched = $state(false);
  let issued = $state<{ name: string; code: string; expires_at: number } | null>(null);
  const nameProblem = $derived(remoteNameProblem(name.trim()));
  const addrProblem = $derived(addressProblem(address.trim()));

  onMount(() => {
    void nodes.run();
    const t = setInterval(() => void nodes.run(true), 15_000);
    return () => clearInterval(t);
  });

  const cols: Column<NodeState>[] = [
    { id: 'name', label: 'Node' },
    { id: 'address', label: 'Admin API' },
    { id: 'state', label: 'State' },
    { id: 'revision', label: 'Runs' },
    { id: 'content', label: 'Site content' },
    { id: 'limits', label: 'Limits' },
    { id: 'cert', label: 'Certificate' },
    { id: 'actions', label: '', end: true },
  ];

  function when(t: number): string {
    return new Date(t * 1000).toLocaleString();
  }

  async function sync() {
    busy = true;
    try {
      const r = await api.nodesSync();
      toast(syncSummary(r.steps));
      await nodes.run(true);
    } catch (err) {
      toast(errorMessage(err), 'error');
    } finally {
      busy = false;
    }
  }

  function openInvite() {
    name = '';
    address = '';
    touched = false;
    issued = null;
    inviting = true;
  }

  async function invite(e: SubmitEvent) {
    e.preventDefault();
    touched = true;
    if (nameProblem || addrProblem) return;
    busy = true;
    try {
      issued = await api.nodeInvite(name.trim(), address.trim());
      await nodes.run(true);
    } catch (err) {
      toast(errorMessage(err), 'error');
    } finally {
      busy = false;
    }
  }

  // `invite`: a pending invite (never enrolled), withdrawn.
  async function remove(n: string, kind: 'local' | 'remote' | 'invite') {
    const ok = await confirmAction({
      title: kind === 'invite' ? `Withdraw the invite for ${n}?` : `Remove ${n}?`,
      message:
        kind === 'invite'
          ? 'Its code stops working at once. Nothing was enrolled with it; a new invite is needed to add this node.'
          : kind === 'remote'
            ? 'The panel stops feeding it and revokes its management certificate at once; enrolling it again needs a new invite. The node keeps serving its last configuration.'
            : 'The panel stops feeding it. The node keeps serving its last configuration.',
      confirmLabel: kind === 'invite' ? 'Withdraw' : 'Remove',
      danger: true,
    });
    if (!ok) return;
    try {
      await api.nodeRemove(n);
      toast(kind === 'invite' ? `Withdrew the invite for ${n}.` : `Removed ${n}.`);
      await nodes.run(true);
    } catch (err) {
      toast(errorMessage(err), 'error');
    }
  }
</script>

{#if nodes.data && (nodes.data.nodes.length > 0 || nodes.data.invites.length > 0 || canManage)}
  {const list = $derived(nodes.data.nodes)}
  {const invites = $derived(nodes.data.invites)}
  <Panel title="Gateway nodes" flush>
    {#snippet actions()}
      <span class="text-[13px] text-muted">Running version {nodes.data?.version ?? '—'}</span>
      {#if canWrite && list.some((n) => !n.in_sync)}<button class="btn btn-sm" disabled={busy} onclick={sync}>Sync drifted nodes</button>{/if}
      {#if canManage}<button class="btn btn-sm" onclick={openInvite}>Invite remote node</button>{/if}
    {/snippet}
    {#if list.length > 0}
      <DataTable label="Gateway nodes" rows={list} columns={cols} key={(r) => r.name}>
        {#snippet cell(r, c)}
          {#if c.id === 'name'}
            {r.name}
            <span class="ml-1 text-[12px] text-muted">{r.kind === 'remote' ? 'remote · mTLS' : 'local'}</span>
          {:else if c.id === 'address'}<span class="mono">{r.address}</span>
          {:else if c.id === 'state'}
            {const st = $derived(nodeState(r))}
            <StatusBadge tone={st.tone} text={st.text} />
            {#if r.error}<span class="ml-1 text-[13px] text-muted">{r.error}</span>{/if}
            {#each r.warnings as w (w)}<div class="text-[13px] text-warn">{w}</div>{/each}
          {:else if c.id === 'revision'}<span class="mono">{r.revision ?? '—'}</span>
          {:else if c.id === 'content'}
            {const cs = $derived(contentState(r))}
            {#if cs}
              <StatusBadge tone={cs.tone} text={cs.text} />
              {#if cs.detail}<div class="mono text-[13px] text-muted">{cs.detail}</div>{/if}
            {:else}<span class="text-muted">—</span>{/if}
          {:else if c.id === 'limits'}
            {const ls = $derived(limitsState(r))}
            {#if ls}
              <span title="Whether rate limits and quotas are counted together with the other gateways"><StatusBadge tone={ls.tone} text={ls.text} /></span>
              {#if ls.detail}<div class="text-[13px] text-muted">{ls.detail}</div>{/if}
            {:else}<span class="text-muted">—</span>{/if}
          {:else if c.id === 'cert'}
            {const cert = $derived(certificate(r))}
            {#if cert}<StatusBadge tone={cert.tone} text={cert.text} />{:else}<span class="text-muted">—</span>{/if}
          {:else if canManage}
            <button class="btn btn-sm btn-ghost" aria-label="Remove node {r.name}" onclick={() => remove(r.name, r.kind === 'remote' ? 'remote' : 'local')}>Remove</button>
          {/if}
        {/snippet}
      </DataTable>
    {:else}
      <p class="px-4 py-3 text-[14px] text-muted">
        No further nodes. Invite a remote gateway to feed it every applied version over mutual TLS, or add a gateway on this host with
        <span class="mono">ployrix-gateway-admin node add</span>.
      </p>
    {/if}
    {#if invites.length > 0}
      <div class="border-t border-line px-4 py-2 text-[13px] text-muted">
        {#each invites as i (i.name)}
          <div class="flex flex-wrap items-center gap-2">
            <span>Invite for <b class="text-fg">{i.name}</b> (<span class="mono">{i.address}</span>) waits for enrollment until {when(i.expires_at)}</span>
            {#if canManage}<button class="btn btn-sm btn-ghost" aria-label="Withdraw the invite for {i.name}" onclick={() => remove(i.name, 'invite')}>Withdraw</button>{/if}
          </div>
        {/each}
      </div>
    {/if}
  </Panel>
{/if}

<Modal
  bind:open={inviting}
  title="Invite a remote node"
  description="The node makes its own key; the panel signs a management certificate for it (never a website certificate). The code works once, for 30 minutes."
  dismissable={!busy}
>
  {#if issued}
    <div class="grid gap-3">
      <SecretReveal id="node-invite-code" label="Invite code (shown once)" value={issued.code} what="Invite code" copyLabel="Copy code" />
      <div>
        <p class="label">On the node, run</p>
        <pre class="mono overflow-x-auto rounded-lg border border-line bg-sunken p-2 text-[13px]">ployrix-gateway-admin node enroll --panel {location.origin}/</pre>
        <p class="mt-1 text-[13px] text-muted">
          Paste the code when it asks for it (it is never a command argument, so it stays out of the process list). Then start the gateway with the flags it prints, on a private address. It gets the running version within 30 seconds. Valid until {when(issued.expires_at)}.
        </p>
      </div>
      <div class="flex justify-end"><button class="btn btn-primary" onclick={() => (inviting = false)}>Done</button></div>
    </div>
  {:else}
    <form class="grid gap-3" onsubmit={invite} novalidate>
      <Field id="node-name" label="Node name" error={touched ? (nameProblem ?? '') : ''} hint="Lowercase letters, digits and -. Part of the node's certificate name.">
        <input id="node-name" class="input" bind:value={name} autocomplete="off" spellcheck="false" />
      </Field>
      <Field id="node-address" label="Admin API address" error={touched ? (addrProblem ?? '') : ''} hint="host:port the panel reaches; keep it on a private network.">
        <input id="node-address" class="input mono" bind:value={address} placeholder="10.0.0.12:9901" autocomplete="off" spellcheck="false" />
      </Field>
      <div class="flex justify-end gap-2">
        <button type="button" class="btn" disabled={busy} onclick={() => (inviting = false)}>Cancel</button>
        <button type="submit" class="btn btn-primary" disabled={busy}>Create invite</button>
      </div>
    </form>
  {/if}
</Modal>
