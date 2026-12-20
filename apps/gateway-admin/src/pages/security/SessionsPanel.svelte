<script lang="ts">
  import { onMount } from 'svelte';
  import DataTable from '../../components/DataTable.svelte';
  import { api, errorMessage } from '../../lib/api';
  import { confirmAction, toast } from '../../lib/dialogs.svelte';
  import { dateTime, relative } from '../../lib/format';
  import { Loader } from '../../lib/loader.svelte';
  import type { Column } from '../../lib/table';
  import type { SessionInfo } from '../../lib/types';

  const list = new Loader<SessionInfo[]>(() => api.sessions());
  onMount(() => void list.run());

  async function revoke(s: SessionInfo) {
    try {
      await api.revokeSession(s.id);
      await list.run(true);
    } catch (e) {
      toast(errorMessage(e), 'error');
    }
  }
  async function revokeOthers() {
    if (!(await confirmAction({ title: 'Sign out other sessions?', message: 'Every session except this one is ended.', confirmLabel: 'Sign out others', danger: true }))) return;
    try {
      const r = await api.revokeOthers();
      toast(`Ended ${r.revoked} other session${r.revoked === 1 ? '' : 's'}.`);
      await list.run(true);
    } catch (e) {
      toast(errorMessage(e), 'error');
    }
  }
  const cols: Column<SessionInfo>[] = [
    { id: 'ua', label: 'Browser' },
    { id: 'ip', label: 'Address', sort: (s) => s.ip, class: 'hidden sm:table-cell whitespace-nowrap' },
    { id: 'started', label: 'Started', sort: (s) => s.created_at, class: 'hidden md:table-cell whitespace-nowrap' },
    { id: 'seen', label: 'Last seen', sort: (s) => s.last_seen, class: 'whitespace-nowrap' },
    { id: 'actions', label: '', end: true },
  ];
</script>

<DataTable label="My sessions" rows={list.data ?? []} columns={cols} key={(s) => s.id} loading={list.loading && !list.data} error={list.data ? '' : list.message} onretry={() => list.run()} empty={{ title: 'No sessions' }}>
  {#snippet toolbar()}
    <button class="btn btn-sm ml-auto" onclick={revokeOthers} disabled={(list.data?.length ?? 0) < 2}>Sign out all others</button>
  {/snippet}
  {#snippet cell(s, c)}
    {#if c.id === 'ua'}<span class="break-words">{s.user_agent || 'unknown'}</span>{#if s.current}<span class="chip ml-2">this one</span>{/if}{#if !s.complete}<span class="chip ml-2">signing in</span>{/if}
    {:else if c.id === 'ip'}<span class="mono">{s.ip}</span>
    {:else if c.id === 'started'}{dateTime(s.created_at)}
    {:else if c.id === 'seen'}{relative(s.last_seen)}
    {:else if !s.current}<button class="btn btn-sm btn-danger" onclick={() => revoke(s)}>Revoke</button>{/if}
  {/snippet}
</DataTable>
