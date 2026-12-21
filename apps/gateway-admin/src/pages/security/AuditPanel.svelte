<script lang="ts">
  import { onMount } from 'svelte';
  import DataTable from '../../components/DataTable.svelte';
  import Icon from '../../components/Icon.svelte';
  import { api, errorMessage } from '../../lib/api';
  import { dateTime } from '../../lib/format';
  import type { Column } from '../../lib/table';
  import type { AuditEntry } from '../../lib/types';

  const PAGE = 50;
  let rows = $state.raw<AuditEntry[]>([]);
  let more = $state(false);
  let loading = $state(true);
  let error = $state('');

  async function load(before?: number) {
    loading = true;
    error = '';
    try {
      const r = await api.audit(before, PAGE);
      rows = before === undefined ? r : [...rows, ...r];
      more = r.length === PAGE;
    } catch (e) {
      error = errorMessage(e);
    } finally {
      loading = false;
    }
  }
  onMount(() => void load());
  const detail = (d: unknown) => (d && typeof d === 'object' && Object.keys(d).length > 0 ? JSON.stringify(d) : '');

  const cols: Column<AuditEntry>[] = [
    { id: 'at', label: 'When', sort: (r) => r.at },
    { id: 'actor', label: 'Actor', sort: (r) => r.actor, class: 'whitespace-nowrap' },
    { id: 'action', label: 'Action', sort: (r) => r.action, class: 'whitespace-nowrap' },
    { id: 'target', label: 'Target', sort: (r) => r.target, class: 'hidden sm:table-cell' },
    { id: 'ip', label: 'Address', class: 'hidden lg:table-cell whitespace-nowrap' },
    { id: 'detail', label: 'Detail', class: 'hidden xl:table-cell' },
  ];
</script>

<DataTable label="Audit log" rows={rows} columns={cols} key={(r) => String(r.id)} text={(r) => `${r.actor} ${r.action} ${r.target} ${r.ip}`} searchPlaceholder="Search loaded entries…" loading={loading && rows.length === 0} {error} onretry={() => load()} pageSize={PAGE} empty={{ title: 'No entries' }}>
  {#snippet toolbar()}
    <button class="btn btn-sm ml-auto" onclick={() => load()} disabled={loading}><Icon name="refresh" class="size-3.5" />Refresh</button>
    {#if more}<button class="btn btn-sm" onclick={() => load(rows.at(-1)?.id)} disabled={loading}>Load older</button>{/if}
  {/snippet}
  {#snippet cell(r, c)}
    {#if c.id === 'at'}<span class="inline-block min-w-[6.5rem] tabular-nums">{dateTime(r.at)}</span>
    {:else if c.id === 'actor'}<span class="break-words">{r.actor}</span>
    {:else if c.id === 'action'}<span class="mono">{r.action}</span>
    {:else if c.id === 'target'}<span class="break-words">{r.target}</span>
    {:else if c.id === 'ip'}<span class="mono">{r.ip}</span>
    {:else}<span class="mono block max-w-[30rem] min-w-[7rem] text-[13px] [overflow-wrap:anywhere]">{detail(r.detail)}</span>{/if}
  {/snippet}
</DataTable>
