<script lang="ts">
  import DataTable from '../../components/DataTable.svelte';
  import Icon from '../../components/Icon.svelte';
  import Modal from '../../components/Modal.svelte';
  import StatusBadge from '../../components/StatusBadge.svelte';
  import { api, ApiError, errorMessage } from '../../lib/api';
  import { confirmAction, toast } from '../../lib/dialogs.svelte';
  import { collapseDiff, changedLines, diffLines } from '../../lib/diff';
  import type { ConfigDraft } from '../../lib/draft.svelte';
  import { dateTime, docText } from '../../lib/format';
  import type { Loader } from '../../lib/loader.svelte';
  import type { Column } from '../../lib/table';
  import type { VersionInfo, Versions } from '../../lib/types';
  import { isCurrentVersion, isStaleBase, previousRunning, versionState } from '../../lib/versions';
  import { relative } from '../../lib/format';

  let { draft, versions, canWrite }: { draft: ConfigDraft; versions: Loader<Versions>; canWrite: boolean } = $props();

  let viewing = $state<{ v: VersionInfo; text: string } | null>(null);
  let viewOpen = $state(false);
  let asked = 0;

  async function rollback(v: VersionInfo) {
    const lost = draft.dirty ? ' Your unsaved edits in the draft are discarded.' : '';
    const ok = await confirmAction({ title: `Roll back to version ${v.id}?`, message: `Applies that version again as a new version. The running gateway switches to it now.${lost}`, confirmLabel: 'Roll back', danger: true });
    if (!ok) return;
    try {
      const r = await api.rollback(v.id, draft.base);
      toast(`Rolled back to version ${v.id} (new version ${r.version}).`);
      await draft.load();
    } catch (err) {
      if (err instanceof ApiError && isStaleBase(err)) draft.conflict = true;
      else toast(errorMessage(err), 'error');
    }
  }
  async function view(v: VersionInfo) {
    // The version asked for last is shown, also when an earlier answer comes after it.
    const my = ++asked;
    try {
      const r = await api.version(v.id);
      if (my !== asked) return;
      viewing = { v, text: docText(r.document) };
      viewOpen = true;
    } catch (e) {
      if (my === asked) toast(errorMessage(e), 'error');
    }
  }
  const diff = $derived.by(() => {
    if (!viewing) return { rows: [], stat: { added: 0, removed: 0 } };
    const ops = diffLines(draft.savedText, viewing.text);
    return { rows: collapseDiff(ops), stat: changedLines(ops) };
  });

  // Authors, notes and refusal reasons wrap anywhere: text a cell cannot wrap widens the
  // table past its frame. Why a version was refused goes under its note, not into the
  // narrow result column.
  const before = $derived(previousRunning(versions.data?.versions ?? [], versions.data?.current));
  const current = $derived(versions.data?.versions.find((v) => isCurrentVersion(v, versions.data?.current)) ?? null);

  const cols: Column<VersionInfo>[] = [
    { id: 'id', label: 'Version', sort: (r) => r.id, class: 'whitespace-nowrap' },
    { id: 'when', label: 'When', sort: (r) => r.created_at, class: 'hidden sm:table-cell whitespace-nowrap' },
    { id: 'author', label: 'Author', sort: (r) => r.author, class: 'hidden md:table-cell' },
    { id: 'note', label: 'Note' },
    { id: 'result', label: 'Result', sort: (r) => versionState(r).text, class: 'whitespace-nowrap' },
    { id: 'actions', label: '', end: true },
  ];
</script>

{#if current}
  <section class="card mb-5 flex flex-wrap items-center justify-between gap-x-6 gap-y-3 p-4" aria-labelledby="ver-now">
    <div class="min-w-0">
      <h2 id="ver-now" class="h2">Version {current.id} is running</h2>
      <p class="text-muted">Applied {relative(current.created_at)} by <span class="[overflow-wrap:anywhere]">{current.author}</span>{current.note ? `: ${current.note}` : ''}.</p>
      {#if before}<p class="text-muted">Before it, version {before.id} ran{before.note ? ` (${before.note})` : ''}.</p>{/if}
    </div>
    {#if before}
      <div class="flex flex-wrap gap-2">
        <button class="btn btn-sm" onclick={() => view(before)}>Compare with version {before.id}</button>
        {#if canWrite}<button class="btn btn-sm" onclick={() => rollback(before)}><Icon name="undo" />Undo: roll back to version {before.id}</button>{/if}
      </div>
    {/if}
  </section>
{/if}

<h2 class="h2 mb-2">All versions</h2>
<DataTable label="Versions" rows={versions.data?.versions ?? []} columns={cols} key={(r) => String(r.id)} loading={versions.loading && !versions.data} error={versions.data ? '' : versions.message} onretry={() => versions.run()} empty={{ title: 'No versions yet' }}>
  {#snippet cell(v, c)}
    {#if c.id === 'id'}<span class="tabular-nums">{v.id}</span>{#if isCurrentVersion(v, versions.data?.current)}<span class="ml-1.5 text-[13px] font-medium text-ok">running</span>{:else if before && v.id === before.id}<span class="ml-1.5 text-[13px] text-muted">ran before</span>{/if}
    {:else if c.id === 'when'}{dateTime(v.created_at)}
    {:else if c.id === 'author'}<span class="inline-block min-w-[5rem] [overflow-wrap:anywhere]">{v.author}</span>
    {:else if c.id === 'note'}<span class="[overflow-wrap:anywhere]">{v.note || '—'}</span>
      {#if versionState(v).detail}<p class="mt-0.5 text-[13px] text-bad [overflow-wrap:anywhere]">{versionState(v).detail}</p>{/if}
    {:else if c.id === 'result'}
      {const st = $derived(versionState(v))}
      <StatusBadge tone={st.tone} text={st.text} />
    {:else}
      <span class="inline-flex flex-wrap justify-end gap-1.5">
        <button class="btn btn-sm" onclick={() => view(v)}>View diff</button>
        {#if canWrite && !isCurrentVersion(v, versions.data?.current)}<button class="btn btn-sm" onclick={() => rollback(v)}>Roll back</button>{/if}
      </span>
    {/if}
  {/snippet}
</DataTable>

<Modal bind:open={viewOpen} size="lg" title="Version {viewing?.v.id ?? ''} compared with the running configuration">
  {#if viewing}
    <p class="mb-3 text-muted">If applied, this version would add {diff.stat.added} and remove {diff.stat.removed} lines.</p>
    {#if diff.stat.added + diff.stat.removed === 0}
      <p>The document is identical to the running one.</p>
    {:else}
      <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
      <div class="max-h-[50vh] overflow-auto rounded-lg border border-line bg-sunken font-mono text-[13px] leading-normal" role="region" aria-label="Line diff" tabindex="0">
        {#each diff.rows as r, i (i)}
          {#if r.op === 'skip'}
            <div class="px-3 whitespace-pre text-faint">… {r.count} unchanged lines</div>
          {:else}
            <div class="px-3 whitespace-pre {r.op === 'add' ? 'bg-ok/15' : r.op === 'del' ? 'bg-bad/15' : ''}">{r.op === 'add' ? '+ ' : r.op === 'del' ? '- ' : '  '}{r.text}</div>
          {/if}
        {/each}
      </div>
    {/if}
    <div class="mt-3 flex justify-end"><button type="button" class="btn" onclick={() => (viewOpen = false)}>Close</button></div>
  {/if}
</Modal>
