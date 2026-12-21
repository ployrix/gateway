<script lang="ts" generics="T">
  import type { Snippet } from 'svelte';
  import { SvelteSet } from 'svelte/reactivity';
  import { nextSort, pageOf, searchRows, sortRows, type Column, type SortState } from '../lib/table';
  import EmptyState from './EmptyState.svelte';
  import Icon, { type IconName } from './Icon.svelte';

  // The table every list of resources uses: search, sortable headers, hideable columns,
  // paging, and (when `bulk` is given) row selection with actions on the selected rows.
  let {
    rows,
    columns,
    key,
    cell,
    text,
    label,
    pageSize = 25,
    searchPlaceholder = 'Search…',
    toolbar,
    bulk,
    loading = false,
    error = '',
    onretry,
    empty,
    storageKey,
  }: {
    rows: T[];
    columns: Column<T>[];
    key: (row: T) => string;
    /** Renders one cell. */
    cell: Snippet<[T, Column<T>]>;
    /** What search matches against; without it there is no search box. */
    text?: (row: T) => string;
    /** Accessible name of the table. */
    label: string;
    pageSize?: number;
    searchPlaceholder?: string;
    /** Filters and other controls beside the search box. */
    toolbar?: Snippet;
    /** Actions for the selected rows; presence turns selection on. */
    bulk?: Snippet<[T[], () => void]>;
    loading?: boolean;
    error?: string;
    onretry?: () => void;
    empty?: { icon?: IconName; title: string; text?: string };
    /** Remembers hidden columns in this browser. */
    storageKey?: string;
  } = $props();

  let query = $state('');
  let sort = $state<SortState | null>(null);
  let page = $state(1);

  function savedHidden(): string[] {
    try {
      const v: unknown = storageKey ? JSON.parse(globalThis.localStorage?.getItem(storageKey) ?? '[]') : [];
      return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
    } catch {
      return [];
    }
  }
  const hidden = new SvelteSet<string>(savedHidden());
  function toggleColumn(id: string) {
    if (hidden.has(id)) hidden.delete(id);
    else hidden.add(id);
    try {
      if (storageKey) globalThis.localStorage?.setItem(storageKey, JSON.stringify([...hidden]));
    } catch {
      // Not remembered in private windows.
    }
  }
  const shownColumns = $derived(columns.filter((c) => !hidden.has(c.id)));
  const hideable = $derived(columns.filter((c) => c.hideable));

  const found = $derived(text ? searchRows(rows, query, text) : rows);
  const sorted = $derived(sortRows(found, columns, sort));
  const view = $derived(pageOf(sorted, page, pageSize));
  // A new search or sort starts at the first page.
  function setQuery(v: string) {
    query = v;
    page = 1;
  }

  const selected = new SvelteSet<string>();
  const chosen = $derived(rows.filter((r) => selected.has(key(r))));
  const pageKeys = $derived(view.rows.map(key));
  const allOnPage = $derived(pageKeys.length > 0 && pageKeys.every((k) => selected.has(k)));
  const someOnPage = $derived(pageKeys.some((k) => selected.has(k)));
  function togglePage() {
    if (allOnPage) for (const k of pageKeys) selected.delete(k);
    else for (const k of pageKeys) selected.add(k);
  }
  const clear = () => selected.clear();

  let columnMenu = $state(false);
  let menuRoot = $state<HTMLElement>();
  const span = $derived(shownColumns.length + (bulk ? 1 : 0));
</script>

<svelte:window
  onclick={(e) => {
    if (columnMenu && !menuRoot?.contains(e.target as Node)) columnMenu = false;
  }}
  onkeydown={(e) => {
    if (e.key === 'Escape') columnMenu = false;
  }}
/>

<section class="explorer" aria-label={label}>
  <!-- A table with nothing to search, filter or hide starts with its header row. -->
  {#if text || toolbar || hideable.length || bulk}
  <div class="flex min-h-11 flex-wrap items-center gap-2 pb-3">
    {#if bulk && chosen.length > 0}
      <p class="text-[14px] font-medium" role="status">{chosen.length} selected</p>
      {@render bulk(chosen, clear)}
      <button type="button" class="btn btn-sm btn-ghost" onclick={clear}>Clear</button>
    {:else}
      {#if text}
        <label class="relative w-full sm:w-72">
          <span class="sr-only">{searchPlaceholder}</span>
          <Icon name="search" class="pointer-events-none absolute top-1/2 left-2 -translate-y-1/2 text-faint" />
          <input class="input input-sm pl-7!" type="search" placeholder={searchPlaceholder} value={query} oninput={(e) => setQuery(e.currentTarget.value)} />
        </label>
      {/if}
      {@render toolbar?.()}
    {/if}
    {#if hideable.length}
      <div class="relative ml-auto" bind:this={menuRoot}>
        <button type="button" class="btn btn-sm" aria-haspopup="menu" aria-expanded={columnMenu} onclick={() => (columnMenu = !columnMenu)}>Columns<Icon name="chevron" class="size-3.5 text-faint" /></button>
        {#if columnMenu}
          <div role="menu" tabindex="-1" aria-label="Columns" class="menu absolute top-full right-0 mt-1 w-48">
            {#each hideable as c (c.id)}
              <button role="menuitemcheckbox" aria-checked={!hidden.has(c.id)} type="button" class="menu-item" onclick={() => toggleColumn(c.id)}>
                <span class="grid size-3.5 place-items-center">{#if !hidden.has(c.id)}<Icon name="tick" class="size-3.5 text-accent" />{/if}</span>{c.label}
              </button>
            {/each}
          </div>
        {/if}
      </div>
    {/if}
  </div>
  {/if}

  <div class="table-frame overflow-x-auto">
    <table class="table">
      <thead>
        <tr>
          {#if bulk}
            <th scope="col" class="w-9 pr-0!">
              <input type="checkbox" aria-label="Select every row on this page" checked={allOnPage} indeterminate={someOnPage && !allOnPage} onchange={togglePage} disabled={view.rows.length === 0} />
            </th>
          {/if}
          {#each shownColumns as c (c.id)}
            <th scope="col" class="{c.class ?? ''} {c.end ? 'text-right' : ''}" aria-sort={sort?.id === c.id ? (sort.dir === 'asc' ? 'ascending' : 'descending') : undefined}>
              {#if c.sort}
                <button type="button" class="inline-flex items-center gap-1 hover:text-fg {sort?.id === c.id ? 'text-fg' : ''}" onclick={() => { sort = nextSort(sort, c.id); page = 1; }}>
                  {c.label}{#if sort?.id === c.id}<Icon name={sort.dir === 'asc' ? 'arrow-up' : 'arrow-down'} class="size-3 text-accent" />{/if}
                </button>
              {:else}{c.label}{/if}
            </th>
          {/each}
        </tr>
      </thead>
      <tbody>
        {#if loading}
          {#each { length: 5 } as _, i (i)}
            <tr class="table-note" aria-hidden="true">{#each { length: span } as _c, j (j)}<td><div class="skeleton h-3.5 {j === (bulk ? 1 : 0) ? 'w-40' : 'w-16'}"></div></td>{/each}</tr>
          {/each}
        {:else if error}
          <tr class="table-note"><td colspan={span} class="py-8! text-center"><p class="text-bad" role="alert">{error}</p>{#if onretry}<button class="btn btn-sm mt-3" onclick={onretry}>Try again</button>{/if}</td></tr>
        {:else if rows.length === 0}
          <tr class="table-note"><td colspan={span} class="p-0!"><EmptyState icon={empty?.icon} title={empty?.title ?? 'Nothing here yet'} text={empty?.text} /></td></tr>
        {:else if view.total === 0}
          <tr class="table-note"><td colspan={span} class="py-8! text-center text-muted">Nothing matches “{query.trim()}”. <button class="link" onclick={() => setQuery('')}>Clear search</button></td></tr>
        {:else}
          {#each view.rows as row (key(row))}
            {const k = $derived(key(row))}
            <tr class={selected.has(k) ? 'bg-hover' : ''}>
              {#if bulk}
                <td class="w-9 pr-0!"><input type="checkbox" aria-label="Select row" checked={selected.has(k)} onchange={() => (selected.has(k) ? selected.delete(k) : selected.add(k))} /></td>
              {/if}
              {#each shownColumns as c (c.id)}
                <td class="{c.class ?? ''} {c.end ? 'text-right' : ''} {c.end && !c.label ? 'row-actions' : ''}">{@render cell(row, c)}</td>
              {/each}
            </tr>
          {/each}
        {/if}
      </tbody>
    </table>
  </div>

  {#if loading}<p class="sr-only" role="status">Loading {label}…</p>{/if}
  {#if !loading && !error && rows.length > 0 && (view.pages > 1 || view.total !== rows.length)}
    <div class="flex flex-wrap items-center justify-between gap-2 px-2 py-2 text-[13px] text-muted">
      <p class="tabular-nums" aria-live="polite">{view.from}–{view.to} of {view.total}{#if view.total !== rows.length} (filtered from {rows.length}){/if}</p>
      {#if view.pages > 1}
        <div class="flex items-center gap-1">
          <button type="button" class="btn btn-sm" disabled={view.page <= 1} onclick={() => (page = view.page - 1)}>Previous</button>
          <span class="px-1 tabular-nums">Page {view.page} of {view.pages}</span>
          <button type="button" class="btn btn-sm" disabled={view.page >= view.pages} onclick={() => (page = view.page + 1)}>Next</button>
        </div>
      {/if}
    </div>
  {/if}
</section>
