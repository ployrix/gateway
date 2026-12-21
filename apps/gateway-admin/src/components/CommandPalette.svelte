<script lang="ts">
  import { tick } from 'svelte';
  import { modules } from '../lib/modules.svelte';
  import { nav } from '../lib/palette-entries';
  import { grouped, pieces, rank, type Entry, type Ranked } from '../lib/palette';
  import { go } from '../lib/router.svelte';
  import { session } from '../lib/session.svelte';
  import { ui } from '../lib/state.svelte';
  import { applyTheme, writeTheme, type ThemePref } from '../lib/theme';
  import Icon, { type IconName } from './Icon.svelte';

  let { open = $bindable(false) }: { open: boolean } = $props();

  let dlg = $state<HTMLDialogElement>();
  let input = $state<HTMLInputElement>();
  let list = $state<HTMLUListElement>();
  let query = $state('');
  let active = $state(0);

  const index = $derived(nav(session.can, modules.hidden));
  const results = $derived(rank(query, index));
  const groups = $derived(grouped(results, !!query.trim()));
  const flat = $derived(groups.flatMap((g) => g.items));

  $effect(() => {
    if (!dlg) return;
    if (open && !dlg.open) {
      query = '';
      active = 0;
      dlg.showModal();
      void tick().then(() => input?.focus());
    } else if (!open && dlg.open) dlg.close();
  });
  $effect(() => {
    void query;
    active = 0;
  });

  function run(e: Entry) {
    open = false;
    if (e.action?.startsWith('theme:')) {
      const pref = e.action.slice(6) as ThemePref;
      ui.theme = pref;
      writeTheme(pref);
      applyTheme(pref);
    } else if (e.action === 'signout') void session.signOut();
    else if (e.href) go(...e.href.slice(2).split('/'));
  }
  async function move(by: number) {
    if (!flat.length) return;
    active = (active + by + flat.length) % flat.length;
    await tick();
    list?.querySelector(`[data-index="${active}"]`)?.scrollIntoView({ block: 'nearest' });
  }
  function onkeydown(e: KeyboardEvent) {
    if (e.key === 'ArrowDown' || (e.key === 'n' && e.ctrlKey)) {
      e.preventDefault();
      void move(1);
    } else if (e.key === 'ArrowUp' || (e.key === 'p' && e.ctrlKey)) {
      e.preventDefault();
      void move(-1);
    } else if (e.key === 'Enter') {
      e.preventDefault();
      const r = flat[active];
      if (r) run(r.entry);
    }
  }
  const position = (r: Ranked) => flat.indexOf(r);
</script>

<dialog
  bind:this={dlg}
  aria-label="Search and go"
  class="modal mx-auto mt-[12vh] mb-auto w-[calc(100%-2rem)] max-w-2xl overflow-hidden p-0"
  onclose={() => (open = false)}
  onclick={(e) => {
    if (e.target === dlg) open = false;
  }}
>
  {#if open}
    <div class="flex items-center gap-3 border-b border-line px-4">
      <Icon name="search" class="size-4 shrink-0 text-accent" />
      <input
        bind:this={input}
        bind:value={query}
        {onkeydown}
        class="h-13 min-w-0 flex-1 bg-transparent text-[15.5px] outline-none placeholder:text-faint"
        placeholder="Search pages and actions…"
        role="combobox"
        aria-label="Search"
        aria-expanded="true"
        aria-controls="palette-list"
        aria-activedescendant={flat[active] ? `palette-${active}` : undefined}
        autocomplete="off"
        spellcheck="false"
      />
      <kbd class="kbd hidden sm:inline-flex">esc</kbd>
    </div>
    <ul bind:this={list} id="palette-list" role="listbox" aria-label="Results" class="max-h-[min(28rem,60vh)] overflow-y-auto p-2">
      {#each groups as g (g.group)}
        <li role="presentation" class="eyebrow px-2 pt-2.5 pb-1">{g.group}</li>
        {#each g.items as r (r.entry.id)}
          {const i = $derived(position(r))}
          <li id="palette-{i}" data-index={i} role="option" aria-selected={i === active}>
            <button type="button" tabindex="-1" class="flex h-9 w-full items-center gap-2.5 rounded-lg px-2 text-left {i === active ? 'bg-accent-soft' : ''}" onmousemove={() => (active = i)} onclick={() => run(r.entry)}>
              <span class="grid size-5 shrink-0 place-items-center {i === active ? 'text-accent' : 'text-faint'}"><Icon name={(r.entry.icon ?? 'search') as IconName} /></span>
              <span class="min-w-0 flex-1 truncate">
                {#each pieces(r.entry.title, r.matches) as p, k (k)}<span class={p.hit ? 'font-semibold text-accent' : ''}>{p.text}</span>{/each}
                {#if r.entry.subtitle}<span class="ml-2 text-xs text-muted">{r.entry.subtitle}</span>{/if}
              </span>
              {#if i === active}<kbd class="kbd">↵</kbd>{/if}
            </button>
          </li>
        {/each}
      {:else}
        <li class="px-3 py-8 text-center text-sm text-muted">Nothing matches “{query}”.</li>
      {/each}
    </ul>
    <div class="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-line bg-sunken px-3.5 py-1.5 text-[13px] text-muted">
      <span><kbd class="kbd">↑</kbd> <kbd class="kbd">↓</kbd> choose</span>
      <span><kbd class="kbd">Enter</kbd> open / run</span>
    </div>
  {/if}
</dialog>
