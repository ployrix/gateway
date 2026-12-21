<script lang="ts">
  import type { Snippet } from 'svelte';
  import CommandPalette from './CommandPalette.svelte';
  import { isPaletteShortcut } from '../lib/palette';
  import { router } from '../lib/router.svelte';
  import { session } from '../lib/session.svelte';
  import AppSidebar from './AppSidebar.svelte';
  import GlobalHeader from './GlobalHeader.svelte';
  import Icon from './Icon.svelte';

  // The signed-in shell: one sidebar and header around the page.
  let { children }: { children: Snippet } = $props();

  const COMPACT_KEY = 'ployrix.gateway.sidebar';
  function savedCompact(): boolean {
    try {
      return globalThis.localStorage?.getItem(COMPACT_KEY) === 'compact';
    } catch {
      return false;
    }
  }
  let compact = $state(savedCompact());
  function toggleCompact() {
    compact = !compact;
    try {
      globalThis.localStorage?.setItem(COMPACT_KEY, compact ? 'compact' : 'full');
    } catch {
      // Not remembered in private windows; the choice still applies now.
    }
  }
  const mac = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform);
  const shortcut = { sidebar: mac ? '⌘B' : 'Ctrl B', search: mac ? '⌘K' : 'Ctrl K' };

  let palette = $state(false);
  let drawer = $state(false);
  // A new page, not a new query (`?health=…`) or a refresh of the same one, resets the scroll.
  const pathKey = $derived(router.path.join('/'));
  $effect(() => {
    void pathKey;
    drawer = false;
    window.scrollTo(0, 0);
  });
</script>

<svelte:window
  onkeydown={(e) => {
    if (isPaletteShortcut(e)) {
      e.preventDefault();
      palette = !palette;
      return;
    }
    const typing = (e.target as Element | null)?.closest('input, textarea, select, [contenteditable="true"]');
    if ((e.metaKey || e.ctrlKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === 'b' && !typing) {
      e.preventDefault();
      toggleCompact();
      return;
    }
    if (e.key === 'Escape') drawer = false;
  }}
/>

<a href="#main" class="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded-lg focus:bg-surface focus:px-3 focus:py-2 focus:shadow-pop"
  onclick={(e) => {
    e.preventDefault();
    document.getElementById('main')?.focus();
  }}>Skip to content</a>

<div class="min-h-dvh bg-bg lg:grid lg:transition-[grid-template-columns] lg:duration-200 {compact ? 'lg:grid-cols-[3.5rem_minmax(0,1fr)]' : 'lg:grid-cols-[15rem_minmax(0,1fr)]'}">
  <aside class="sidebar-skin sticky top-0 z-20 hidden h-dvh min-h-0 flex-col border-r border-line text-fg lg:flex" aria-label="Sidebar">
    <AppSidebar {compact} {shortcut} ontoggle={toggleCompact} />
  </aside>

  {#if drawer}
    <div class="fixed inset-0 z-40 lg:hidden">
      <button class="absolute inset-0 bg-fg/40" aria-label="Close menu" onclick={() => (drawer = false)}></button>
      <aside class="sidebar-skin absolute inset-y-0 left-0 flex w-64 max-w-[85vw] flex-col overflow-hidden text-fg shadow-pop">
        <AppSidebar {shortcut} ontoggle={() => (drawer = false)} />
      </aside>
    </div>
  {/if}

  <div class="flex min-w-0 flex-col bg-bg">
    <GlobalHeader shortcut={shortcut.search} {drawer} onmenu={() => (drawer = true)} onsearch={() => (palette = true)} />

    <main id="main" tabindex="-1" class="mx-auto w-full max-w-[90rem] min-w-0 flex-1 px-4 py-5 outline-none sm:px-6 lg:px-8 lg:py-6">
      {#if session.me?.user.role === 'viewer'}
        <p class="mb-4 flex items-center gap-2 rounded-lg border border-line bg-sunken px-3 py-2 text-muted" role="status">
          <Icon name="lock" class="text-faint" />
          <span>You have <strong class="font-medium text-fg">read-only</strong> access. Ask an owner or administrator if you need to change settings.</span>
        </p>
      {/if}
      {#if session.me?.user.password_breached && router.path.join('/') !== 'settings/account'}
        <p class="mb-4 flex flex-wrap items-center gap-2 rounded-lg border border-warn/30 bg-warn-soft px-3 py-2" role="alert">
          <Icon name="alert" class="text-warn" />
          <span>Your password appears in known data breaches, so others may be able to guess it.</span>
          <a class="font-medium underline underline-offset-2" href="#/settings/account">Change it now</a>
        </p>
      {/if}
      {@render children()}
    </main>
  </div>
</div>

<CommandPalette bind:open={palette} />
