<script lang="ts">
  import { session } from '../lib/session.svelte';
  import { ui } from '../lib/state.svelte';
  import { applyTheme, writeTheme } from '../lib/theme';
  import Icon from './Icon.svelte';
  import ThemeToggle from './ThemeToggle.svelte';

  let { shortcut, onmenu, onsearch, drawer }: { shortcut: string; onmenu: () => void; onsearch: () => void; drawer: boolean } = $props();

  let menu = $state(false);
  let signingOut = $state(false);

  const osDark = typeof matchMedia === 'function' && matchMedia('(prefers-color-scheme: dark)').matches;
  const dark = $derived(ui.theme === 'dark' || (ui.theme === 'system' && osDark));
  function setTheme(pref: 'light' | 'dark') {
    ui.theme = pref;
    writeTheme(pref);
    applyTheme(pref);
  }
  const user = $derived(session.me?.user);
  const initials = $derived((user?.email ?? '?').slice(0, 2).toUpperCase());

  async function signOut() {
    signingOut = true;
    try {
      await session.signOut();
    } finally {
      signingOut = false;
    }
  }
</script>

<svelte:window
  onkeydown={(e) => {
    if (e.key === 'Escape') menu = false;
  }}
  onclick={(e) => {
    if (!(e.target as Element | null)?.closest('[data-user-menu]')) menu = false;
  }}
  onhashchange={() => (menu = false)}
/>

<header class="sticky top-0 z-30 flex h-12 shrink-0 items-center gap-2 border-b border-line bg-bg px-3 sm:px-4 lg:px-8">
  <button class="-ml-1.5 grid size-8 place-items-center rounded-md text-muted hover:bg-hover hover:text-fg lg:hidden" aria-label="Open menu" aria-expanded={drawer} onclick={onmenu}>
    <Icon name="menu" class="size-[18px]" />
  </button>

  <nav aria-label="Breadcrumb" class="flex min-w-0 flex-1 items-center gap-0.5 text-[13.5px]">
    <a class="shrink-0 rounded-md px-1.5 py-1 text-muted transition-colors hover:bg-hover hover:text-fg" href="#/overview">Gateway</a>
    {#each ui.crumbs as c, i (i)}
      {#if c.href && i < ui.crumbs.length - 1}
        <Icon name="chevron-right" class="hidden size-3.5 shrink-0 text-faint sm:block" />
        <a class="hidden max-w-44 truncate rounded-md px-1.5 py-1 text-muted transition-colors hover:bg-hover hover:text-fg sm:block" href={c.href}>{c.label}</a>
      {:else}
        <Icon name="chevron-right" class="size-3.5 shrink-0 text-faint" />
        <span class="min-w-0 truncate px-1.5 font-medium text-fg" aria-current="page">{c.label}</span>
      {/if}
    {/each}
  </nav>

  <button type="button" onclick={onsearch} aria-keyshortcuts="Control+K Meta+K"
    class="flex h-8 shrink-0 items-center gap-2 rounded-md border border-line bg-surface px-2.5 text-[13.5px] text-muted shadow-xs transition-colors hover:border-line-strong hover:text-fg sm:w-60">
    <Icon name="search" class="shrink-0" />
    <span class="hidden flex-1 truncate text-left sm:inline">Search…</span>
    <kbd class="kbd hidden sm:inline-flex">{shortcut}</kbd>
    <span class="sr-only sm:hidden">Search</span>
  </button>

  <div class="flex items-center gap-1">
    <button type="button" class="hidden size-8 place-items-center rounded-md text-muted transition-colors hover:bg-hover hover:text-fg sm:grid"
      aria-label={dark ? 'Switch to the light theme' : 'Switch to the dark theme'} title={dark ? 'Light theme' : 'Dark theme'} onclick={() => setTheme(dark ? 'light' : 'dark')}>
      <Icon name={dark ? 'sun' : 'moon'} />
    </button>
    {#if user}
      <div class="relative" data-user-menu>
        <button class="grid size-8 place-items-center rounded-md transition-colors hover:bg-hover" aria-haspopup="menu" aria-expanded={menu} aria-label="Account: {user.email}" onclick={() => (menu = !menu)}>
          <span class="grid size-6 place-items-center rounded-full bg-selected text-[11px] font-semibold text-fg ring-1 ring-line-strong" aria-hidden="true">{initials}</span>
        </button>
        {#if menu}
          <div role="menu" tabindex="-1" class="menu absolute right-0 mt-2 w-60">
            <div class="border-b border-line px-2.5 pt-1.5 pb-2.5">
              <p class="truncate font-medium" title={user.email}>{user.email}</p>
              <p class="text-[13px] text-muted capitalize">{user.role}</p>
            </div>
            <div class="flex items-center justify-between px-2.5 py-2">
              <span class="text-[14px] text-muted">Theme</span>
              <ThemeToggle />
            </div>
            <a role="menuitem" href="#/settings/account" class="menu-item"><Icon name="user" class="text-faint" />Account and security</a>
            <button role="menuitem" class="menu-item" disabled={signingOut} onclick={signOut}>
              <Icon name="logout" class="text-faint" />{signingOut ? 'Signing out…' : 'Sign out'}
            </button>
          </div>
        {/if}
      </div>
    {/if}
  </div>
</header>
