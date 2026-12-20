<script lang="ts">
  import { modules } from '../lib/modules.svelte';
  import { navActive, navGroups, navVisible } from '../lib/nav';
  import { router } from '../lib/router.svelte';
  import { session } from '../lib/session.svelte';
  import Icon from './Icon.svelte';
  import Logo from './Logo.svelte';

  let { compact = false, shortcut, ontoggle }: { compact?: boolean; shortcut: { sidebar: string; search: string }; ontoggle: () => void } = $props();

  const groups = $derived(navGroups(navVisible(session.can, modules.hidden)));
</script>

<div class="flex h-[52px] shrink-0 items-center {compact ? 'justify-center px-2' : 'justify-between pr-3 pl-5'}">
  <a href="#/overview" class="flex min-w-0 items-center rounded-md" aria-label="Ployrix Gateway: overview">
    <Logo size={compact ? 28 : 30} word={!compact} onDark />
  </a>
  {#if !compact}
    <button type="button" class="grid size-8 shrink-0 place-items-center rounded-lg border border-line text-fg transition-colors hover:bg-hover" aria-label="Collapse the sidebar ({shortcut.sidebar})" title="Collapse sidebar ({shortcut.sidebar})"
      onclick={ontoggle}><Icon name="sidebar" /></button>
  {/if}
</div>

<nav aria-label="Gateway navigation" class="flex-1 pb-3 {compact ? 'overflow-visible px-2' : 'overflow-y-auto px-4'}">
  {#if compact}
    <button type="button" class="nav-tip relative mb-1 grid h-9 w-full place-items-center rounded-lg text-muted hover:bg-hover hover:text-fg" data-tip="Expand sidebar ({shortcut.sidebar})"
      aria-label="Expand the sidebar" onclick={ontoggle}><Icon name="sidebar" /></button>
  {/if}
  {#each groups as g, gi (g.title ?? `-${gi}`)}
    {#if g.title}
      {#if compact}<div class="mx-2 my-2 border-t border-line" role="presentation"></div>
      {:else}<p id="nav-group-{gi}" class="mt-3 mb-0.5 flex h-6 items-center px-3 text-[14px] font-semibold text-fg/90">{g.title}</p>{/if}
    {/if}
    <ul class="flex flex-col gap-px" aria-labelledby={g.title && !compact ? `nav-group-${gi}` : undefined} aria-label={g.title && compact ? g.title : undefined}>
      {#each g.items as item (item.href)}
        {@const active = navActive(item, router.path)}
        <li>
          <a href={'#' + item.href} aria-current={active ? 'page' : undefined} data-tip={compact ? (g.title ? `${g.title}: ${item.label}` : item.label) : undefined}
            class="group relative flex h-[31px] items-center rounded-lg text-[14.5px] transition-colors duration-100 {compact ? 'nav-tip justify-center' : 'gap-3 px-3'} {active
              ? 'nav-on font-semibold text-white'
              : 'text-fg hover:bg-hover'}">
            <Icon name={item.icon} class="size-[19px] shrink-0 {active ? 'text-white' : 'text-muted group-hover:text-fg'}" />
            <span class={compact ? 'sr-only' : 'min-w-0 flex-1 truncate'}>{item.label}</span>
          </a>
        </li>
      {/each}
    </ul>
  {/each}
</nav>

{#if !compact}
  <p class="flex h-[52px] shrink-0 items-center gap-2.5 border-t border-line px-6 text-[14px] whitespace-nowrap text-fg">
    <span class="size-2 shrink-0 rounded-full bg-ok" title="Connected to the admin API" aria-label="Connected to the admin API" role="img"></span>
    <span>Ployrix Gateway</span><span class="ml-auto text-[13px] text-muted">self-hosted</span>
  </p>
{/if}
