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

<div class="flex h-12 shrink-0 items-center {compact ? 'justify-center px-2' : 'justify-between pr-2 pl-4'}">
  <a href="#/overview" class="flex min-w-0 items-center rounded-md" aria-label="Ployrix Gateway: overview">
    <Logo size={28} word={!compact} />
  </a>
  {#if !compact}
    <button type="button" class="grid size-7 shrink-0 place-items-center rounded-md text-muted transition-colors hover:bg-hover hover:text-fg" aria-label="Collapse the sidebar ({shortcut.sidebar})" title="Collapse sidebar ({shortcut.sidebar})"
      onclick={ontoggle}><Icon name="sidebar" /></button>
  {/if}
</div>

<nav aria-label="Gateway navigation" class="flex-1 pb-3 {compact ? 'overflow-visible px-2' : 'overflow-y-auto px-2.5'}">
  {#if compact}
    <button type="button" class="nav-tip relative mb-1 grid h-8 w-full place-items-center rounded-md text-muted hover:bg-hover hover:text-fg" data-tip="Expand sidebar ({shortcut.sidebar})"
      aria-label="Expand the sidebar" onclick={ontoggle}><Icon name="sidebar" /></button>
  {/if}
  {#each groups as g, gi (g.title ?? `-${gi}`)}
    {#if g.title}
      {#if compact}<div class="mx-2 my-2 border-t border-line" role="presentation"></div>
      {:else}<p id="nav-group-{gi}" class="mt-4 mb-1 flex h-5 items-center px-2.5 text-[12px] font-medium text-faint-ink">{g.title}</p>{/if}
    {/if}
    <ul class="flex flex-col gap-px" aria-labelledby={g.title && !compact ? `nav-group-${gi}` : undefined} aria-label={g.title && compact ? g.title : undefined}>
      {#each g.items as item (item.href)}
        {const active = $derived(navActive(item, router.path))}
        <li>
          <a href={'#' + item.href} aria-current={active ? 'page' : undefined} data-tip={compact ? (g.title ? `${g.title}: ${item.label}` : item.label) : undefined}
            class="group relative flex h-8 items-center rounded-md text-[13.5px] transition-colors duration-100 {compact ? 'nav-tip justify-center' : 'gap-2.5 px-2.5'} {active
              ? 'nav-on font-medium'
              : 'text-muted hover:bg-hover hover:text-fg'}">
            {#if active && !compact}<span class="absolute top-1.5 bottom-1.5 -left-2.5 w-[3px] rounded-r-sm bg-accent" aria-hidden="true"></span>{/if}
            <Icon name={item.icon} class="size-4 shrink-0 {active ? 'text-accent' : 'text-faint-ink group-hover:text-fg'}" />
            <span class={compact ? 'sr-only' : 'min-w-0 flex-1 truncate'}>{item.label}</span>
          </a>
        </li>
      {/each}
    </ul>
  {/each}
</nav>

{#if !compact}
  <p class="flex h-10 shrink-0 items-center gap-2 border-t border-line px-4 text-[12.5px] whitespace-nowrap text-muted">
    <span>Ployrix Gateway</span><span class="ml-auto text-faint-ink">self-hosted</span>
  </p>
{/if}
