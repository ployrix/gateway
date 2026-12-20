<script lang="ts">
  import type { Snippet } from 'svelte';
  import { ui } from '../lib/state.svelte';

  // The top of every management screen: where you are, what this is, and
  // the one or two things you can do here.
  let {
    title,
    description,
    crumbs = [],
    mono = false,
    actions,
    meta,
    icon,
  }: {
    title: string;
    description?: string;
    /** Ancestors, nearest last: [{ label, href }]. */
    crumbs?: { label: string; href: string }[];
    /** Identifiers (app, project, zone names) are set in mono. */
    mono?: boolean;
    actions?: Snippet;
    /** Status, chips or facts under the title. */
    meta?: Snippet;
    /** A mark before the title (an app's brand icon, a site's favicon). */
    icon?: Snippet;
  } = $props();

  // The trail lives in the top bar; the page keeps only its own title.
  $effect(() => {
    ui.crumbs = [...crumbs, { label: title }];
    return () => {
      ui.crumbs = [];
    };
  });
</script>

<header class="mb-5">
  <div class="flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
    <div class="flex min-w-[min(100%,16rem)] flex-1 basis-0 items-center gap-3">
      {#if icon}<div class="grid size-10 shrink-0 place-items-center rounded-lg border border-line bg-surface shadow-xs">{@render icon()}</div>{/if}
      <div class="min-w-0">
        <h1 class="h1 truncate {mono ? 'font-mono text-[24px]! tracking-[-0.03em]!' : ''}">{title}</h1>
        {#if description}<p class="mt-0.5 max-w-3xl text-muted">{description}</p>{/if}
        {#if meta}<div class="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[13px] text-muted">{@render meta()}</div>{/if}
      </div>
    </div>
    {#if actions}<div class="flex shrink-0 flex-wrap items-center gap-2 sm:pt-1">{@render actions()}</div>{/if}
  </div>
</header>
