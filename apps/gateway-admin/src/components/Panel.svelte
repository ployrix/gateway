<script lang="ts">
  import type { Snippet } from 'svelte';

  // A titled region of a screen. `flush` drops the body padding for tables
  // and lists that run edge to edge.
  let {
    title,
    description,
    flush = false,
    id,
    actions,
    children,
    class: klass = '',
  }: {
    title?: string;
    description?: string;
    flush?: boolean;
    id?: string;
    actions?: Snippet;
    children: Snippet;
    class?: string;
  } = $props();
  const uid = $props.id();
  const headingId = $derived(id ?? `${uid}-h`);
</script>

<section class="card overflow-hidden {klass}" aria-labelledby={title ? headingId : undefined}>
  {#if title || actions}
    <div class="panel-head">
      <div class="min-w-0">
        {#if title}<h2 id={headingId} class="h2">{title}</h2>{/if}
        {#if description}<p class="text-xs text-muted">{description}</p>{/if}
      </div>
      {#if actions}<div class="flex flex-wrap items-center gap-2">{@render actions()}</div>{/if}
    </div>
  {/if}
  <div class={flush ? '' : 'p-4'}>{@render children()}</div>
</section>
