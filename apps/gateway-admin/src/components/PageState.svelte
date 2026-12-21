<script lang="ts">
  import type { Snippet } from 'svelte';
  import Icon, { type IconName } from './Icon.svelte';

  let {
    kind,
    title,
    message = '',
    onretry,
    children,
  }: {
    kind: 'loading' | 'empty' | 'error' | 'denied' | 'notfound';
    title?: string;
    message?: string;
    onretry?: () => void;
    children?: Snippet;
  } = $props();

  const defaults = {
    loading: 'Loading…',
    empty: 'Nothing here yet',
    error: 'Could not load this page',
    denied: 'Access denied',
    notfound: 'Not found',
  };
  const icons: Record<string, IconName> = { empty: 'inbox', error: 'alert', denied: 'lock', notfound: 'search' };
  const bad = $derived(kind === 'error' || kind === 'denied');
</script>

<div
  class="card flex flex-col items-center gap-1 px-6 py-10 text-center"
  role={bad ? 'alert' : 'status'}
  aria-live="polite"
  aria-busy={kind === 'loading'}
>
  {#if kind === 'loading'}
    <span class="mb-2 size-6 animate-spin rounded-full border-2 border-line border-t-accent" aria-hidden="true"></span>
  {:else}
    <span class="mb-2 grid size-9 place-items-center rounded-md {bad ? 'bg-bad-soft text-bad' : 'bg-sunken text-muted'}">
      <Icon name={icons[kind] ?? 'inbox'} class="size-[18px]" />
    </span>
  {/if}
  <p class="text-[14px] font-semibold {kind === 'loading' ? 'text-muted' : ''}">{title ?? defaults[kind]}</p>
  {#if kind === 'denied' && !message}
    <p class="text-muted">Your account does not have permission to view this.</p>
  {/if}
  {#if message}<p class="max-w-prose text-muted">{message}</p>{/if}
  {#if onretry && kind === 'error'}
    <button class="btn mt-3" onclick={onretry}>Try again</button>
  {/if}
  {@render children?.()}
</div>
