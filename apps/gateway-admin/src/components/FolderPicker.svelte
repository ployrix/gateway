<script lang="ts">
  import { onMount } from 'svelte';
  import { api, errorMessage } from '../lib/api';
  import { child, crumbs, parent, type BrowseRoot, type Listing } from '../lib/browse';

  // Picks a folder below the roots the server allow-lists (--browse-root). Names only: the server
  // never reads files, follows links or lists secret-looking names. Hidden when there are no roots
  // or the account may not browse.
  let { onpick }: { onpick: (absolute: string) => void } = $props();

  let roots = $state<BrowseRoot[]>([]);
  let open = $state(false);
  let root = $state(0);
  let listing = $state.raw<Listing | null>(null);
  let problem = $state('');
  let busy = $state(false);

  onMount(() => {
    api.browseRoots().then(
      (r) => (roots = r.roots),
      () => (roots = []),
    );
  });

  async function go(path: string) {
    busy = true;
    problem = '';
    try {
      listing = await api.browse(root, path);
    } catch (e) {
      problem = errorMessage(e);
    } finally {
      busy = false;
    }
  }

  function toggle() {
    open = !open;
    if (open && !listing) void go('');
  }
</script>

{#if roots.length}
  <div class="flex flex-col gap-1.5">
    <button type="button" class="btn btn-sm self-start" onclick={toggle} aria-expanded={open}>{open ? 'Close folders' : 'Browse folders…'}</button>
    {#if open}
      <div class="rounded-[10px] border border-line bg-sunken p-3 text-sm" aria-label="Folders">
        {#if roots.length > 1}
          <select class="input mb-2 mono" bind:value={root} onchange={() => void go('')} aria-label="Root">
            {#each roots as r (r.root)}<option value={r.root}>{r.path}</option>{/each}
          </select>
        {/if}
        {#if listing}
          <div class="mb-1.5 flex flex-wrap items-center gap-1 mono text-xs">
            <button type="button" class="link" onclick={() => void go('')}>{roots.find((r) => r.root === listing?.root)?.path ?? '/'}</button>
            {#each crumbs(listing.path) as [label, path] (path)}<span class="text-muted">/</span><button type="button" class="link" onclick={() => void go(path)}>{label}</button>{/each}
          </div>
          <ul class="max-h-56 overflow-y-auto">
            {#if parent(listing.path) !== null}<li><button type="button" class="link mono" disabled={busy} onclick={() => void go(parent(listing?.path ?? '') ?? '')}>..</button></li>{/if}
            {#each listing.entries as e (e.name)}
              <li class="mono">
                {#if e.kind === 'dir'}<button type="button" class="link" disabled={busy} onclick={() => void go(child(listing?.path ?? '', e.name))}>{e.name}/</button>
                {:else if e.kind === 'link'}<span class="text-muted" title="Links are not followed">{e.name} →</span>
                {:else}<span class="text-muted">{e.name}</span>{/if}
              </li>
            {/each}
          </ul>
          {#if listing.omitted}<p class="field-hint">{listing.omitted} hidden or secret-looking {listing.omitted === 1 ? 'entry' : 'entries'} not shown.</p>{/if}
          {#if listing.truncated}<p class="field-hint">Only the first 1000 entries are shown.</p>{/if}
          <button type="button" class="btn btn-sm mt-2" onclick={() => { if (listing) onpick(listing.absolute); open = false; }}>Use {listing.absolute}</button>
        {/if}
        {#if problem}<p class="text-sm text-bad" role="alert">{problem}</p>{/if}
      </div>
    {/if}
  </div>
{/if}
