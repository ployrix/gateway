<script lang="ts">
  import ErrorBanner from './ErrorBanner.svelte';
  import Icon from './Icon.svelte';
  import Modal from './Modal.svelte';
  import { api } from '../lib/api';
  import { toast } from '../lib/dialogs.svelte';
  import { answering503Text, unavailableNotice } from '../lib/unavailable';
  import { RemoveUnavailable } from '../lib/unavailable.svelte';
  import type { GatewayStatus } from '../lib/types';

  // Shown while the gateway serves the stored configuration without the parts this build
  // has no module for. Accounts that may change the configuration can remove those parts:
  // a dry run lists them first.
  let {
    status,
    canWrite,
    onremoved,
    caution = '',
  }: {
    status: GatewayStatus | null;
    canWrite: boolean;
    /** Reloads what the page shows after the parts were removed. */
    onremoved: () => void | Promise<void>;
    /** Something else the removal costs on this page (unsaved edits). */
    caution?: string;
  } = $props();

  const notice = $derived(unavailableNotice(status, canWrite));
  const flow = new RemoveUnavailable({
    call: (body) => api.removeUnavailable(body),
    refresh: () => onremoved(),
    notify: (message) => toast(message),
  });
</script>

{#if notice}
  <div class="flex flex-wrap items-start justify-between gap-x-4 gap-y-2 rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="alert">
    <div class="flex min-w-0 flex-1 basis-80 items-start gap-2">
      <Icon name="alert" class="mt-0.5 size-4 shrink-0 text-warn" />
      <div class="min-w-0">
        <p class="font-medium text-warn">Part of the configuration is not served</p>
        <p class="mt-0.5">{notice.text}</p>
        {#if notice.named.length}
          <p class="mt-0.5 break-words text-muted">{notice.named.join(', ')}{notice.more > 0 ? `, and ${notice.more} more` : ''}.</p>
        {/if}
      </div>
    </div>
    {#if notice.canRemove}<button type="button" class="btn btn-sm shrink-0" onclick={() => flow.start()}>Remove unavailable parts…</button>{/if}
  </div>
{/if}

<Modal bind:open={flow.open} title="Remove unavailable parts" description="Applies the stored configuration without the parts this build cannot serve, as a new version." onclose={() => flow.close()}>
  <div class="flex flex-col gap-3">
    {#if flow.phase === 'listing'}
      <p class="text-muted" role="status">Asking the gateway what would be removed…</p>
    {:else if flow.plan}
      {#if flow.plan.removed.length === 0}
        <p>Nothing would be removed: the stored configuration has no part this build cannot serve.</p>
      {:else}
        <p>{flow.plan.removed.length === 1 ? 'This part is' : `These ${flow.plan.removed.length} parts are`} removed from version {flow.plan.version}:</p>
        <ul class="max-h-[40vh] divide-y divide-line overflow-y-auto rounded-lg border border-line" aria-label="Parts to remove">
          {#each flow.plan.removed as p (p.path)}
            <li class="px-3 py-2"><code class="mono break-all">{p.path}</code><span class="block text-muted">{p.what}</span></li>
          {/each}
        </ul>
        {#if flow.plan.routes_answering_503?.length}
          <p>{answering503Text(flow.plan.routes_answering_503)}</p>
        {/if}
        <p class="text-muted">Version {flow.plan.version} stays in the history: a build that has the module can roll back to it.{caution ? ` ${caution}` : ''}</p>
      {/if}
    {/if}
    <ErrorBanner message={flow.error} />
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => flow.close()} disabled={flow.phase === 'removing'}>Cancel</button>
      <button type="button" class="btn btn-danger" onclick={() => flow.confirm()} disabled={!flow.canConfirm}>{flow.phase === 'removing' ? 'Removing…' : 'Remove and apply'}</button>
    </div>
  </div>
</Modal>
