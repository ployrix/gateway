<script lang="ts">
  import { answerConfirm, confirmState, dismissToast, toasts } from '../lib/dialogs.svelte';
  import Icon from './Icon.svelte';
  import Modal from './Modal.svelte';

  // Messages are neutral; only the mark carries the outcome's colour.
  const tone = { success: 'text-ok', error: 'text-bad', info: 'text-muted' };
</script>

<Modal
  open={confirmState.current !== null}
  title={confirmState.current?.title ?? ''}
  size="sm"
  onclose={() => answerConfirm(false)}
>
  {#if confirmState.current}
    {const c = $derived(confirmState.current)}
    <p class="text-muted">{c.message}</p>
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => answerConfirm(false)}>Cancel</button>
      <!-- svelte-ignore a11y_autofocus -->
      <button type="button" class="btn {c.danger ? 'btn-destructive' : 'btn-primary'}" autofocus onclick={() => answerConfirm(true)}>
        {c.confirmLabel ?? 'Confirm'}
      </button>
    </div>
  {/if}
</Modal>

<div class="pointer-events-none fixed inset-x-4 bottom-4 z-50 flex flex-col items-end gap-2 sm:left-auto sm:w-[22rem]" aria-live="polite">
  {#each toasts.items as t (t.id)}
    <div class="pointer-events-auto flex w-full items-start gap-2 rounded-xl border border-line bg-raised px-3 py-2.5 shadow-pop" role={t.kind === 'error' ? 'alert' : 'status'}>
      <Icon name={t.kind === 'error' ? 'alert' : t.kind === 'success' ? 'check' : 'info'} class="mt-0.5 shrink-0 {tone[t.kind]}" />
      <p class="min-w-0 flex-1 break-words text-[14px]">{t.message}</p>
      <button type="button" class="-mr-1 grid size-5 shrink-0 place-items-center rounded text-faint hover:bg-hover hover:text-fg" aria-label="Dismiss" onclick={() => dismissToast(t.id)}>
        <Icon name="close" class="size-3.5" />
      </button>
    </div>
  {/each}
</div>
