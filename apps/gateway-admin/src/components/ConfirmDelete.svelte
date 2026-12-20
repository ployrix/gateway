<script lang="ts">
  import ErrorBanner from './ErrorBanner.svelte';
  import { errorMessage } from '../lib/api';

  let {
    open = $bindable(false),
    name,
    what = 'app',
    consequence,
    title,
    actionLabel,
    undoable = false,
    onconfirm,
    extra,
  }: {
    /** Extra controls (e.g. a "delete data" checkbox) rendered above the buttons. */
    extra?: import('svelte').Snippet;
    open: boolean;
    name: string;
    what?: string;
    consequence: string;
    title?: string;
    actionLabel?: string;
    /** The change is only a draft that can still be discarded. */
    undoable?: boolean;
    onconfirm: () => Promise<void>;
  } = $props();

  const uid = $props.id();
  let dlg: HTMLDialogElement | undefined = $state();
  let typed = $state('');
  let busy = $state(false);
  let error = $state('');

  $effect(() => {
    if (!dlg) return;
    if (open && !dlg.open) {
      typed = '';
      error = '';
      dlg.showModal();
    } else if (!open && dlg.open) {
      dlg.close();
    }
  });

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    if (typed !== name || busy) return;
    busy = true;
    error = '';
    try {
      await onconfirm();
      open = false;
    } catch (err) {
      error = errorMessage(err);
    } finally {
      busy = false;
    }
  }
</script>

<dialog bind:this={dlg} onclose={() => (open = false)} aria-labelledby="{uid}-title" class="modal m-auto w-[calc(100%-2rem)] max-w-[26rem] p-0">
  <form onsubmit={submit}>
    <header class="modal-head"><h2 id="{uid}-title" class="h2">{title ?? `Delete ${what} “${name}”?`}</h2></header>
    <div class="modal-body flex flex-col gap-3">
      <p class="text-muted">{consequence}{undoable ? '' : ' This cannot be undone.'}</p>
      <div>
        <label class="label" for="{uid}-confirm">Type <strong class="font-mono text-fg">{name}</strong> to confirm</label>
        <input id="{uid}-confirm" class="input mono" bind:value={typed} autocomplete="off" autocapitalize="off" spellcheck="false" />
      </div>
      {@render extra?.()}
      <ErrorBanner message={error} />
      <div class="flex justify-end gap-2">
        <button type="button" class="btn" onclick={() => (open = false)} disabled={busy}>Cancel</button>
        <button type="submit" class="btn btn-destructive" disabled={typed !== name || busy}>
          {busy ? 'Deleting…' : (actionLabel ?? `Delete ${what}`)}
        </button>
      </div>
    </div>
  </form>
</dialog>
