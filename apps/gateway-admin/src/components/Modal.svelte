<script lang="ts">
  import type { Snippet } from 'svelte';
  import Icon from './Icon.svelte';
  import { confirmAction } from '../lib/dialogs.svelte';

  let {
    open = $bindable(false),
    title,
    description,
    size = 'md',
    dismissable = true,
    dirty = false,
    children,
    onclose,
  }: {
    open: boolean;
    title: string;
    description?: string;
    /** `drawer`: a full-height panel from the right edge (details of a row). */
    size?: 'sm' | 'md' | 'lg' | 'drawer';
    /** `false`: only the dialog's own buttons close it (one-time secrets). */
    dismissable?: boolean;
    /** Unsaved edits: Escape, the close button and the backdrop ask before discarding them. */
    dirty?: boolean;
    children: Snippet;
    onclose?: () => void;
  } = $props();

  const uid = $props.id();
  let dlg: HTMLDialogElement | undefined = $state();
  // A click closes only when it both started and ended on the backdrop, so
  // selecting text and releasing outside does not dismiss the dialog.
  let pressedBackdrop = false;
  /** What had the focus before the dialog opened. */
  let opener: Element | null = null;
  const width = { sm: 'max-w-[26rem]', md: 'max-w-xl', lg: 'max-w-3xl', drawer: '' };

  /** Closes on a dismiss gesture, after asking when there are unsaved edits. */
  async function dismiss() {
    if (!dismissable) return;
    if (dirty) {
      const ok = await confirmAction({
        title: 'Discard changes?',
        message: 'The edits in this dialog have not been saved.',
        confirmLabel: 'Discard',
        danger: true,
      });
      if (!ok) return;
    }
    open = false;
  }

  $effect(() => {
    if (!dlg) return;
    if (open && !dlg.open) {
      opener = document.activeElement;
      dlg.showModal();
      // Start in the first field (or the marked control), not on the close button.
      dlg.querySelector<HTMLElement>('[autofocus], input:not([readonly]), select, textarea')?.focus();
    } else if (!open && dlg.open) dlg.close();
  });
  // Closing gives the focus back. A page that shows its dialog only while it is open takes it
  // away instead, and the keyboard would start again at the top of the page.
  $effect(() => () => {
    if (!dlg?.isConnected && document.activeElement === document.body && opener instanceof HTMLElement) opener.focus({ preventScroll: true });
  });
</script>

<dialog
  bind:this={dlg}
  aria-labelledby="{uid}-title"
  aria-describedby={description ? `${uid}-desc` : undefined}
  class="modal {size === 'drawer' ? 'drawer' : `m-auto w-[calc(100%-2rem)] ${width[size]}`} p-0"
  onclose={() => {
    open = false;
    onclose?.();
  }}
  oncancel={(e) => {
    // The dialog closes itself on Escape; with edits it asks first.
    if (!dismissable || dirty) e.preventDefault();
    if (dismissable && dirty) void dismiss();
  }}
  onmousedown={(e) => (pressedBackdrop = e.target === dlg)}
  onclick={(e) => {
    if (pressedBackdrop && e.target === dlg) void dismiss();
  }}
>
  {#if open}
    <header class="modal-head">
      <div class="min-w-0">
        <h2 id="{uid}-title" class="h2">{title}</h2>
        {#if description}<p id="{uid}-desc" class="mt-0.5 text-[13px] text-muted">{description}</p>{/if}
      </div>
      {#if dismissable}
        <button type="button" class="-mr-1.5 grid size-7 shrink-0 place-items-center rounded-md text-faint transition-colors hover:bg-hover hover:text-fg" aria-label="Close" onclick={() => void dismiss()}>
          <Icon name="close" />
        </button>
      {/if}
    </header>
    <div class="modal-body">
      {@render children()}
    </div>
  {/if}
</dialog>
