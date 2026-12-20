// App-wide confirmation dialog and toast messages. One host component
// (DialogHost) renders both; any module may call these functions.

export interface ConfirmOptions {
  title: string;
  /** What happens, in a sentence or two. */
  message: string;
  confirmLabel?: string;
  /** Style the confirm button as destructive. */
  danger?: boolean;
}

interface Pending extends ConfirmOptions {
  resolve: (ok: boolean) => void;
}

export const confirmState = $state<{ current: Pending | null }>({ current: null });

/** Asks the user to confirm; resolves `false` when dismissed. */
export function confirmAction(opts: ConfirmOptions): Promise<boolean> {
  // A second request while one is open cancels the first.
  confirmState.current?.resolve(false);
  return new Promise((resolve) => {
    confirmState.current = { ...opts, resolve };
  });
}

export function answerConfirm(ok: boolean): void {
  const pending = confirmState.current;
  confirmState.current = null;
  pending?.resolve(ok);
}

export type ToastKind = 'success' | 'error' | 'info';

export interface Toast {
  id: number;
  kind: ToastKind;
  message: string;
}

export const toasts = $state<{ items: Toast[] }>({ items: [] });

const MAX_TOASTS = 4;
let nextId = 1;

/** Shows a short message; errors stay longer. Returns its id. */
export function toast(message: string, kind: ToastKind = 'success', ms = kind === 'error' ? 8000 : 4000): number {
  const id = nextId++;
  toasts.items = [...toasts.items, { id, kind, message }].slice(-MAX_TOASTS);
  if (ms > 0 && typeof setTimeout !== 'undefined') setTimeout(() => dismissToast(id), ms);
  return id;
}

export function dismissToast(id: number): void {
  toasts.items = toasts.items.filter((t) => t.id !== id);
}
