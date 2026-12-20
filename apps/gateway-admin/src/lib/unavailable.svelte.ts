import { ApiError, errorMessage } from './api';
import { removedText } from './unavailable';
import type { RemoveUnavailableResult } from './types';

export interface RemoveDeps {
  /** `POST /config/remove-unavailable`. */
  call: (body: { dry_run: true } | { base: number }) => Promise<RemoveUnavailableResult>;
  /** Reloads what the page shows (status, configuration, versions). */
  refresh: () => void | Promise<void>;
  notify: (message: string) => void;
}

/**
 * Removing the parts this build cannot serve: a dry run lists every part first, and only
 * that list, confirmed, is removed (on the version the dry run saw).
 */
export class RemoveUnavailable {
  open = $state(false);
  phase = $state<'listing' | 'ready' | 'removing'>('listing');
  /** The dry run: what would be removed, and the version it was made on. */
  plan = $state.raw<RemoveUnavailableResult | null>(null);
  error = $state('');
  private seq = 0;

  constructor(private deps: RemoveDeps) {}

  get canConfirm(): boolean {
    return this.phase === 'ready' && this.plan !== null && this.plan.removed.length > 0;
  }

  /** Opens the dialog and asks the gateway what would be removed; nothing changes yet. */
  async start(): Promise<void> {
    this.open = true;
    this.error = '';
    this.plan = null;
    await this.list();
  }

  private async list(): Promise<void> {
    const my = ++this.seq;
    this.phase = 'listing';
    try {
      const plan = await this.deps.call({ dry_run: true });
      if (my !== this.seq) return;
      this.plan = plan;
    } catch (e) {
      if (my !== this.seq) return;
      this.plan = null;
      this.error = errorMessage(e);
    } finally {
      if (my === this.seq) this.phase = 'ready';
    }
  }

  /** Removes the listed parts as a new version. False when it failed (see `error`). */
  async confirm(): Promise<boolean> {
    const plan = this.plan;
    if (!plan || !this.canConfirm) return false;
    this.phase = 'removing';
    this.error = '';
    try {
      const done = await this.deps.call({ base: plan.version });
      this.open = false;
      this.plan = null;
      this.phase = 'ready';
      this.deps.notify(removedText(done.removed, done.version));
      await this.deps.refresh();
      return true;
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        // The list was made on a version that is no longer the running one: show the new list.
        await this.list();
        this.error = `The configuration changed since this list was made: ${errorMessage(e)}. Check the list again.`;
      } else {
        this.error = errorMessage(e);
        this.phase = 'ready';
      }
      return false;
    }
  }

  close(): void {
    this.seq++;
    this.open = false;
  }
}
