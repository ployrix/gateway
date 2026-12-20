import { untrack } from 'svelte';
import { ApiError, errorMessage } from './api';

export type LoadKind = 'loading' | 'error' | 'denied' | 'notfound' | 'ready';

export function classify(e: unknown): Exclude<LoadKind, 'loading' | 'ready'> {
  if (e instanceof ApiError) {
    if (e.status === 403) return 'denied';
    if (e.status === 404) return 'notfound';
  }
  return 'error';
}

/** Reactive async loader with explicit loading / error / denied states. */
export class Loader<T> {
  data = $state.raw<T | null>(null);
  error = $state.raw<unknown>(null);
  loading = $state(true);
  private seq = 0;
  constructor(private fn: () => Promise<T>) {}

  /** `silent` refreshes keep showing current data (polling). */
  async run(silent = false): Promise<void> {
    const my = ++this.seq;
    // Nothing read here may become a dependency of an effect that calls `run`.
    const call = untrack(() => {
      if (!silent || this.data === null) this.loading = true;
      return this.fn();
    });
    try {
      const d = await call;
      if (my !== this.seq) return;
      this.data = d;
      this.error = null;
    } catch (e) {
      if (my !== this.seq) return;
      if (!silent || this.data === null) this.error = e;
      else this.error = e;
    } finally {
      if (my === this.seq) this.loading = false;
    }
  }

  get kind(): LoadKind {
    if (this.error && this.data === null) return classify(this.error);
    if (this.data === null) return 'loading';
    return 'ready';
  }
  get message(): string {
    return this.error ? errorMessage(this.error) : '';
  }
}
