import type { VersionInfo } from './types';

export interface VersionState {
  tone: 'ok' | 'bad' | 'neutral';
  text: 'Applied' | 'Refused' | 'Not applied';
  /** Why the gateway refused it. */
  detail: string;
}

/**
 * What became of a stored version: it ran, the gateway refused it (it never ran), or it
 * was stored and not applied.
 */
export function versionState(v: Pick<VersionInfo, 'applied' | 'error'>): VersionState {
  if (v.applied) return { tone: 'ok', text: 'Applied', detail: '' };
  if (v.error) return { tone: 'bad', text: 'Refused', detail: v.error };
  return { tone: 'neutral', text: 'Not applied', detail: '' };
}

/** Whether this is the version the gateway runs: one it refused never is, whatever the list says. */
export function isCurrentVersion(v: Pick<VersionInfo, 'id' | 'applied'>, current: number | null | undefined): boolean {
  return v.applied && current != null && v.id === current;
}

/**
 * The version that ran before the current one: the newest applied version older than it.
 * Refused versions never ran, so they are skipped. Null when there is none (first version).
 */
export function previousRunning<T extends Pick<VersionInfo, 'id' | 'applied'>>(versions: readonly T[], current: number | null | undefined): T | null {
  if (current == null) return null;
  let best: T | null = null;
  for (const v of versions) if (v.applied && v.id < current && (!best || v.id > best.id)) best = v;
  return best;
}

/**
 * Whether a refused apply or rollback was refused because someone applied another version since
 * the page read it. The panel answers 409 for that and also when the gateway takes its
 * configuration from elsewhere (Docker labels), which reloading does not fix.
 */
export function isStaleBase(e: { status: number; message: string }): boolean {
  return e.status === 409 && !/does not take configuration from the panel/.test(e.message);
}
