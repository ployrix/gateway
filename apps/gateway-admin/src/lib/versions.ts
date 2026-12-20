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
