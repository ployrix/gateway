import { describe, expect, it } from 'vitest';
import { isCurrentVersion, versionState } from './versions';

describe('version state', () => {
  it('labels a version that ran as applied', () => {
    expect(versionState({ applied: true, error: null })).toEqual({ tone: 'ok', text: 'Applied', detail: '' });
  });

  it('labels a version the gateway refused, with its reason', () => {
    expect(versionState({ applied: false, error: 'routes[0]: needs the AI gateway' })).toEqual({ tone: 'bad', text: 'Refused', detail: 'routes[0]: needs the AI gateway' });
  });

  it('labels a stored version that was not applied', () => {
    expect(versionState({ applied: false, error: null })).toEqual({ tone: 'neutral', text: 'Not applied', detail: '' });
    expect(versionState({ applied: false, error: '' })).toMatchObject({ text: 'Not applied' });
  });

  it('never calls a refused version the current one', () => {
    expect(isCurrentVersion({ id: 4, applied: true }, 4)).toBe(true);
    expect(isCurrentVersion({ id: 5, applied: false }, 5)).toBe(false);
    expect(isCurrentVersion({ id: 3, applied: true }, 4)).toBe(false);
    expect(isCurrentVersion({ id: 3, applied: true }, null)).toBe(false);
  });
});
