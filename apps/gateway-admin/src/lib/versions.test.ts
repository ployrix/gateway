import { describe, expect, it } from 'vitest';
import { isCurrentVersion, isStaleBase, previousRunning, versionState } from './versions';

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

describe('previousRunning', () => {
  const list = [
    { id: 5, applied: true },
    { id: 4, applied: true },
    { id: 3, applied: false },
    { id: 2, applied: false },
    { id: 1, applied: true },
  ];
  it('is the newest applied version older than the current one, skipping refused ones', () => {
    expect(previousRunning(list, 5)?.id).toBe(4);
    expect(previousRunning(list, 4)?.id).toBe(1);
  });
  it('is null for the first version or an unknown current', () => {
    expect(previousRunning(list, 1)).toBeNull();
    expect(previousRunning(list, null)).toBeNull();
  });
});

describe('isStaleBase', () => {
  it('is a stale base for a 409 about a newer version, not for a gateway that refuses the panel', () => {
    expect(isStaleBase({ status: 409, message: 'the configuration changed since you opened it (now version 7); reload and apply again' })).toBe(true);
    expect(isStaleBase({ status: 409, message: 'the gateway does not take configuration from the panel: the configuration comes from Docker labels' })).toBe(false);
    expect(isStaleBase({ status: 400, message: 'the configuration is not valid' })).toBe(false);
  });
});
