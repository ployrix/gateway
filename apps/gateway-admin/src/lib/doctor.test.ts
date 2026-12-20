import { describe, expect, it } from 'vitest';
import { findingsFor, undoTarget, type Finding } from './doctor';
import { navVisible } from './nav';

const check: Finding = {
  id: 'CFG-004', subject: 'route www', area: 'security', category: 'config', severity: 'warning',
  title: 'Missing headers', evidence: '', expected: '', explanation: '', fix: '', auto_fix: true, basis: 'measured',
};
const tls: Finding = { ...check, id: 'TLS-101', subject: 'www.example.org', category: 'tls', auto_fix: false, severity: 'passed' };
const upstream: Finding = { ...check, id: 'UPS-003', area: 'performance', category: 'upstream', auto_fix: false, severity: 'recommendation' };
const all = [check, tls, upstream];

describe('Doctor views', () => {
  it('only advertises diagnostics to readers', () => {
    expect(navVisible((permission) => permission === 'read').some((n) => n.href === '/doctor')).toBe(true);
    expect(navVisible((permission) => permission !== 'read').some((n) => n.href === '/doctor')).toBe(false);
  });
  it('matches the checked domain, never an untested selection', () => {
    expect(findingsFor(all, 'domains', '')).toEqual([]);
    expect(findingsFor(all, 'domains', 'example.org')).toEqual([]);
    expect(findingsFor(all, 'domains', tls.subject)).toEqual([tls]);
  });
  it('keeps recommendations, categories and areas distinct', () => {
    expect(findingsFor(all, 'overview', '')).toEqual(all);
    expect(findingsFor(all, 'security', '')).toEqual([check, tls]);
    expect(findingsFor(all, 'performance', '')).toEqual([upstream]);
    expect(findingsFor(all, 'backends', '')).toEqual([upstream]);
    expect(findingsFor(all, 'tls', '')).toEqual([tls]);
    expect(findingsFor(all, 'recommendations', '')).toEqual([check, upstream]);
  });

  it('only undoes the current Doctor change and skips failed versions', () => {
    const v = { id: 5, applied: true, note: 'Doctor CFG-004 from version 3', author: 'test', error: null, created_at: 10 };
    const versions = [v, { ...v, id: 4, applied: false }, { ...v, id: 3, note: 'Manual' }];
    expect(undoTarget({ current: 5, versions })).toEqual({ base: 5, id: 3 });
    expect(undoTarget({ current: 4, versions })).toBeNull();
    expect(undoTarget({ current: 3, versions })).toBeNull();
    expect(undoTarget({ current: 5, versions: [v] })).toBeNull();
    expect(undoTarget({ current: null, versions })).toBeNull();
    expect(undoTarget({ current: 5, versions: [v, { ...v, id: 4, note: 'manual' }] })).toBeNull();
    expect(undoTarget({ current: 5, versions: [{ ...v, note: 'Doctor manual' }, ...versions.slice(1)] })).toBeNull();
  });
});
