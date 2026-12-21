import { describe, expect, it } from 'vitest';
import type { RouteRate } from './traffic';
import { pushBounded, sparkPoints, summarize } from './trafficsummary';

const row = (route: string, rps: number | null, errorShare: number | null, p95Ms: number | null, unmatched = false): RouteRate =>
  ({ route, rps, errorShare, meanMs: null, total: 0, fiveXx: 0, p50Ms: null, p95Ms, ...(unmatched ? { unmatched: true } : {}) }) as RouteRate;

describe('summarize', () => {
  it('adds rates, weights errors by traffic and finds the slowest route', () => {
    const s = summarize([row('api', 3, 0, 40), row('site', 1, 0.5, 120), row('(no route)', 0.5, 1, 999, true)]);
    expect(s.rps).toBe(4.5);
    expect(s.errorShare).toBeCloseTo((0.5 + 0.5) / 4.5);
    expect(s.slowest).toEqual({ route: 'site', ms: 120 });
    expect(s.unmatchedRps).toBe(0.5);
  });
  it('knows nothing before two readings', () => {
    expect(summarize([row('api', null, null, null)])).toEqual({ rps: null, errorShare: null, slowest: null, unmatchedRps: null });
    expect(summarize([])).toEqual({ rps: null, errorShare: null, slowest: null, unmatchedRps: null });
  });
});

describe('sparkline helpers', () => {
  it('keeps the latest values only', () => {
    expect(pushBounded([1, 2, 3], 4, 3)).toEqual([2, 3, 4]);
  });
  it('draws from the bottom up', () => {
    expect(sparkPoints([1], 10, 10)).toBe('');
    expect(sparkPoints([0, 2], 10, 10)).toBe('0.0,9.0 10.0,2.6');
    expect(sparkPoints([0, 0], 10, 10)).toBe('0.0,9.0 10.0,9.0');
  });
});
