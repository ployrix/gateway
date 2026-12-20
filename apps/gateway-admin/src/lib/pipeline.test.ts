import { describe, expect, it } from 'vitest';
import { accessOrder, move, present, withOrder } from './pipeline';

const m = { ip_allowlist: ['10.0.0.0/8'], redirect: { to: 'https://e.test' }, rate_limit: { average: 1, burst: 1, period_seconds: 1 }, compress: true, request_headers: {} };

describe('middleware order', () => {
  it('lists what a route sets', () => {
    expect(present(m)).toEqual(['ip_allowlist', 'rate_limit', 'redirect', 'compress']);
    expect(present(null)).toEqual([]);
  });

  it('runs listed checks first, the rest in the canonical order', () => {
    expect(accessOrder(m, [], [])).toEqual(['ip_allowlist', 'rate_limit', 'redirect']);
    expect(accessOrder(m, ['redirect'], [])).toEqual(['redirect', 'ip_allowlist', 'rate_limit']);
    expect(accessOrder(m, ['redirect', 'basic_auth', 'countries'], ['ip_allowlist'])).toEqual(['redirect', 'rate_limit']);
    // A rate limit by consumer counts after authentication.
    expect(accessOrder({ ...m, rate_limit: { key: 'consumer' } }, ['rate_limit'], [])).toEqual(['ip_allowlist', 'redirect']);
  });

  it('moves entries', () => {
    expect(move(['a', 'b', 'c'], 2, 0)).toEqual(['c', 'a', 'b']);
    expect(move(['a', 'b', 'c'], 0, 5)).toEqual(['a', 'b', 'c']);
  });

  it('writes only what changes the route', () => {
    expect(withOrder(m, ['ip_allowlist'], [])).toEqual(m);
    expect(withOrder(m, ['redirect'], ['compress', 'jwt'])).toEqual({ ...m, order: ['redirect', 'ip_allowlist', 'rate_limit'], disabled: ['compress'] });
    expect(withOrder({ ...m, order: ['redirect'], disabled: ['compress'] }, [], [])).toEqual(m);
    expect(withOrder(undefined, ['redirect'], [])).toBeUndefined();
  });
});
