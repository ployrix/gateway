import { describe, expect, it } from 'vitest';
import { formToTraffic, trafficSummary, trafficToForm, validateTraffic } from './routeTraffic';

const ctx = { upstream: 'app', tenant: 't', upstreams: [{ id: 'app', tenant: 't' }, { id: 'shadow', tenant: 't' }, { id: 'theirs', tenant: 'o' }] };

describe('a new mirror', () => {
  it('starts with a real 10 % share, an existing one keeps its own', () => {
    expect(trafficToForm(null).percent).toBe('10');
    expect(trafficToForm({ mirror: { upstream: 'shadow', percent: 5 } }).percent).toBe('5');
  });
});

describe('route traffic', () => {
  it('round-trips and keeps unknown fields', () => {
    const route = { retry: { attempts: 3, statuses: [503], future: 1 }, mirror: { upstream: 'shadow', percent: 5, other: true } };
    const f = trafficToForm(route);
    expect(f.retry && f.mirror).toBe(true);
    expect(f.statuses).toBe('503');
    const out = formToTraffic(route, f);
    expect(out.retry).toMatchObject({ attempts: 3, statuses: [503], future: 1, methods: ['GET', 'HEAD', 'OPTIONS'] });
    expect(out.mirror).toMatchObject({ upstream: 'shadow', percent: 5, other: true, methods: ['GET', 'HEAD'] });
    expect(formToTraffic(route, { ...f, retry: false, mirror: false })).toEqual({ retry: undefined, mirror: undefined });
  });

  it('refuses what the gateway refuses', () => {
    const f = { ...trafficToForm(null), retry: true, mirror: true };
    expect(validateTraffic({ ...f, statuses: '404', upstream: 'shadow', percent: '5' }, ctx).statuses).toMatch(/429/);
    expect(validateTraffic({ ...f, attempts: '9', upstream: 'shadow', percent: '5' }, ctx).attempts).toBeDefined();
    expect(validateTraffic({ ...f, onTimeout: true, upstream: 'shadow', percent: '5' }, ctx).perTry).toMatch(/Needed/);
    expect(validateTraffic({ ...f, upstream: 'app', percent: '5' }, ctx).upstream).toMatch(/differ/);
    expect(validateTraffic({ ...f, upstream: 'theirs', percent: '5' }, ctx).upstream).toMatch(/tenant/);
    expect(validateTraffic({ ...f, upstream: 'shadow', percent: '' }, ctx).percent).toBeDefined();
    expect(validateTraffic({ ...f, upstream: 'shadow', percent: '5', mirrorMethods: ['POST'] }, ctx).mirrorMethods).toMatch(/Allow writes/);
    expect(validateTraffic({ ...f, upstream: 'shadow', percent: '5', mirrorMethods: ['POST'], allowWrites: true }, ctx)).toEqual({});
    expect(validateTraffic({ ...f, onConnect: false, upstream: 'shadow', percent: '5' }, ctx).statuses).toMatch(/Retries nothing/);
  });

  it('summarizes', () => {
    expect(trafficSummary({ retry: { attempts: 3 }, mirror: { upstream: 's', percent: 10 } })).toBe('retry ×3, mirror 10 % → s');
    expect(trafficSummary({})).toBe('');
  });
});
