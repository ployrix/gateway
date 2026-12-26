import { describe, expect, it } from 'vitest';
import { changeLines, errorPlace } from './review';

const before = {
  version: 1,
  upstreams: [{ id: 'api', targets: [{ address: '127.0.0.1:1' }, { address: '127.0.0.1:2' }] }, { id: 'old', targets: [] }],
  routes: [{ id: 'site', hosts: ['a.test'] }],
  limits: { max_connections: 10 },
};
const after = {
  version: 1,
  upstreams: [{ id: 'api', targets: [{ address: '127.0.0.1:1' }] }],
  routes: [{ id: 'site', hosts: ['a.test'] }, { id: 'new', hosts: ['b.test'] }],
  limits: { max_connections: 20 },
};

describe('changeLines', () => {
  it('names each entry added, changed or removed, and the settings that differ', () => {
    expect(changeLines(before, after)).toEqual([
      { op: 'added', what: 'Route new', tab: 'routes' },
      { op: 'changed', what: 'Upstream api', tab: 'upstreams' },
      { op: 'removed', what: 'Upstream old', tab: 'upstreams' },
      { op: 'changed', what: 'Setting limits', tab: 'settings' },
    ]);
  });
  it('says what a route does, and what its action became', () => {
    const r = (action: unknown) => ({ version: 1, routes: [{ id: 'dl', hosts: ['get.test'], action }] });
    expect(changeLines(r({ type: 'respond', status: 404 }), r({ type: 'redirect', to: 'https://x.test/f' }))).toEqual([
      { op: 'changed', what: 'Route dl', tab: 'routes', detail: 'answer 404 → redirect to https://x.test/f (302)' },
    ]);
    expect(changeLines({ version: 1, routes: [] }, r({ type: 'redirect', to: 'https://x.test/f', status: 308 }))[0]?.detail).toBe('redirect to https://x.test/f (308)');
  });
  it('does not say that a route stops at a redirect for some of its paths', () => {
    const r = (more: object) => ({ version: 1, routes: [{ id: 'blog', hosts: ['a.test'], action: { type: 'forward', upstream: 'app' }, ...more }] });
    const redirect = { to: 'https://{host}', permanent: true };
    const some = { ...redirect, path: { type: 'replace_regex', regex: '^/blog/([0-9]+)/', with: '/posts/$1/' } };
    expect(changeLines(r({}), r({ middlewares: { redirect: some } }))[0]?.detail).toBeUndefined();
    expect(changeLines(r({}), r({ middlewares: { redirect } }))[0]?.detail).toBe('forward to app → redirect to https://{host} (301)');
  });
  it('is empty when nothing differs or a side is not a document', () => {
    expect(changeLines(before, structuredClone(before))).toEqual([]);
    expect(changeLines(null, after)).toEqual([]);
  });
});

describe('errorPlace', () => {
  it('names the entry an indexed path points at, with the field and its tab', () => {
    expect(errorPlace('routes[1].hosts[0]', after)).toEqual({ label: 'Route new', field: 'hosts[0]', tab: 'routes' });
    expect(errorPlace('upstreams[0]', after)).toEqual({ label: 'Upstream api', field: '', tab: 'upstreams' });
    expect(errorPlace('tcp_routes[0].sni', after)).toEqual({ label: 'TCP route #1', field: 'sni', tab: 'tcp' });
    expect(errorPlace('udp_routes[0].listeners[0]', { version: 1, udp_routes: [{ id: 'dns' }] })).toEqual({ label: 'UDP route dns', field: 'listeners[0]', tab: 'udp' });
  });
  it('points other paths at their setting, and an empty path at the document', () => {
    expect(errorPlace('limits.max_connections', after)).toEqual({ label: 'Setting limits', field: 'max_connections', tab: 'settings' });
    expect(errorPlace('acme.email', after)).toEqual({ label: 'Setting acme', field: 'email', tab: 'acme' });
    expect(errorPlace('', after)).toEqual({ label: 'The document', field: '', tab: 'json' });
  });
});
