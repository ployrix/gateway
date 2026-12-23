import { describe, expect, it } from 'vitest';
import {
  addressProblem,
  targetProblem,
  hasErrors,
  hostProblem,
  hostsProblem,
  idProblem,
  pathPrefixProblem,
  socketProblem,
  splitList,
  uniqueIdProblem,
  validateCertificate,
  validateListener,
  validateRoute,
  validateSite,
  validateUpstream,
  type RouteForm,
} from './validation';

describe('lists and ids', () => {
  it('splits on whitespace and commas', () => {
    expect(splitList('a.com, b.com\nc.com  d.com,,')).toEqual(['a.com', 'b.com', 'c.com', 'd.com']);
    expect(splitList('')).toEqual([]);
  });
  it('checks ids like the server', () => {
    expect(idProblem('shop-web.1_a')).toBeNull();
    expect(idProblem('')).toBe('Required.');
    expect(idProblem('-a')).not.toBeNull();
    expect(idProblem('A')).not.toBeNull();
    expect(idProblem('a b')).not.toBeNull();
    expect(idProblem('a'.repeat(129))).not.toBeNull();
    expect(idProblem('a'.repeat(128))).toBeNull();
  });
  it('checks uniqueness', () => {
    expect(uniqueIdProblem('x', ['x'], 'route')).toBe("Another route already uses 'x'.");
    expect(uniqueIdProblem('y', ['x'], 'route')).toBeNull();
  });
});

describe('hosts', () => {
  it('accepts names, wildcards, IPs and (for routes) the catch-all', () => {
    for (const h of ['example.com', 'a.b.example.com', '*.example.com', '10.0.0.1', '[::1]', 'localhost']) expect(hostProblem(h)).toBeNull();
    expect(hostProblem('*', true)).toBeNull();
  });
  it('rejects bad hosts', () => {
    expect(hostProblem('*')).not.toBeNull();
    expect(hostProblem('*.com')).toMatch(/two labels/);
    expect(hostProblem('Example.com')).toMatch(/lower case/);
    expect(hostProblem('exa mple.com')).not.toBeNull();
    expect(hostProblem('-a.com')).not.toBeNull();
    expect(hostProblem('http://a.com')).not.toBeNull();
    expect(hostProblem('')).not.toBeNull();
  });
  it('checks a list', () => {
    expect(hostsProblem([])).toBe('Add at least one host.');
    expect(hostsProblem([], { required: false })).toBeNull();
    expect(hostsProblem(['a.com', 'a.com'])).toMatch(/twice/);
    expect(hostsProblem(['a.com', 'bad host'])).not.toBeNull();
  });
});

describe('addresses', () => {
  it('accepts host:port forms', () => {
    for (const a of ['10.0.0.5:8080', 'app:3000', 'my-app.internal:80', '[::1]:8080', '127.0.0.1:1']) expect(addressProblem(a)).toBeNull();
  });
  it('rejects the rest', () => {
    expect(addressProblem('')).toBe('Required.');
    expect(addressProblem('10.0.0.5')).toMatch(/host:port/);
    expect(addressProblem('10.0.0.5:0')).toMatch(/port/);
    expect(addressProblem('10.0.0.5:70000')).toMatch(/port/);
    expect(addressProblem('::1:80')).toMatch(/brackets/);
    expect(addressProblem('Bad Host:80')).not.toBeNull();
    expect(addressProblem('app:080')).toMatch(/port/);
  });
  it('listener addresses must be IPs', () => {
    expect(socketProblem('0.0.0.0:80')).toBeNull();
    expect(socketProblem('[::]:443')).toBeNull();
    expect(socketProblem('example.com:80')).toMatch(/IP/);
  });
  it('checks path prefixes', () => {
    expect(pathPrefixProblem('/')).toBeNull();
    expect(pathPrefixProblem('/api/v1')).toBeNull();
    expect(pathPrefixProblem('api')).toMatch(/Must start/);
    expect(pathPrefixProblem('/api/')).toMatch(/end/);
    expect(pathPrefixProblem('/a?b')).not.toBeNull();
    expect(pathPrefixProblem('/a/../b')).toMatch(/segments/);
    expect(pathPrefixProblem('/a b')).not.toBeNull();
  });
});

const route = (o: Partial<RouteForm> = {}): RouteForm => ({ id: 'r1', tenant: 't', hosts: ['a.com'], path_prefix: '/', listeners: ['web'], action: 'forward', upstream: 'app', status: '', root: '', fpm: '', ...o });
const rctx = { otherIds: ['r0'], listeners: ['web', 'tls'], upstreams: ['app'] };

describe('route form', () => {
  it('is clean when valid', () => {
    expect(hasErrors(validateRoute(route(), rctx))).toBe(false);
  });
  it('finds each problem', () => {
    const e = validateRoute(route({ id: 'r0', tenant: ' ', hosts: [], path_prefix: 'x', listeners: [], upstream: '' }), rctx);
    expect(Object.keys(e).sort()).toEqual(['hosts', 'id', 'listeners', 'path_prefix', 'tenant', 'upstream']);
  });
  it('checks references', () => {
    expect(validateRoute(route({ listeners: ['nope'] }), rctx).listeners).toMatch(/nope/);
    expect(validateRoute(route({ upstream: 'nope' }), rctx).upstream).toMatch(/nope/);
  });
  it('checks action-specific fields', () => {
    expect(validateRoute(route({ action: 'redirect_https', status: '200' }), rctx).status).toMatch(/redirect/);
    expect(validateRoute(route({ action: 'redirect_https', status: '' }), rctx).status).toBeUndefined();
    expect(validateRoute(route({ action: 'respond', status: '999' }), rctx).status).toBeDefined();
    expect(validateRoute(route({ action: 'respond', status: '' }), rctx).status).toBe('Required.');
    expect(validateRoute(route({ action: 'respond', status: '503' }), rctx).status).toBeUndefined();
    // A fixed answer has no Location: redirect statuses point to the redirect action.
    for (const st of ['301', '302', '303', '307', '308']) expect(validateRoute(route({ action: 'respond', status: st }), rctx).status).toMatch(/Redirect to a URL/);
    expect(validateRoute(route({ action: 'respond', status: '150' }), rctx).status).toMatch(/200 and 599/);
    expect(validateRoute(route({ action: 'redirect_https', status: '303' }), rctx).status).toMatch(/301, 302, 307 or 308/);
  });
  it('checks a redirect to a URL like the gateway', () => {
    const r = (to: string, more: Partial<RouteForm> = {}) => validateRoute(route({ action: 'redirect', to, status: '', ...more }), rctx);
    expect(hasErrors(r('https://example.com/new?x=1#top'))).toBe(false);
    expect(hasErrors(r('http://10.0.0.5:8080/a'))).toBe(false);
    expect(hasErrors(r('https://[2001:db8::1]:8443/'))).toBe(false);
    expect(r('').to).toMatch(/Required/);
    expect(r('/relative').to).toMatch(/absolute/);
    expect(r('ftp://example.com/').to).toMatch(/absolute/);
    expect(r('https://Example.com/').to).toMatch(/lower-case/);
    expect(r('https://ex_ample.com/').to).toMatch(/lower-case/);
    expect(r('https://user:pw@example.com/').to).toMatch(/user name/);
    expect(r('https://example.com/a b').to).toMatch(/spaces/);
    expect(r('https://example.com/ü').to).toMatch(/ASCII/);
    expect(r('https://example.com\\@evil.test/').to).toMatch(/backslash/);
    expect(r('https://example.com:0/').to).toMatch(/port/);
    expect(r('https://example.com:080/').to).toMatch(/port/);
    expect(r(`https://example.com/${'a'.repeat(2048)}`).to).toMatch(/2048/);
    expect(r('https://example.com/', { status: '303' }).status).toMatch(/301, 302, 307 or 308/);
    expect(r('https://example.com/', { status: '308' }).status).toBeUndefined();
    expect(r('https://example.com/#x', { keep_query: true }).keep_query).toMatch(/fragment/);
    expect(r('https://example.com/?a=1', { keep_query: true }).keep_query).toBeUndefined();
    expect(validateRoute(route({ action: 'static', root: 'www' }), rctx).root).toBeDefined();
    expect(validateRoute(route({ action: 'static', root: '/var/www' }), rctx).root).toBeUndefined();
    // forward-only checks do not fire for other actions
    expect(validateRoute(route({ action: 'static', root: '/x', upstream: '' }), rctx).upstream).toBeUndefined();
    expect(validateRoute(route({ action: 'php', root: '/x', fpm: '' }), rctx).fpm).toBeDefined();
    expect(validateRoute(route({ action: 'php', root: '/x', fpm: 'unix:/run/php.sock' }), rctx).fpm).toBeUndefined();
  });
  it('allows the catch-all host', () => {
    expect(validateRoute(route({ hosts: ['*'] }), rctx).hosts).toBeUndefined();
  });
});

describe('upstream form', () => {
  const base = { id: 'u', tenant: 't', targets: [{ address: '10.0.0.1:80', weight: '' }], balancing: 'round_robin', hash_by: 'client', hash_name: '', sticky_on: false, sticky_cookie: '', sticky_age: '', tls_name: '', tls_ca: '', tls_pins: '', tls_cert: '', tls_key: '', hc_enabled: false, hc_path: '/', hc_interval_ms: '', hc_status: '', hc_body: '' };
  it('is clean when valid', () => {
    expect(hasErrors(validateUpstream(base, { otherIds: [] }))).toBe(false);
  });
  it('asks for the name a hash key needs', () => {
    const name = (over: object) => validateUpstream({ ...base, balancing: 'consistent_hash', ...over }, { otherIds: [] }).hash_name;
    expect(name({ hash_by: 'path' })).toBeUndefined();
    expect(name({ hash_by: 'header', hash_name: 'X-User' })).toBeUndefined();
    expect(name({ hash_by: 'header' })).toBeDefined();
    expect(name({ hash_by: 'cookie', hash_name: 'a=b' })).toBeDefined();
    expect(name({ hash_by: 'header', balancing: 'round_robin' })).toBeUndefined();
  });
  it('needs targets and checks each one', () => {
    expect(validateUpstream({ ...base, targets: [] }, { otherIds: [] }).targets).toBeDefined();
    const e = validateUpstream({ ...base, targets: [{ address: 'bad', weight: '' }, { address: '10.0.0.1:80', weight: '0' }, { address: '10.0.0.1:80', weight: '' }] }, { otherIds: [] });
    expect(e.target?.[0]).toMatch(/host:port/);
    expect(e.target?.[1]).toMatch(/Weight/);
    expect(e.target?.[2]).toMatch(/twice/);
  });
  it('takes https targets, all or none', () => {
    for (const a of ['https://app.internal', 'https://app.internal:8443', 'https://10.0.0.1', 'https://[fd00::1]', 'https://[fd00::1]:8443', 'https://app/', 'unix:/run/app.sock', '10.0.0.1:80'])
      expect(targetProblem(a), a).toBeNull();
    for (const a of ['https://', 'https://app/path', 'https://u@app', 'https://app:0', 'https://fd00::1', 'https://a b', 'http://app:80', 'unix:app.sock', ''])
      expect(targetProblem(a), a).not.toBeNull();
    const mixed = validateUpstream({ ...base, targets: [{ address: 'https://10.0.0.1', weight: '' }, { address: '10.0.0.2:80', weight: '' }] }, { otherIds: [] });
    expect(mixed.target).toEqual({ 1: expect.stringMatching(/all of them/) });
  });
  it('checks how the application is recognized, only with https targets', () => {
    const ca = '-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n';
    const pin = `sha256:${'aB'.repeat(32)}`;
    const errors = (f: Partial<typeof base>, address = 'https://10.0.0.1') => Object.keys(validateUpstream({ ...base, targets: [{ address, weight: '' }], ...f }, { otherIds: [] }));
    for (const ok of [{}, { tls_name: 'app.internal' }, { tls_name: 'fd00::1' }, { tls_ca: ca }, { tls_pins: `${pin}\n\n${pin}` }, { tls_cert: '/c.pem', tls_key: '/k.pem' }]) expect(errors(ok)).toEqual([]);
    expect(errors({ tls_name: 'app:443' })).toEqual(['tls_name']);
    expect(errors({ tls_ca: 'x' })).toEqual(['tls_ca']);
    expect(errors({ tls_ca: `${ca}-----BEGIN PRIVATE KEY-----` })).toEqual(['tls_ca']);
    expect(errors({ tls_pins: 'sha256:00' })).toEqual(['tls_pins']);
    expect(errors({ tls_pins: pin, tls_ca: ca })).toEqual(['tls_pins']);
    expect(errors({ tls_cert: '/c.pem' })).toEqual(['tls_key']);
    expect(errors({ tls_name: 'app:443', tls_ca: 'x', tls_pins: 'x' }, '10.0.0.1:80')).toEqual([]);
  });
  it('checks the health check only when enabled', () => {
    expect(validateUpstream({ ...base, hc_path: 'x', hc_interval_ms: '5' }, { otherIds: [] }).hc_path).toBeUndefined();
    const e = validateUpstream({ ...base, hc_enabled: true, hc_path: 'x', hc_interval_ms: '5' }, { otherIds: [] });
    expect(e.hc_path).toBeDefined();
    const statuses = (hc_status: string) => validateUpstream({ ...base, hc_enabled: true, hc_status }, { otherIds: [] }).hc_status;
    for (const ok of ['', '200', '2xx', '200-399', ' 2xx, 401 ']) expect(statuses(ok)).toBeUndefined();
    for (const bad of ['2x', '1xx', '600', '299-200', '200,', 'ok']) expect(statuses(bad)).toBeDefined();
    expect(validateUpstream({ ...base, hc_enabled: true, hc_body: 'ş'.repeat(129) }, { otherIds: [] }).hc_body).toBeDefined();
    expect(e.hc_interval_ms).toBeDefined();
  });
  it('checks id uniqueness', () => {
    expect(validateUpstream(base, { otherIds: ['u'] }).id).toBeDefined();
  });
});

describe('certificate form', () => {
  const base = { name: 'c', hosts: ['a.com'], cert_path: '/c.pem', key_path: '/k.pem', default: false };
  it('is clean when valid', () => {
    expect(hasErrors(validateCertificate(base, { otherNames: [], otherHosts: [] }))).toBe(false);
  });
  it('needs hosts unless default', () => {
    expect(validateCertificate({ ...base, hosts: [] }, { otherNames: [], otherHosts: [] }).hosts).toBeDefined();
    expect(validateCertificate({ ...base, hosts: [], default: true }, { otherNames: [], otherHosts: [] }).hosts).toBeUndefined();
  });
  it('detects host clashes and relative paths', () => {
    const e = validateCertificate({ ...base, cert_path: 'c.pem' }, { otherNames: ['c'], otherHosts: ['a.com'] });
    expect(e.hosts).toMatch(/another certificate/);
    expect(e.name).toBeDefined();
    expect(e.cert_path).toBeDefined();
    expect(e.key_path).toBeUndefined();
  });
});

describe('listener form', () => {
  it('checks name, address and protocol', () => {
    expect(hasErrors(validateListener({ name: 'web', address: '0.0.0.0:80', protocol: 'http' }, { otherNames: [], otherAddresses: [] }))).toBe(false);
    const e = validateListener({ name: 'web', address: '0.0.0.0:80', protocol: 'udp' }, { otherNames: ['web'], otherAddresses: ['0.0.0.0:80'] });
    expect(Object.keys(e).sort()).toEqual(['address', 'name', 'protocol']);
  });
});

describe('site form', () => {
  const ctx = { listeners: ['web'], usedHosts: ['taken.com'] };
  const ok = { domains: ['a.com'], targets: ['10.0.0.1:80'], listeners: ['web'], tenant: 't' };
  it('is clean when valid', () => {
    expect(hasErrors(validateSite(ok, ctx))).toBe(false);
  });
  it('finds problems', () => {
    expect(validateSite({ ...ok, domains: ['taken.com'] }, ctx).domains).toMatch(/already has a route/);
    expect(validateSite({ ...ok, domains: ['*'] }, ctx).domains).toBeDefined();
    expect(validateSite({ ...ok, targets: [] }, ctx).targets).toBeDefined();
    expect(validateSite({ ...ok, targets: ['x'] }, ctx).targets).toMatch(/^x:/);
    expect(validateSite({ ...ok, targets: ['a:1', 'a:1'] }, ctx).targets).toMatch(/twice/);
    expect(validateSite({ ...ok, listeners: [] }, ctx).listeners).toBeDefined();
    expect(validateSite({ ...ok, tenant: '' }, ctx).tenant).toBeDefined();
  });
});
