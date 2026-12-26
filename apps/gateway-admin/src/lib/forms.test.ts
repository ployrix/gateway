import { describe, expect, it } from 'vitest';
import { certificateToForm, describeAction, describeRoute, formToCertificate, formToListener, formToRoute, formToUpstream, listenerToForm, routeRedirect, routeToForm, upstreamToForm } from './forms';
import { validateUpstream } from './validation';

const route = { id: 'r', tenant: 't', listeners: ['web'], hosts: ['a.com'], path_prefix: '/api', priority: 3, middlewares: { compress: true }, action: { type: 'forward', upstream: 'app', rewrite: { type: 'replace_prefix', with: '/' } } };

describe('route', () => {
  it('reads a redirect to a URL and keeps a stated 302', () => {
    const item = { ...route, action: { type: 'redirect', to: 'https://x.test/', status: 302, keep_query: true } };
    const f = routeToForm(item, { tenant: 'x', listeners: [] });
    expect(f).toMatchObject({ action: 'redirect', to: 'https://x.test/', status: '302', keep_query: true });
    expect(formToRoute(item, f).action).toEqual(item.action);
  });
  it('fills a blank form with the defaults', () => {
    expect(routeToForm(null, { tenant: 'acme', listeners: ['web'] })).toMatchObject({ id: '', tenant: 'acme', listeners: ['web'], path_prefix: '/', action: 'forward' });
  });
  it('reads an item', () => {
    expect(routeToForm(route, { tenant: 'x', listeners: [] })).toMatchObject({ id: 'r', tenant: 't', hosts: ['a.com'], path_prefix: '/api', action: 'forward', upstream: 'app' });
  });
  it('keeps unknown fields and same-type action fields', () => {
    const f = { ...routeToForm(route, { tenant: '', listeners: [] }), upstream: 'other', hosts: ['b.com'] };
    const out = formToRoute(route, f);
    expect(out.priority).toBe(3);
    expect(out.middlewares).toEqual({ compress: true });
    expect(out.hosts).toEqual(['b.com']);
    expect(out.action).toEqual({ type: 'forward', upstream: 'other', rewrite: { type: 'replace_prefix', with: '/' } });
  });
  it('builds a fresh action when the type changes', () => {
    const f = { ...routeToForm(route, { tenant: '', listeners: [] }), action: 'static', root: ' /var/www ' };
    expect(formToRoute(route, f).action).toEqual({ type: 'static', root: '/var/www' });
    expect(formToRoute(route, { ...f, action: 'redirect_https', status: '' }).action).toEqual({ type: 'redirect_https' });
    expect(formToRoute(route, { ...f, action: 'respond', status: '503' }).action).toEqual({ type: 'respond', status: 503 });
    expect(formToRoute(route, { ...f, action: 'redirect', to: ' https://x.test/a ', status: '302', keep_query: false }).action).toEqual({ type: 'redirect', to: 'https://x.test/a' });
    expect(formToRoute(route, { ...f, action: 'redirect', to: 'https://x.test/a', status: '308', keep_query: true }).action).toEqual({ type: 'redirect', to: 'https://x.test/a', status: 308, keep_query: true });
    expect(formToRoute(route, { ...f, action: 'php', root: '/srv', fpm: 'unix:/run/php.sock' }).action).toEqual({ type: 'php', root: '/srv', fpm: 'unix:/run/php.sock' });
  });
  it('creates a new route item', () => {
    const f = routeToForm(null, { tenant: 't', listeners: ['web'] });
    expect(formToRoute(null, { ...f, id: 'n', hosts: ['x.com'], upstream: 'u' })).toEqual({ id: 'n', tenant: 't', listeners: ['web'], hosts: ['x.com'], path_prefix: '/', action: { type: 'forward', upstream: 'u' } });
  });
});

describe('upstream', () => {
  const up = { id: 'u', tenant: 't', targets: [{ address: '10.0.0.1:80', weight: 2 }], health_check: { path: '/h', interval_ms: 1000, timeout_ms: 500 }, fallback: 'f' };
  it('starts blank with one empty target', () => {
    expect(upstreamToForm(null, { tenant: 'x' }).targets).toEqual([{ address: '', weight: '' }]);
  });
  it('reads and writes back without losing fields', () => {
    const f = upstreamToForm(up, { tenant: '' });
    expect(f).toMatchObject({ hc_enabled: true, hc_path: '/h', hc_interval_ms: '1000', balancing: 'round_robin', targets: [{ address: '10.0.0.1:80', weight: '2' }] });
    const out = formToUpstream(up, { ...f, hc_interval_ms: '2000', targets: [...f.targets, { address: 'app:80', weight: '' }] });
    expect(out.fallback).toBe('f');
    expect(out.health_check).toEqual({ path: '/h', interval_ms: 2000, timeout_ms: 500 });
    expect(out.targets).toEqual([{ address: '10.0.0.1:80', weight: 2 }, { address: 'app:80' }]);
    expect('balancing' in out).toBe(false);
  });
  it('keeps the hash key and what a check expects', () => {
    const base = { id: 'u', tenant: 't', targets: [{ address: '10.0.0.1:80' }], balancing: 'consistent_hash' };
    for (const hash_by of ['path', { header: 'X-User' }, { query: 'id' }]) {
      const item = { ...base, hash_by, health_check: { path: '/', expect_status: 204, expect_body: 'ok' } };
      const f = upstreamToForm(item, { tenant: '' });
      expect(formToUpstream(item, f)).toEqual(item);
      expect('hash_by' in formToUpstream(item, { ...f, balancing: 'round_robin' })).toBe(false);
      expect('hash_by' in formToUpstream(item, { ...f, hash_by: 'client' })).toBe(false);
    }
  });
  it('round-trips how https applications are recognized', () => {
    const targets = [{ address: 'https://app.internal:8443' }];
    for (const tls of [
      { server_name: 'app', ca: 'PEM\n', client_certificate: { cert_path: '/c.pem', key_path: '/k.pem' } },
      { pins: [`sha256:${'00'.repeat(32)}`, `sha256:${'11'.repeat(32)}`], future: 1 },
    ]) {
      const u = { ...up, targets, tls };
      const f = upstreamToForm(u, { tenant: 't' });
      expect(formToUpstream(u, f).tls).toEqual(tls);
      // Without an https:// target the gateway refuses the block.
      expect(formToUpstream(u, { ...f, targets: [{ address: '10.0.0.1:80', weight: '' }] }).tls).toBeUndefined();
    }
    const plain = { ...up, targets };
    expect(formToUpstream(plain, upstreamToForm(plain, { tenant: 't' })).tls).toBeUndefined();
  });
  it('round-trips a sticky cookie', () => {
    for (const sticky of [{}, { cookie: 'node', max_age_seconds: 60, future: 1 }]) {
      const u = { ...up, sticky };
      expect(formToUpstream(u, upstreamToForm(u, { tenant: 't' })).sticky).toEqual(sticky);
      expect(formToUpstream(u, { ...upstreamToForm(u, { tenant: 't' }), sticky_on: false }).sticky).toBeUndefined();
      expect(validateUpstream(upstreamToForm(u, { tenant: 't' }), { otherIds: [] }).sticky_cookie).toBeUndefined();
    }
    const bad = { ...up, sticky: { cookie: 'a=b', max_age_seconds: 0 } };
    expect(validateUpstream(upstreamToForm(bad, { tenant: 't' }), { otherIds: [] })).toMatchObject({ sticky_cookie: expect.any(String), sticky_age: expect.any(String) });
  });
  it('removes the health check when disabled and sets balancing when chosen', () => {
    const f = upstreamToForm(up, { tenant: '' });
    const out = formToUpstream(up, { ...f, hc_enabled: false, balancing: 'least_connections' });
    expect('health_check' in out).toBe(false);
    expect(out.balancing).toBe('least_connections');
  });
});

describe('certificate and listener', () => {
  it('round-trips a certificate and omits default=false', () => {
    const c = { name: 'c', hosts: ['a.com'], cert_path: '/c', key_path: '/k', extra: 1 };
    const f = certificateToForm(c);
    expect(formToCertificate(c, f)).toEqual(c);
    expect(formToCertificate(c, { ...f, default: true }).default).toBe(true);
    expect(formToCertificate({ ...c, default: true }, { ...f, default: false }).default).toBe(false);
  });
  it('round-trips a listener and keeps its other settings', () => {
    const l = { name: 'web', address: '0.0.0.0:80', protocol: 'http', proxy_protocol: true };
    expect(formToListener(l, { ...listenerToForm(l), address: ' 0.0.0.0:8080 ' })).toEqual({ ...l, address: '0.0.0.0:8080' });
    expect(listenerToForm(null)).toEqual({ name: '', address: '', protocol: 'http' });
  });
});

describe('describeRoute', () => {
  it('names where a route really leads', () => {
    const action = { type: 'forward', upstream: 'app' };
    expect(describeRoute({ action })).toBe('forward to app');
    expect(describeRoute({ action, middlewares: { compress: true } })).toBe('forward to app');
    // The alias of a domain: its action never runs.
    expect(describeRoute({ action, middlewares: { redirect: { to: 'https://a.test', permanent: true, status: 308 } } })).toBe('redirect to https://a.test (308)');
    expect(describeRoute({ action, middlewares: { redirect: { to: 'https://a.test', permanent: true } } })).toBe('redirect to https://a.test (301)');
    // Turned off, it does.
    expect(describeRoute({ action, middlewares: { redirect: { to: 'https://a.test' }, disabled: ['redirect'] } })).toBe('forward to app');
  });
  it('leaves the route its action when the redirect is only for some paths', () => {
    const action = { type: 'forward', upstream: 'app' };
    const path = { type: 'replace_regex', regex: '^/blog/([0-9]+)/', with: '/posts/$1/' };
    const some = { action, middlewares: { redirect: { to: 'https://{host}', permanent: true, path } } };
    expect(routeRedirect(some)).toBeNull();
    expect(describeRoute(some)).toBe('forward to app');
    // Any other new path is for every request, and so is a route that itself has only some paths.
    for (const every of [{ type: 'replace', path: '/' }, { type: 'replace_prefix', with: '/new' }]) {
      expect(describeRoute({ action, middlewares: { redirect: { to: 'https://a.test', path: every } } })).toBe('redirect to https://a.test (302)');
    }
    expect(describeRoute({ path_prefix: '/old', action, middlewares: { redirect: { to: 'https://a.test' } } })).toBe('redirect to https://a.test (302)');
  });
});

describe('describeAction', () => {
  it('writes one line per kind', () => {
    expect(describeAction({ type: 'forward', upstream: 'a' })).toBe('forward to a');
    expect(describeAction({ type: 'redirect_https' })).toBe('redirect to HTTPS (308)');
    expect(describeAction({ type: 'respond', status: 503 })).toBe('answer 503');
    expect(describeAction({ type: 'redirect', to: 'https://x.test/a' })).toBe('redirect to https://x.test/a (302)');
    expect(describeAction({ type: 'redirect', to: 'https://x.test/a', status: 301, keep_query: true })).toBe('redirect to https://x.test/a (301, keeps the query)');
    expect(describeAction({ type: 'static', root: '/w' })).toBe('static files /w');
    expect(describeAction({ type: 'php', root: '/w' })).toBe('PHP /w');
    expect(describeAction(null)).toBe('—');
    expect(describeAction({ type: 'future' })).toBe('future');
  });
});
