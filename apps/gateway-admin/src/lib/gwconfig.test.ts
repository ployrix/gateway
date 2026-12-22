import { describe, expect, it } from 'vitest';
import { addSite, commonTenant, list, merge, parseDoc, removeAt, slug, summarize, uniqueId, upsert, usedBy, type Doc } from './gwconfig';

const doc: Doc = {
  version: 1,
  listeners: [{ name: 'web', address: '0.0.0.0:80', protocol: 'http' }],
  upstreams: [{ id: 'app', tenant: 'acme', targets: [{ address: '10.0.0.1:80' }], balancing: 'round_robin' }],
  routes: [{ id: 'app', tenant: 'acme', listeners: ['web'], hosts: ['a.com'], action: { type: 'forward', upstream: 'app' }, middlewares: { x: 1 } }],
  limits: { max_connections_per_listener: 5 },
};

describe('parseDoc', () => {
  it('parses objects only', () => {
    expect(parseDoc('{"a":1}')).toEqual({ a: 1 });
    expect(parseDoc('[1]')).toBeNull();
    expect(parseDoc('"x"')).toBeNull();
    expect(parseDoc('{')).toBeNull();
  });
});

describe('list edits', () => {
  it('reads lists defensively', () => {
    expect(list({ routes: 'x' }, 'routes')).toEqual([]);
    expect(list({ routes: [1, { id: 'a' }, null] }, 'routes')).toEqual([{ id: 'a' }]);
    expect(list({}, 'routes')).toEqual([]);
  });
  it('appends and replaces without mutating', () => {
    const n = upsert(doc, 'listeners', { name: 'tls', address: '0.0.0.0:443', protocol: 'https' }, null);
    expect(list(n, 'listeners')).toHaveLength(2);
    expect(list(doc, 'listeners')).toHaveLength(1);
    const r = upsert(doc, 'listeners', { name: 'web2', address: 'x', protocol: 'http' }, 0);
    expect(list(r, 'listeners').map((l) => l.name)).toEqual(['web2']);
    expect(list(upsert(doc, 'listeners', { name: 'z' }, 9), 'listeners')).toHaveLength(2);
  });
  it('creates a missing section', () => {
    expect(list(upsert({ version: 1 }, 'certificates', { name: 'c' }, null), 'certificates')).toEqual([{ name: 'c' }]);
  });
  it('removes by index', () => {
    expect(list(removeAt(doc, 'routes', 0), 'routes')).toEqual([]);
    expect(list(removeAt(doc, 'routes', 5), 'routes')).toHaveLength(1);
  });
  it('merges form fields and keeps the rest', () => {
    const original = { id: 'a', tenant: 't', middlewares: { k: 1 }, priority: 5 };
    expect(merge(original, { id: 'b', priority: undefined, hosts: ['x'] })).toEqual({ id: 'b', tenant: 't', middlewares: { k: 1 }, hosts: ['x'] });
    expect(merge(null, { id: 'n' })).toEqual({ id: 'n' });
  });
});

describe('references', () => {
  it('finds what uses an upstream or a listener', () => {
    expect(usedBy(doc, 'upstreams', 'app')).toEqual(['route app']);
    expect(usedBy(doc, 'listeners', 'web')).toEqual(['route app']);
    expect(usedBy(doc, 'upstreams', 'other')).toEqual([]);
    expect(usedBy({ ...doc, routes: [{ id: 'r', mirror: { upstream: 'm' }, middlewares: { forward_auth: { upstream: 'auth' } } }] }, 'upstreams', 'auth')).toEqual(['route r (forward auth)']);
    expect(usedBy({ ...doc, routes: [{ id: 'r', mirror: { upstream: 'm' } }] }, 'upstreams', 'm')).toEqual(['route r (mirror)']);
    expect(usedBy({ ...doc, tcp_routes: [{ id: 't', upstream: 'app', listeners: ['web'] }] }, 'upstreams', 'app')).toEqual(['route app', 'tcp route t']);
    expect(usedBy(doc, 'certificates', 'c')).toEqual([]);
  });
});

describe('ids', () => {
  it('derives ids from domains', () => {
    expect(slug('Example.com')).toBe('example.com');
    expect(slug('*.example.com')).toBe('wildcard.example.com');
    expect(slug('  a b.com ')).toBe('a-b.com');
    expect(slug('')).toBe('site');
    expect(slug('x'.repeat(300)).length).toBeLessThanOrEqual(120);
  });
  it('makes ids unique', () => {
    expect(uniqueId('a', [])).toBe('a');
    expect(uniqueId('a', ['a'])).toBe('a-2');
    expect(uniqueId('a', ['a', 'a-2'])).toBe('a-3');
  });
  it('finds the usual tenant', () => {
    expect(commonTenant(doc)).toBe('acme');
    expect(commonTenant({})).toBe('');
    expect(commonTenant({ routes: [{ tenant: 'a' }, { tenant: 'b' }, { tenant: 'b' }] })).toBe('b');
  });
});

describe('addSite', () => {
  it('creates an upstream and a forward route', () => {
    const r = addSite(doc, { domains: ['shop.example.com', 'www.shop.example.com'], targets: ['10.0.0.9:3000'], listeners: ['web'], tenant: 'acme' });
    expect(r.upstreamId).toBe('shop.example.com');
    expect(list(r.doc, 'upstreams')[1]).toEqual({ id: 'shop.example.com', tenant: 'acme', targets: [{ address: '10.0.0.9:3000' }] });
    expect(list(r.doc, 'routes')[1]).toEqual({ id: 'shop.example.com', tenant: 'acme', listeners: ['web'], hosts: ['shop.example.com', 'www.shop.example.com'], path_prefix: '/', action: { type: 'forward', upstream: 'shop.example.com' } });
    expect(r.doc.limits).toEqual(doc.limits);
  });
  it('avoids existing ids', () => {
    const r = addSite(doc, { domains: ['app'], targets: ['a:1'], listeners: ['web'], tenant: 't' });
    expect(r.upstreamId).toBe('app-2');
    expect(r.routeId).toBe('app-2');
  });
});

describe('summarize', () => {
  it('counts nothing for equal documents or missing input', () => {
    expect(summarize(doc, structuredClone(doc)).total).toBe(0);
    expect(summarize(null, doc).total).toBe(0);
  });
  it('counts added, changed and removed items and other settings', () => {
    const b = structuredClone(doc) as Doc;
    (b.routes as Record<string, unknown>[])[0]!.hosts = ['b.com'];
    b.upstreams = [];
    b.listeners = [...(b.listeners as unknown[]), { name: 'tls', address: 'x', protocol: 'https' }];
    b.limits = { max_connections_per_listener: 9 };
    const c = summarize(doc, b);
    expect(c).toMatchObject({ added: 1, removed: 1, modified: 2, total: 4 });
    expect(c.text).toBe('1 added, 2 changed, 1 removed');
  });
  it('treats a renamed item as removed and added', () => {
    const b = structuredClone(doc) as Doc;
    (b.routes as Record<string, unknown>[])[0]!.id = 'renamed';
    expect(summarize(doc, b)).toMatchObject({ added: 1, removed: 1, modified: 0 });
  });
});
