import { describe, expect, it } from 'vitest';
import { complete, deref, expand, pick, propertiesOf, referencesFor, schemaAt, valueSnippet, type Schema } from './completion';

// Shaped like schemars 0.8 output for the gateway config.
const schema: Schema = {
  type: 'object',
  required: ['version'],
  properties: {
    version: { description: 'Schema version.', type: 'integer' },
    revision: { description: 'Opaque label.', type: ['string', 'null'] },
    listeners: { type: 'array', items: { $ref: '#/definitions/Listener' } },
    upstreams: { type: 'array', items: { $ref: '#/definitions/Upstream' } },
    routes: { type: 'array', items: { $ref: '#/definitions/Route' } },
  },
  additionalProperties: false,
  definitions: {
    Listener: {
      type: 'object',
      required: ['address', 'name', 'protocol'],
      properties: { name: { type: 'string' }, address: { type: 'string' }, protocol: { $ref: '#/definitions/ListenerProtocol' }, proxy_protocol: { type: 'boolean' } },
      additionalProperties: false,
    },
    ListenerProtocol: {
      oneOf: [
        { description: 'Plain HTTP.', type: 'string', enum: ['http'] },
        { description: 'TLS.', type: 'string', enum: ['https'] },
        { type: 'string', enum: ['tcp'] },
      ],
    },
    Balancing: { type: 'string', enum: ['round_robin', 'least_connections'] },
    Upstream: {
      type: 'object',
      required: ['id', 'targets', 'tenant'],
      properties: {
        id: { type: 'string' },
        tenant: { type: 'string' },
        targets: { type: 'array', items: { $ref: '#/definitions/Target' } },
        balancing: { description: 'How targets are chosen.', allOf: [{ $ref: '#/definitions/Balancing' }] },
        fallback: { type: ['string', 'null'] },
      },
    },
    Target: { type: 'object', required: ['address'], properties: { address: { type: 'string' }, weight: { type: 'integer', default: 1 } } },
    Route: {
      type: 'object',
      required: ['action', 'hosts', 'id', 'listeners', 'tenant'],
      properties: {
        id: { type: 'string' },
        tenant: { type: 'string' },
        hosts: { type: 'array', items: { type: 'string' } },
        listeners: { type: 'array', items: { type: 'string' } },
        path_prefix: { type: 'string', default: '/' },
        action: { $ref: '#/definitions/RouteAction' },
      },
    },
    RouteAction: {
      oneOf: [
        { description: 'Proxy.', type: 'object', required: ['type', 'upstream'], properties: { type: { type: 'string', enum: ['forward'] }, upstream: { type: 'string' }, rewrite: { anyOf: [{ type: 'null' }, { type: 'object' }] } } },
        { description: 'Redirect.', type: 'object', required: ['type'], properties: { type: { type: 'string', enum: ['redirect_https'] }, status: { type: 'integer', default: 308 } } },
        { type: 'object', required: ['root', 'type'], properties: { type: { type: 'string', enum: ['static'] }, root: { type: 'string' }, fallback: { type: ['string', 'null'] } } },
      ],
    },
  },
};

const doc = {
  version: 1,
  listeners: [{ name: 'web', address: '0.0.0.0:80', protocol: 'http' }, { name: 'tls', address: '0.0.0.0:443', protocol: 'https' }],
  upstreams: [{ id: 'app', tenant: 'acme', targets: [] }, { id: 'api', tenant: 'acme', targets: [] }],
  routes: [],
};

function run(src: string, d: unknown = doc) {
  const offset = src.indexOf('|');
  return complete({ text: src.replace('|', ''), offset, schema, doc: d });
}
const labels = (r: { items: { label: string }[] }) => r.items.map((i) => i.label);

describe('schema helpers', () => {
  it('derefs and expands allOf wrappers, oneOf and Option', () => {
    expect(deref(schema, { $ref: '#/definitions/Balancing' }).enum).toEqual(['round_robin', 'least_connections']);
    const b = expand(schema, schema.definitions!.Upstream!.properties!.balancing!);
    expect(b).toHaveLength(1);
    expect(b[0]!.description).toBe('How targets are chosen.');
    expect(expand(schema, { $ref: '#/definitions/RouteAction' })).toHaveLength(3);
    expect(expand(schema, { anyOf: [{ type: 'null' }, { type: 'object' }] })).toHaveLength(1);
  });
  it('picks tagged variants by literal', () => {
    const v = expand(schema, { $ref: '#/definitions/RouteAction' });
    expect(pick(v, { type: 'static' })).toHaveLength(1);
    expect(pick(v, { type: 'nope' })).toHaveLength(3);
    expect(pick(v, {})).toHaveLength(3);
  });
  it('walks a path through arrays and tagged values', () => {
    const s = schemaAt(schema, ['routes', 0, 'action'], { routes: [{ action: { type: 'static' } }] });
    expect(s).toHaveLength(3);
    const p = propertiesOf(pick(s, { type: 'static' })).map((x) => x.name);
    expect(p).toEqual(['type', 'root', 'fallback']);
  });
  it('orders properties: tag, required, then name', () => {
    const names = propertiesOf(expand(schema, { $ref: '#/definitions/Route' })).map((p) => p.name);
    expect(names.slice(0, 6)).toEqual(['action', 'hosts', 'id', 'listeners', 'tenant', 'path_prefix']);
  });
  it('makes snippets by type, default and enum', () => {
    expect(valueSnippet(schema, { type: 'string' })).toEqual({ text: '""', cursor: 1 });
    expect(valueSnippet(schema, { type: 'array' })).toEqual({ text: '[]', cursor: 1 });
    expect(valueSnippet(schema, { type: 'boolean' }).text).toBe('false');
    expect(valueSnippet(schema, { type: 'integer', default: 308 })).toEqual({ text: '308', cursor: 3 });
    expect(valueSnippet(schema, { type: 'string', default: '/' })).toEqual({ text: '"/"', cursor: 2 });
    expect(valueSnippet(schema, { $ref: '#/definitions/Balancing' })).toEqual({ text: '"round_robin"', cursor: 12 });
    expect(valueSnippet(schema, { $ref: '#/definitions/RouteAction' }).text).toBe('{}');
  });
  it('lists references', () => {
    expect(referencesFor(doc, 'upstream', null)?.values).toEqual(['app', 'api']);
    expect(referencesFor(doc, null, 'listeners')?.values).toEqual(['web', 'tls']);
    expect(referencesFor(doc, 'tenant', null)?.values).toEqual(['acme']);
    expect(referencesFor(doc, 'id', null)).toBeNull();
    expect(referencesFor(null, 'upstream', null)?.values).toEqual([]);
  });
});

describe('key completion', () => {
  it('offers root properties, required first, without those present', () => {
    const r = run('{ "revision": "x", | }');
    expect(labels(r)).toEqual(['version', 'listeners', 'routes', 'upstreams']);
    expect(r.items[0]).toMatchObject({ label: 'version', required: true, detail: 'integer, required', doc: 'Schema version.' });
    expect(r.from).toBe(r.to);
  });
  it('inserts a key with a snippet and puts the caret in it', () => {
    const r = run('{ | }');
    const listeners = r.items.find((i) => i.label === 'listeners')!;
    expect(listeners.insert).toBe('"listeners": []');
    expect(listeners.cursor).toBe(listeners.insert.length - 1);
    expect(r.items.find((i) => i.label === 'revision')!.insert).toBe('"revision": ""');
  });
  it('filters on the typed prefix and replaces the token', () => {
    const src = '{ "li| }';
    const r = run(src);
    expect(labels(r)).toEqual(['listeners']);
    expect(r.from).toBe(2);
    expect(r.to).toBe(src.replace('|', '').length - 2);
  });
  it('completes in a nested object through $ref and array index', () => {
    const r = run('{"listeners": [{"name": "x", |}]}');
    expect(labels(r)).toEqual(['address', 'protocol', 'proxy_protocol']);
  });
  it('adds a comma when another property follows', () => {
    const r = run('{\n  "version": 1,\n  |\n  "listeners": []\n}');
    expect(r.items.find((i) => i.label === 'revision')!.insert).toBe('"revision": "",');
    expect(r.items.find((i) => i.label === 'revision')!.cursor).toBe('"revision": "'.length);
    expect(run('{ "version": 1, | }').items.find((i) => i.label === 'revision')!.insert).toBe('"revision": ""');
  });
  it('completes only the key when a colon follows', () => {
    const r = run('{"vers|": 1}');
    expect(r.items[0]).toMatchObject({ label: 'version', insert: '"version"' });
  });
  it('offers the tag first in a tagged object, then all variants properties', () => {
    const r = run('{"routes": [{"action": {|}}]}', { routes: [{ action: {} }] });
    expect(labels(r)).toEqual(['type', 'root', 'upstream', 'fallback', 'rewrite', 'status']);
  });
  it('narrows to the chosen variant once the tag is present', () => {
    const r = run('{"routes": [{"action": {"type": "forward", |}}]}', { routes: [{ action: { type: 'forward' } }] });
    expect(labels(r)).toEqual(['upstream', 'rewrite']);
  });
  it('knows nothing for an unknown path', () => {
    expect(run('{"nope": {|}}').items).toEqual([]);
  });
  it('is empty where no key can go', () => {
    expect(run('{"version": 1 |}').items).toEqual([]);
    expect(run('[|]').items).toEqual([]);
  });
});

describe('value completion', () => {
  it('suggests enum values for a ref to a oneOf enum, with quotes', () => {
    const r = run('{"listeners": [{"protocol": |}]}');
    expect(labels(r)).toEqual(['http', 'https', 'tcp']);
    expect(r.items[0]).toMatchObject({ insert: '"http"', cursor: 6, doc: 'Plain HTTP.' });
  });
  it('replaces a partly typed string including its quotes', () => {
    const src = '{"listeners": [{"protocol": "ht|"}]}';
    const r = run(src);
    expect(labels(r)).toEqual(['http', 'https']);
    expect(src.replace('|', '').slice(r.from, r.to)).toBe('"ht"');
  });
  it('suggests enum through allOf wrappers', () => {
    expect(labels(run('{"upstreams": [{"balancing": |}]}'))).toEqual(['round_robin', 'least_connections']);
  });
  it('suggests booleans', () => {
    expect(labels(run('{"listeners": [{"proxy_protocol": |}]}'))).toEqual(['true', 'false']);
  });
  it('suggests the tag values of the variants for "type"', () => {
    const r = run('{"routes": [{"action": {"type": |}}]}', { routes: [{ action: {} }] });
    expect(labels(r)).toEqual(['forward', 'redirect_https', 'static']);
  });
  it('suggests a starting object per variant for the action itself', () => {
    const r = run('{"routes": [{"action": |}]}');
    expect(r.items.map((i) => i.insert)).toEqual(['{ "type": "forward" }', '{ "type": "redirect_https" }', '{ "type": "static" }']);
    expect(r.items[0]!.cursor).toBe('{ "type": "forward" }'.length - 2);
  });
  it('suggests upstream ids for route actions and fallbacks', () => {
    const r = run('{"routes": [{"action": {"type": "forward", "upstream": "a|"}}]}');
    expect(labels(r)).toEqual(['app', 'api']);
    expect(r.items[0]).toMatchObject({ kind: 'reference', insert: '"app"' });
    expect(labels(run('{"upstreams": [{"fallback": |}]}'))).toEqual(['app', 'api']);
  });
  it('suggests listener names inside a listeners array', () => {
    const r = run('{"routes": [{"listeners": ["web", |]}]}');
    expect(labels(r)).toEqual(['web', 'tls']);
    expect(labels(run('{"routes": [{"listeners": ["t|"]}]}'))).toEqual(['tls']);
  });
  it('suggests tenants already used', () => {
    expect(labels(run('{"routes": [{"tenant": |}]}'))).toEqual(['acme']);
  });
  it('filters by contained text and ranks prefix matches first', () => {
    const r = run('{"listeners": [{"protocol": "ps|"}]}');
    expect(labels(r)).toEqual(['https']);
    expect(labels(run('{"listeners": [{"protocol": "t|"}]}'))).toEqual(['http', 'https', 'tcp'].sort((a, b) => Number(b.startsWith('t')) - Number(a.startsWith('t'))));
  });
  it('does not repeat items and works on an invalid document', () => {
    const r = run('{"routes": [{"hosts": ["a" "b"], "action": {"type": "forward", "upstream": |', null);
    expect(r.items).toEqual([]);
  });
  it('without a parsed document, references are empty but schema values still work', () => {
    expect(labels(run('{"listeners": [{"protocol": |', null))).toEqual(['http', 'https', 'tcp']);
  });
});
