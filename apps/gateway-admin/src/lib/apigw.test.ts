import { describe, expect, it, vi } from 'vitest';
import { ApiError } from './api';
import {
  apiAuthFields, apiAuthToForm, canEditProviders, configProblems, consumerBody, consumerTenants, emptyKey, expiresAt, failureOf, fieldErrors, formToProvider, idFromName,
  keyBody, keyCounts, providerToForm, routeAuthErrors, routesUsingProvider, validateApiAuth, validateConsumer, validateKey, validateProvider, withProviders,
  type ApiAuthForm, type AuthContext, type ConsumerList, type IssuedKey,
} from './apigw';
import { ConsumersStore, ProvidersStore, type ApiGwDeps } from './apigw.svelte';
import { hiddenSections, type ModuleReport } from './modules';
import { navActive, navGroups, navVisible } from './nav';
import { nav as paletteNav } from './palette-entries';
import type { ConfigCurrent } from './types';

const NOW = 1_800_000_000;
const SECRET = 'pgk_0123456789abcdef_' + 'a'.repeat(64);

function list(version: number, keys: IssuedKey[] = []): ConsumerList {
  return {
    version,
    consumers: [
      {
        id: 'acme', name: 'Acme', tags: ['partner'], enabled: true, jwt_subjects: [],
        api_keys: [
          { id: '0000000000000001', prefix: 'pgk_0000000000000001', scopes: ['orders:read'], label: null, created_at: NOW, expires_at: null, state: 'active' },
          ...keys.map((k) => ({ id: k.id, prefix: `pgk_${k.id}`, scopes: k.scopes, label: null, created_at: NOW, expires_at: null, state: 'active' as const })),
        ],
      },
    ],
  };
}
const conflict = () => new ApiError(409, 'the configuration changed since you opened it (now version 9); reload and apply again');

function fakeDeps(over: Partial<ApiGwDeps> = {}) {
  let version = 7;
  const issued: IssuedKey[] = [];
  const deps: ApiGwDeps = {
    list: vi.fn(async () => list(version, issued)),
    config: vi.fn(async (): Promise<ConfigCurrent> => ({ version, document: { api_gateway: { consumers: [{ id: 'acme', name: 'Acme', tenant: 't1' }] } } as never })),
    create: vi.fn(async () => {
      version++;
      return {};
    }),
    update: vi.fn(async () => {
      version++;
      return {};
    }),
    remove: vi.fn(async () => ({})),
    issue: vi.fn(async (id: string, b) => {
      version++;
      const k: IssuedKey = { consumer: id, id: '0123456789abcdef', key: SECRET, scopes: b.scopes, expires_at: b.expires_at ?? null, notice: 'store this key now', version };
      issued.push(k);
      return k;
    }),
    rotate: vi.fn(async (id: string, key: string, overlap: number) => {
      version++;
      return { consumer: id, id: 'fedcba9876543210', key: SECRET, scopes: ['orders:read'], replaces: key, old_ends_at: overlap ? NOW + overlap : NOW, version };
    }),
    revoke: vi.fn(async () => {
      version++;
      return {};
    }),
    updateKey: vi.fn(async () => {
      version++;
      return {};
    }),
    quotas: vi.fn(async () => ({ now_unix: NOW, counters: 0, quotas: [] })),
    analytics: vi.fn(async () => Promise.reject(new Error('not used'))),
    providers: vi.fn(async () => ({ jwt_providers: [], introspection_providers: [], oidc_clients: [] })),
    apply: vi.fn(async () => ({ version: ++version })),
    ...over,
  };
  return deps;
}

describe('ConsumersStore', () => {
  it('shows a new key once and forgets it when the dialog closes', async () => {
    const deps = fakeDeps();
    const s = new ConsumersStore(deps);
    await s.loader.run();
    expect(s.tenants).toEqual({ acme: 't1' });
    const c = s.find('acme')!;
    const r = await s.issue(c, { ...emptyKey(), scopes: 'orders:read\norders:write', expiry: '30' }, NOW);
    expect(r.ok).toBe(true);
    expect(deps.issue).toHaveBeenCalledWith('acme', { scopes: ['orders:read', 'orders:write'], expires_at: NOW + 30 * 86_400 }, 7);
    expect(s.secret?.key).toBe(SECRET);
    // The reloaded list has the key by id only.
    expect(JSON.stringify(s.loader.data)).not.toContain(SECRET);
    s.closeSecret();
    expect(s.secret).toBeNull();
    expect(JSON.stringify(s.loader.data)).not.toContain(SECRET);
  });

  it('rotates with the chosen overlap and base, and says how long the old key works', async () => {
    const deps = fakeDeps();
    const s = new ConsumersStore(deps);
    await s.loader.run();
    const r = await s.rotate(s.find('acme')!, '0000000000000001', 3_600);
    expect(r.ok).toBe(true);
    expect(deps.rotate).toHaveBeenCalledWith('acme', '0000000000000001', 3_600, 7);
    expect(s.secret).toMatchObject({ replaces: '0000000000000001', old_ends_at: NOW + 3_600 });
    s.closeSecret();
    expect(s.secret).toBeNull();
  });

  it('revokes with the current base and reloads; no secret is involved', async () => {
    const deps = fakeDeps();
    const s = new ConsumersStore(deps);
    await s.loader.run();
    const r = await s.revoke(s.find('acme')!, '0000000000000001');
    expect(r.ok).toBe(true);
    expect(deps.revoke).toHaveBeenCalledWith('acme', '0000000000000001', 7);
    expect(s.base).toBe(8);
    expect(s.secret).toBeNull();
  });

  it('on 409 reloads the list and tells the user; no secret is kept', async () => {
    const deps = fakeDeps({ issue: vi.fn(async () => Promise.reject(conflict())) });
    const s = new ConsumersStore(deps);
    await s.loader.run();
    expect(deps.list).toHaveBeenCalledTimes(1);
    const r = await s.issue(s.find('acme')!, emptyKey(), NOW);
    expect(r.ok).toBe(false);
    expect(!r.ok && r.failure.kind).toBe('conflict');
    expect(s.conflict).toMatch(/changed the configuration/);
    expect(deps.list).toHaveBeenCalledTimes(2);
    expect(s.secret).toBeNull();
  });

  it('explains a 403 instead of showing the raw refusal', async () => {
    const s = new ConsumersStore(fakeDeps({ update: vi.fn(async () => Promise.reject(new ApiError(403, 'missing permission config_write'))) }));
    await s.loader.run();
    const r = await s.setEnabled(s.find('acme')!, false);
    expect(!r.ok && r.failure.kind).toBe('denied');
    expect(s.denied).toMatch(/configuration permission/);
  });

  it('maps a 422 to the form fields', async () => {
    const msg = '1 configuration error; api_gateway.consumers[1].tags[0]: must be 1-64 characters';
    const s = new ConsumersStore(fakeDeps({ create: vi.fn(async () => Promise.reject(new ApiError(422, msg))) }));
    await s.loader.run();
    const r = await s.create({ id: 'b', name: 'B', tenant: '', tags: 'BAD', enabled: true });
    expect(r.ok).toBe(false);
    if (!r.ok && r.failure.kind === 'invalid') expect(fieldErrors(r.failure.problems, ['id', 'name', 'tags']).errors).toEqual({ tags: 'must be 1-64 characters' });
    else throw new Error('expected invalid');
  });
});

describe('failures', () => {
  it('tells a stale page from a taken id (both 409)', () => {
    expect(failureOf(conflict()).kind).toBe('conflict');
    const taken = failureOf(new ApiError(409, 'a consumer with this id exists'));
    expect(taken.kind === 'invalid' && taken.problems[0]?.path).toBe('id');
    expect(failureOf(new ApiError(500, 'boom'))).toEqual({ kind: 'error', message: 'boom' });
  });
  it('reads validation messages, also after the apply prefix', () => {
    expect(configProblems('the configuration is not valid: 2 configuration errors; routes[0].middlewares.cache: no; routes[0].middlewares: both')).toEqual([
      { path: 'routes[0].middlewares.cache', message: 'no' },
      { path: 'routes[0].middlewares', message: 'both' },
    ]);
    expect(configProblems('expires_at is in the past')).toEqual([{ path: '', message: 'expires_at is in the past' }]);
  });
});

describe('consumer and key forms', () => {
  it('validates consumers like the gateway', () => {
    expect(validateConsumer({ id: 'Acme', name: '', tenant: 'T', tags: 'ok,No Way', enabled: true }, [])).toMatchObject({ id: expect.any(String), name: expect.any(String), tenant: expect.any(String), tags: expect.any(String) });
    expect(validateConsumer({ id: 'acme', name: 'Acme', tenant: '', tags: '', enabled: true }, ['acme']).id).toMatch(/already/);
    expect(validateConsumer({ id: 'acme', name: 'Acme', tenant: '', tags: 'partner', enabled: true }, [])).toEqual({});
    expect(consumerBody({ id: 'acme', name: ' Acme ', tenant: '', tags: 'a, b', enabled: true })).toEqual({ id: 'acme', name: 'Acme', tags: ['a', 'b'], enabled: true });
    expect(idFromName('Acme Corp!')).toBe('acme-corp');
  });
  it('checks scopes, labels and expiry', () => {
    expect(validateKey({ label: '', scopes: 'a"b', expiry: 'never', date: '' }, NOW).scopes).toBeTruthy();
    expect(validateKey({ label: '', scopes: 'x x', expiry: 'never', date: '' }, NOW).scopes).toMatch(/twice/);
    expect(validateKey({ label: '', scopes: '', expiry: 'custom', date: '2000-01-01' }, NOW).date).toBeTruthy();
    expect(validateKey(emptyKey(), NOW, 16).form).toBeTruthy();
    expect(expiresAt({ ...emptyKey(), expiry: 'never' }, NOW)).toBeUndefined();
    expect(keyBody({ label: 'ci', scopes: '', expiry: '90', date: '' }, NOW)).toEqual({ scopes: [], label: 'ci', expires_at: NOW + 90 * 86_400 });
    expect(keyCounts([])).toBe('No keys');
  });
  it('reads tenants from the document', () => {
    expect(consumerTenants({ api_gateway: { consumers: [{ id: 'a', tenant: 't' }, { id: 'b' }] } })).toEqual({ a: 't' });
  });
});

describe('JWT providers', () => {
  it('are for owners only', () => {
    expect(canEditProviders('owner')).toBe(true);
    for (const r of ['administrator', 'operator', 'viewer', undefined]) expect(canEditProviders(r)).toBe(false);
  });
  it('validate and round-trip, keeping unknown fields', () => {
    const f = providerToForm({ id: 'kc', issuer: 'https://sso/x', audiences: ['api'], jwks_url: 'https://sso/certs', extra: 1 });
    expect(f.algorithms).toEqual(['RS256']);
    expect(validateProvider(f, [])).toEqual({});
    expect(formToProvider({ id: 'kc', extra: 1 }, { ...f, leeway: '10', allow_private_addresses: true })).toMatchObject({ extra: 1, leeway_seconds: 10, allow_private_addresses: true });
    const bad = validateProvider({ ...f, jwks_url: 'http://x', algorithms: [], audiences: '', leeway: '999', refresh: '600', max_stale: '100', ca_bundle: 'rel' }, ['kc']);
    expect(Object.keys(bad).sort()).toEqual(['algorithms', 'audiences', 'ca_bundle', 'id', 'jwks_url', 'leeway', 'max_stale']);
  });
  it('replace the list in the document and show what uses them', () => {
    expect(withProviders({ api_gateway: { consumers: [] } }, [])).toEqual({ api_gateway: { consumers: [] } });
    expect(routesUsingProvider({ routes: [{ id: 'r', middlewares: { jwt: { provider: 'kc' } } }] }, 'kc')).toEqual(['r']);
  });
  it('save through apply with the base; a non-owner gets the owner explanation', async () => {
    const deps = fakeDeps();
    const s = new ProvidersStore(deps);
    await s.loader.run();
    const r = await s.save({ id: 'kc' }, null);
    expect(r.ok).toBe(true);
    expect(deps.apply).toHaveBeenCalledWith(expect.objectContaining({ api_gateway: expect.objectContaining({ jwt_providers: [{ id: 'kc' }] }) }), 7, 'add JWT provider kc');
    const denied = new ProvidersStore(fakeDeps({ apply: vi.fn(async () => Promise.reject(new ApiError(403, 'only an owner may change `api_gateway.jwt_providers` (outbound JWKS endpoints)'))) }));
    await denied.loader.run();
    await denied.save({ id: 'kc' }, null);
    expect(denied.denied).toMatch(/^Only an owner/);
  });
  it('reload after a 409', async () => {
    const deps = fakeDeps({ apply: vi.fn(async () => Promise.reject(conflict())) });
    const s = new ProvidersStore(deps);
    await s.loader.run();
    await s.remove(0);
    expect(s.conflict).toMatch(/providers were reloaded/);
    expect(deps.config).toHaveBeenCalledTimes(2);
  });
});

describe('route API authentication', () => {
  const ctx = (over: Partial<AuthContext> = {}): AuthContext => ({ action: 'forward', basicAuth: false, cache: false, providers: [{ id: 'kc', tenant: '' }, { id: 'other', tenant: 't2' }], routeTenant: 't1', hasSection: true, ...over });
  const form = (over: Partial<ApiAuthForm> = {}): ApiAuthForm => ({ ...apiAuthToForm(null), kind: 'api_key', ...over });

  it('refuses the combinations the gateway refuses', () => {
    expect(validateApiAuth(form(), ctx({ basicAuth: true })).auth).toMatch(/Basic authentication/);
    expect(validateApiAuth(form(), ctx({ cache: true })).auth).toMatch(/cache/);
    expect(validateApiAuth(form(), ctx({ action: 'static' })).auth).toMatch(/Forward, PHP or AI Gateway/);
    expect(validateApiAuth(form({ kind: 'none' }), ctx({ cache: true }))).toEqual({});
  });
  it('checks headers, scopes and providers', () => {
    expect(validateApiAuth(form({ header_mode: 'custom', header: 'Cookie' }), ctx()).auth_header).toMatch(/cannot carry/);
    expect(validateApiAuth(form({ consumer_header: 'X-API-Key' }), ctx()).auth_consumer_header).toBeTruthy();
    expect(validateApiAuth(form({ header_mode: 'custom', header: 'X-Key', consumer_header: 'x-key' }), ctx()).auth_consumer_header).toBeTruthy();
    expect(validateApiAuth(form({ scopes: 'a\\b' }), ctx()).auth_scopes).toBeTruthy();
    expect(validateApiAuth(form({ query_parameter: 'a b' }), ctx()).auth_query).toBeTruthy();
    expect(validateApiAuth(form({ kind: 'jwt' }), ctx()).auth_provider).toMatch(/Choose/);
    expect(validateApiAuth(form({ kind: 'jwt', provider: 'other' }), ctx()).auth_provider).toMatch(/tenant t2/);
    expect(validateApiAuth(form({ kind: 'jwt', provider: 'kc', scopes: 'orders:read' }), ctx())).toEqual({});
  });
  it('writes api_key or jwt and keeps the other fields', () => {
    const original = { api_key: { scopes: ['a'], future: true }, compress: true };
    const f = apiAuthToForm(original);
    expect(f).toMatchObject({ kind: 'api_key', header_mode: 'default', scopes: 'a' });
    expect(apiAuthFields(original, { ...f, consumer_header: 'X-Consumer-Id' })).toEqual({ api_key: { scopes: ['a'], future: true, consumer_header: 'X-Consumer-Id' }, jwt: undefined });
    const j = apiAuthFields(null, { ...f, kind: 'jwt', provider: 'kc', require_consumer: true });
    expect(j).toEqual({ api_key: undefined, jwt: { provider: 'kc', scopes: ['a'], require_consumer: true } });
    expect(apiAuthToForm({ jwt: { provider: 'kc', require_consumer: true } })).toMatchObject({ kind: 'jwt', provider: 'kc', require_consumer: true });
  });
  it("maps the gateway's errors to this route's fields only", () => {
    const problems = configProblems(
      '4 configuration errors; routes[1].middlewares.basic_auth: basic_auth and API credentials both use Authorization; choose one; routes[1].middlewares.api_key.consumer_header: \'x-api-key\' cannot be the consumer header; routes[0].middlewares.cache: other route; routes[1].middlewares.api_key.scopes[0]: listed twice',
    );
    expect(routeAuthErrors(problems, 1)).toEqual({
      auth: 'basic_auth and API credentials both use Authorization; choose one',
      auth_consumer_header: "'x-api-key' cannot be the consumer header",
      auth_scopes: 'listed twice',
    });
    expect(routeAuthErrors(problems, 2)).toEqual({});
  });
});

describe('API Gateway navigation', () => {
  const report = (state: ModuleReport['state']): ModuleReport[] => [
    {
      id: 'api_gateway', title: 'API Gateway', description: '', availability: 'optional', depends_on: [], resources: '', docs: '', version: '1', compiled: true,
      enabled: state === 'enabled', state, health: { status: 'idle', detail: '' }, used_by: [], used_by_total: 0, process_users: [], required_by: [],
      runtime: { tasks: 0, clients: 0, storage: [] },
      navigation: [{ path: '/api-gateway' }, { path: '/config/routes', fields: ['middlewares.api_key', 'middlewares.jwt'] }],
    },
  ];
  const all = () => true;

  it('is a group shown while the module runs', () => {
    const items = navVisible(all, hiddenSections(report('enabled')));
    const groups = navGroups(items);
    expect(groups.find((g) => g.title === 'API Gateway')).toMatchObject({ title: 'API Gateway', items: [{ label: 'Consumers' }, { label: 'Analytics' }, { label: 'Identity providers' }] });
    expect(paletteNav(all, []).some((e) => e.href === '#/api-gateway/analytics')).toBe(true);
    expect(paletteNav(all, []).some((e) => e.href === '#/api-gateway/providers')).toBe(true);
  });
  it('is hidden, with its palette entries, when the module is off', () => {
    for (const state of ['disabled', 'not_compiled'] as const) {
      const hidden = hiddenSections(report(state));
      expect(navVisible(all, hidden).some((n) => n.href.startsWith('/api-gateway'))).toBe(false);
      expect(paletteNav(all, hidden).some((e) => e.href?.startsWith('#/api-gateway'))).toBe(false);
      // Configuration stays: the module owns only fields there.
      expect(navVisible(all, hidden).some((n) => n.href === '/config/routes')).toBe(true);
    }
  });
  it('marks the current page', () => {
    const [consumers, analytics, providersItem] = navVisible(all, []).filter((n) => n.group);
    expect(navActive(analytics!, ['api-gateway', 'analytics'])).toBe(true);
    expect(navActive(providersItem!, ['api-gateway', 'providers', 'oidc'])).toBe(true);
    expect(navActive(consumers!, ['api-gateway'])).toBe(true);
    expect(navActive(providersItem!, ['api-gateway', 'providers'])).toBe(true);
    expect(navActive(consumers!, ['api-gateway', 'providers'])).toBe(false);
  });
});
