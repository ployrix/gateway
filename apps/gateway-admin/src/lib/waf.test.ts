import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError, api } from './api';
import { hiddenSections, type ModuleReport } from './modules';
import { navActive, navGroups, navVisible } from './nav';
import {
  actionTone, addressProblem, effectiveText, emptyExclusion, endpointServerErrors, endpointToForm, eventsQuery, formToEndpoint, formToPolicy, hasProblems, healthInfo, isProtectedRule,
  pathPrefixProblem, policyChanged, policyServerErrors, policyToForm, routeWafMode, ruleIdProblem, ruleSuggestions, ruleText, siteHeaderProblem, syncInfo, validateEndpoint, validatePolicy, wafFailure,
  type PolicyList, type PolicyRoute, type WafEvent, type WafPolicy, type WafStatus,
} from './waf';
import { WafStore, type WafDeps } from './waf.svelte';

const event = (o: Partial<WafEvent> = {}): WafEvent => ({
  reference: 'tx1', time: 1_800_000_000, route: 'shop', client_ip: '203.0.113.9', method: 'GET', path: '/search', action: 'blocked', score: 10,
  rules: [{ id: 942100, message: 'SQL injection', target: 'ARGS:q' }], ...o,
});

describe('policy form', () => {
  it('round-trips and leaves defaults out, as the gateway writes them', () => {
    expect(formToPolicy(policyToForm(null))).toEqual({ mode: 'detect' });
    const p: WafPolicy = {
      mode: 'block', paranoia: 2, detection_paranoia: 3, inbound_threshold: 8, profile: 'wordpress', fail_mode: 'open',
      exclusions: [{ rule_id: 942100, path_prefix: '/wp-admin', target: { collection: 'args', name: 'q' }, comment: 'search box' }],
    };
    expect(formToPolicy(policyToForm(p))).toEqual(p);
    expect(policyChanged(policyToForm(p), p)).toBe(false);
    expect(policyChanged({ ...policyToForm(p), mode: 'detect' }, p)).toBe(true);
  });
  it('sends no fail mode unless the route blocks, and lowercases header names', () => {
    const f = { ...policyToForm({ mode: 'detect' }), fail_mode: 'closed' as const };
    expect(formToPolicy(f).fail_mode).toBeUndefined();
    const g = { ...policyToForm({ mode: 'block' }), exclusions: [{ ...emptyExclusion(), rule_id: '942100', collection: 'request_headers' as const, name: 'User-Agent' }] };
    expect(formToPolicy(g).exclusions?.[0]?.target).toEqual({ collection: 'request_headers', name: 'user-agent' });
  });
  it('mirrors the gateway checks on levels and threshold', () => {
    const ok = policyToForm({ mode: 'block' });
    expect(validatePolicy(ok)).toEqual({});
    expect(validatePolicy({ ...ok, paranoia: '5' }).paranoia).toMatch(/1 to 4/);
    expect(validatePolicy({ ...ok, paranoia: '3', detection_paranoia: '2' }).detection_paranoia).toMatch(/3 to 4/);
    expect(validatePolicy({ ...ok, inbound_threshold: '0' }).inbound_threshold).toMatch(/1 to 100/);
    expect(validatePolicy({ ...ok, inbound_threshold: '101' }).inbound_threshold).toBeDefined();
    expect(validatePolicy({ ...ok, inbound_threshold: '5.5' }).inbound_threshold).toBeDefined();
    expect(hasProblems({})).toBe(false);
  });
  it('checks exclusions: rule id, protected ranges, path, target name, comment, duplicates', () => {
    expect(ruleIdProblem('942100')).toBeNull();
    expect(ruleIdProblem('')).toBe('Required.');
    expect(ruleIdProblem('0')).toMatch(/1 to 999999/);
    expect(ruleIdProblem('1000000')).toMatch(/1 to 999999/);
    expect(ruleIdProblem('94x')).toMatch(/digits/);
    expect(ruleIdProblem('949110')).toMatch(/cannot be excluded/);
    expect([900_000, 901_999, 949_500, 959_001, 980_100].every(isProtectedRule)).toBe(true);
    expect(isProtectedRule(942_100)).toBe(false);
    for (const bad of ['api', '/', '/a/', '/a//b', '/a/../b', '/a b', '/ä']) expect(pathPrefixProblem(bad), bad).not.toBeNull();
    for (const good of ['', '/api', '/a.b/c~d_e-f']) expect(pathPrefixProblem(good), good).toBeNull();
    const base = policyToForm({ mode: 'block' });
    const row = { ...emptyExclusion(), rule_id: '942100' };
    expect(validatePolicy({ ...base, exclusions: [{ ...row, collection: 'args' as const, name: 'a:b' }] })['exclusions.0.name']).toBeDefined();
    expect(validatePolicy({ ...base, exclusions: [{ ...row, collection: 'args' as const, name: '' }] })['exclusions.0.name']).toMatch(/Required/);
    expect(validatePolicy({ ...base, exclusions: [{ ...row, comment: 'a\nb' }] })['exclusions.0.comment']).toMatch(/control/);
    expect(validatePolicy({ ...base, exclusions: [{ ...row, comment: 'x'.repeat(201) }] })['exclusions.0.comment']).toMatch(/200/);
    expect(validatePolicy({ ...base, exclusions: [row, { ...row }] })['exclusions.1.rule_id']).toMatch(/twice/);
    expect(validatePolicy({ ...base, exclusions: [row, { ...row, path_prefix: '/a' }] })).toEqual({});
  });
  it('maps the gateway refusals onto fields', () => {
    const a = policyServerErrors('exclusions[1]: rule 12 is not in OWASP CRS 4.25.2');
    expect(a.errors).toEqual({ 'exclusions.1.rule_id': 'rule 12 is not in OWASP CRS 4.25.2' });
    const b = policyServerErrors('the configuration is not valid: 2 configuration errors; routes[0].waf.inbound_threshold: waf.inbound_threshold must be 1 to 100; routes[0].waf.exclusions[0].comment: a comment has at most 200 characters');
    expect(b.errors.inbound_threshold).toMatch(/1 to 100/);
    expect(b.errors['exclusions.0.comment']).toMatch(/200/);
    const c = policyServerErrors('the configuration is not valid: 1 configuration errors; routes[0].upstream: unknown');
    expect(c.rest).toHaveLength(1);
    expect(policyServerErrors('exclusions[0]: exclusion path must be written as /a').errors['exclusions.0.path_prefix']).toBeDefined();
  });
});

describe('endpoint form', () => {
  it('round-trips with defaults left out', () => {
    expect(formToEndpoint(endpointToForm({ address: 'ployrix-waf:8080' }))).toEqual({ address: 'ployrix-waf:8080' });
    const e = { address: '10.0.0.5:8080', health_port: 9000, fail_mode: 'open' as const, site_header: 'X-Site', check_interval_ms: 1000 };
    expect(formToEndpoint(endpointToForm(e))).toEqual(e);
  });
  it('validates address, header, port and interval', () => {
    for (const bad of ['', 'ployrix-waf', 'unix:/run/waf.sock', '[::1]:80', 'a b:80', 'h:0', 'h:70000', 'h:x']) expect(addressProblem(bad), bad).not.toBeNull();
    for (const good of ['ployrix-waf:8080', '10.0.0.5:8080', 'waf.internal:80']) expect(addressProblem(good), good).toBeNull();
    for (const bad of ['Site', 'X-', 'X--a', 'X-a-', 'X-a b', `X-${'a'.repeat(70)}`]) expect(siteHeaderProblem(bad), bad).not.toBeNull();
    expect(siteHeaderProblem('X-Ployrix-Waf-Site')).toBeNull();
    const f = { ...endpointToForm({ address: 'w:80' }), health_port: '0', check_interval_ms: '50' };
    expect(Object.keys(validateEndpoint(f)).sort()).toEqual(['check_interval_ms', 'health_port']);
    expect(validateEndpoint(endpointToForm({ address: 'w:80' }))).toEqual({});
    // The gateway refuses health-check intervals under 500 ms (hysteresis floor).
    expect(validateEndpoint({ ...endpointToForm({ address: 'w:80' }), check_interval_ms: '499' })).toHaveProperty('check_interval_ms');
    expect(validateEndpoint({ ...endpointToForm({ address: 'w:80' }), check_interval_ms: '500' })).toEqual({});
  });
  it('maps refusals of waf fields', () => {
    const r = endpointServerErrors('the configuration is not valid: 1 configuration errors; waf.address: name needs service discovery');
    expect(r.errors.address).toMatch(/discovery/);
    expect(endpointServerErrors('boom').rest).toHaveLength(1);
  });
});

describe('words', () => {
  it('explains every sync state', () => {
    for (const s of ['not_managed', 'pending', 'in_sync', 'unreachable', 'refused'] as const) {
      expect(syncInfo(s).label).not.toBe('');
      expect(syncInfo(s).text.length).toBeGreaterThan(20);
    }
    expect(syncInfo('in_sync').tone).toBe('ok');
    expect(syncInfo('refused').tone).toBe('bad');
    expect(syncInfo('unreachable').text).toMatch(/503/);
  });
  it('reads health, including an unknown hop', () => {
    expect(healthInfo(null).text).toBe('Unknown');
    expect(healthInfo({ status: 'degraded', detail: 'x' })).toEqual({ tone: 'warn', text: 'Degraded', detail: 'x' });
  });
  it('says what a policy does', () => {
    const r = (policy: WafPolicy | null, effective: PolicyRoute['effective']): PolicyRoute => ({ route: 'a', tenant: 't', hosts: [], upstream: 'u', policy, effective });
    expect(effectiveText(r(null, null))).toBe('Not inspected');
    expect(effectiveText(r({ mode: 'off' }, null))).toMatch(/off/);
    expect(effectiveText(r({ mode: 'detect' }, { fail_mode: 'open', active: true }))).toMatch(/never blocked/);
    expect(effectiveText(r({ mode: 'block' }, { fail_mode: 'closed', active: true }))).toMatch(/fails closed \(503\)/);
    expect(effectiveText(r({ mode: 'block' }, { fail_mode: 'open', active: true }))).toMatch(/fails open/);
    expect(effectiveText(r({ mode: 'block' }, { fail_mode: 'closed', active: false }))).toMatch(/no WAF endpoint/);
  });
  it('shows rules by id, meaning and variable name only', () => {
    expect(ruleText({ id: 942100, message: 'SQL injection', target: 'ARGS:q' })).toBe('942100 SQL injection (ARGS:q)');
    expect(ruleText({ id: 1, message: null, target: null })).toBe('1');
    expect(actionTone('blocked')).toBe('bad');
    expect(eventsQuery('shop', 50)).toBe('limit=50&route=shop');
    expect(eventsQuery('')).toBe('limit=100');
  });
  it('suggests the rules that fired, most frequent first', () => {
    const s = ruleSuggestions([event(), event({ reference: 'b', rules: [{ id: 942100, message: 'SQL injection', target: null }, { id: 941100, message: 'XSS', target: null }] })]);
    expect(s.map((x) => [x.id, x.hits])).toEqual([[942100, 2], [941100, 1]]);
  });
  it('reads a route document for its WAF mode', () => {
    expect(routeWafMode({ id: 'a', waf: { mode: 'block' } })).toBe('block');
    expect(routeWafMode({ id: 'a' })).toBeNull();
    expect(routeWafMode({ waf: { mode: 'x' } })).toBeNull();
    expect(routeWafMode(null)).toBeNull();
  });
});

describe('failures', () => {
  it('tells apart a stale base, a missing permission, a refusal and an unmanaged WAF', () => {
    expect(wafFailure(new ApiError(409, 'the configuration changed since you opened it (now version 7); reload and apply again')).kind).toBe('conflict');
    expect(wafFailure(new ApiError(403, 'requires the settings permission'))).toMatchObject({ kind: 'denied' });
    expect(wafFailure(new ApiError(403, 'x')).message).toMatch(/owners and administrators/);
    expect(wafFailure(new ApiError(422, 'exclusions[0]: rule 1 is not in OWASP CRS')).kind).toBe('invalid');
    expect(wafFailure(new ApiError(409, 'this panel does not manage a WAF (start it with --waf-admin-socket)')).kind).toBe('unmanaged');
    expect(wafFailure(new ApiError(409, 'the gateway has no configuration yet; apply one first')).kind).toBe('error');
    expect(wafFailure(new ApiError(404, 'no such route')).message).toMatch(/reloaded/);
    expect(wafFailure(new ApiError(502, 'bad gateway')).kind).toBe('error');
  });
});

describe('API client', () => {
  afterEach(() => vi.unstubAllGlobals());
  const reply = (body: unknown, status = 200) => vi.fn(async () => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } }));
  it('calls the WAF routes with the right methods and bodies', async () => {
    const f = reply({ version: 3, sync: { state: 'in_sync', sites: 1 }, events: [] });
    vi.stubGlobal('fetch', f);
    await api.wafStatus();
    await api.wafPolicies();
    await api.wafSetPolicy('shop/eu', { mode: 'block' }, 4);
    await api.wafSetPolicy('shop', null, null);
    await api.wafSetEndpoint({ address: 'w:80' }, 4);
    await api.wafEvents(eventsQuery('shop', 20));
    await api.wafSync();
    const calls = f.mock.calls as unknown as [string, RequestInit][];
    expect(calls.map(([u, i]) => `${i.method} ${u}`)).toEqual([
      'GET /api/v1/waf',
      'GET /api/v1/waf/policies',
      'PUT /api/v1/waf/policies/shop%2Feu',
      'PUT /api/v1/waf/policies/shop',
      'PUT /api/v1/waf/endpoint',
      'GET /api/v1/waf/events?limit=20&route=shop',
      'POST /api/v1/waf/sync',
    ]);
    expect(JSON.parse(String(calls[2]?.[1].body))).toEqual({ policy: { mode: 'block' }, base: 4 });
    expect(JSON.parse(String(calls[3]?.[1].body))).toEqual({ policy: null, base: null });
    expect(JSON.parse(String(calls[4]?.[1].body))).toEqual({ endpoint: { address: 'w:80' }, base: 4 });
  });
  it('turns a 409 into an ApiError the store understands', async () => {
    vi.stubGlobal('fetch', reply({ error: 'the configuration changed since you opened it (now version 9); reload and apply again' }, 409));
    await expect(api.wafSetEndpoint(null, 1)).rejects.toMatchObject({ status: 409 });
  });
});

describe('WafStore', () => {
  const status = (o: Partial<WafStatus> = {}): WafStatus => ({
    version: 4, module_enabled: true, endpoint: { address: 'w:80' }, managed: true, engine: { image: 'ployrix/waf:1', crs_version: '4.25.2' },
    sync: { state: 'in_sync', sites: 1 }, health: { status: 'ok', detail: '' }, routes: { detect: 0, block: 1, off: 0 }, ...o,
  });
  const list = (version = 4): PolicyList => ({ version, routes: [{ route: 'shop', tenant: 't', hosts: ['shop.example'], upstream: 'app', policy: { mode: 'block' }, effective: { fail_mode: 'closed', active: true } }] });
  const deps = (o: Partial<WafDeps> = {}): WafDeps => {
    let version = 4;
    return {
      status: vi.fn(async () => status({ version })),
      policies: vi.fn(async () => list(version)),
      setPolicy: vi.fn(async () => ({ version: ++version })),
      setEndpoint: vi.fn(async () => ({ version: ++version })),
      events: vi.fn(async () => ({ events: [] })),
      sync: vi.fn(async () => ({ sync: { state: 'in_sync' as const, sites: 1 } })),
      ...o,
    };
  };
  it('bases changes on the version it read and reloads after', async () => {
    const d = deps();
    const s = new WafStore(d);
    await s.reload(false);
    expect(s.base).toBe(4);
    expect(s.routeOf('shop')?.policy?.mode).toBe('block');
    const r = await s.savePolicy('shop', { mode: 'detect' });
    expect(r).toEqual({ ok: true, value: 5 });
    expect(d.setPolicy).toHaveBeenCalledWith('shop', { mode: 'detect' }, 4);
    expect(s.base).toBe(5);
    await s.saveEndpoint(null);
    expect(d.setEndpoint).toHaveBeenCalledWith(null, 5);
  });
  it('reloads and says so on a stale base; explains a missing permission; hands a refusal back', async () => {
    const stale = deps({ setPolicy: vi.fn(async () => Promise.reject(new ApiError(409, 'the configuration changed since you opened it (now version 7); reload and apply again'))) });
    const s = new WafStore(stale);
    await s.reload(false);
    const r = await s.savePolicy('shop', { mode: 'off' });
    expect(r.ok).toBe(false);
    expect(s.conflict).toMatch(/reloaded/);
    expect(stale.status).toHaveBeenCalledTimes(2);
    const denied = new WafStore(deps({ setEndpoint: vi.fn(async () => Promise.reject(new ApiError(403, 'no'))) }));
    await denied.reload(false);
    await denied.saveEndpoint({ address: 'w:80' });
    expect(denied.denied).toMatch(/settings permission/);
    const invalid = new WafStore(deps({ setPolicy: vi.fn(async () => Promise.reject(new ApiError(422, 'exclusions[0]: rule 12 is not in OWASP CRS 4.25.2'))) }));
    await invalid.reload(false);
    const bad = await invalid.savePolicy('shop', { mode: 'block' });
    expect(bad).toMatchObject({ ok: false, failure: { kind: 'invalid' } });
    expect(invalid.conflict).toBe('');
  });
  it('re-syncs and keeps the failure for the page', async () => {
    const d = deps();
    const s = new WafStore(d);
    await s.reload(false);
    expect(await s.resync()).toMatchObject({ ok: true });
    expect(s.syncing).toBe(false);
    const bad = new WafStore(deps({ sync: vi.fn(async () => Promise.reject(new ApiError(502, 'the WAF refused it'))) }));
    await bad.reload(false);
    const r = await bad.resync();
    expect(r.ok).toBe(false);
    expect(bad.syncError).toMatch(/refused/);
    const un = new WafStore(deps({ sync: vi.fn(async () => Promise.reject(new ApiError(409, 'this panel does not manage a WAF (start it with --waf-admin-socket)'))) }));
    await un.resync();
    expect(un.syncError).toMatch(/does not manage/);
    const no = new WafStore(deps({ sync: vi.fn(async () => Promise.reject(new ApiError(403, 'no'))) }));
    await no.resync();
    expect(no.denied).toMatch(/settings permission/);
  });
  it('has no routes before it loads', () => {
    const s = new WafStore(deps());
    expect([s.routes, s.base]).toEqual([[], null]);
  });
});

describe('WAF navigation and permissions', () => {
  const mod = (state: 'enabled' | 'disabled'): ModuleReport[] => [{
    id: 'waf', title: 'Web application firewall', description: '', availability: 'optional', depends_on: [], resources: '', docs: '', version: '1', compiled: true,
    enabled: state === 'enabled', state, health: { status: 'idle', detail: '' }, used_by: [], used_by_total: 0, process_users: [], required_by: [],
    runtime: { tasks: 0, clients: 0, storage: [] }, navigation: [{ path: '/security/waf' }, { path: '/config/routes', fields: ['waf'] }],
  }];
  const all = () => true;
  it('is a group while the module runs and hidden when it is off', () => {
    const g = navGroups(navVisible(all, hiddenSections(mod('enabled')))).find((x) => x.title === 'Web application firewall');
    expect(g?.items.map((i) => i.label)).toEqual(['Firewall status', 'Policies', 'Events', 'WAF endpoint']);
    expect(navVisible(all, hiddenSections(mod('disabled'))).some((n) => n.href.startsWith('/security/waf'))).toBe(false);
    expect(navVisible(all, hiddenSections(mod('disabled'))).some((n) => n.href === '/security')).toBe(true);
  });
  it('shows viewers the read pages only; the endpoint needs the settings permission', () => {
    const viewer = (p: string) => p === 'read';
    const labels = navVisible(viewer, []).filter((n) => n.group === 'Web application firewall').map((n) => n.label);
    expect(labels).toEqual(['Firewall status', 'Policies', 'Events']);
    expect(navVisible(() => false, []).some((n) => n.href.startsWith('/security/waf'))).toBe(false);
  });
  it('marks the current page; the Users and access entry does not light up beside it', () => {
    const items = navVisible(all, []);
    const active = (path: string[]) => items.filter((i) => navActive(i, path)).map((i) => `${i.group ?? ''}/${i.label}`);
    expect(active(['security', 'waf', 'policies'])).toEqual(['Web application firewall/Policies']);
    expect(active(['security', 'waf'])).toEqual(['Web application firewall/Firewall status']);
    expect(active(['security', 'tokens'])).toEqual(['/Users and access']);
    expect(active(['security'])).toEqual(['/Users and access']);
    expect(active(['ai-gateway'])).toEqual(['AI Gateway/AI summary']);
  });
});
