import { describe, expect, it, vi } from 'vitest';
import { ApiError } from './api';
import {
  analyticsQuery, bucketLabel, chartGeometry, consumerLabel, errorRate, filterFromQuery, filterToQuery, isEmpty, niceMax, overflowNotice, peak, topErrorsText, uniq,
  type AnalyticsReport, type TimelinePoint,
} from './apianalytics';
import {
  emptyQuotaForm, formToQuota, meter, quotaNotice, quotaPatch, quotaSummary, quotaToForm, ratePatch, rateToForm, resetsIn, usageFor, validateQuota, validateRate,
  type QuotaReport,
} from './apiquota';
import { apiAuthFields, apiAuthToForm, authSummary, canEditProviders, emptyKey, hasApiSettings, keyBody, providerToForm, formToProvider, routeAuthErrors, validateApiAuth, validateKey, validateProvider, configProblems, failureOf, type ApiAuthForm, type AuthContext, type ApiConsumer } from './apigw';
import { AnalyticsStore, ConsumersStore, ProvidersStore, type ApiGwDeps } from './apigw.svelte';
import {
  allIds, filePathProblem, formToIntrospection, formToOidc, introspectionHealth, introspectionToForm, ldapReadable, ldapToForm, formToLdap, validateLdap, type LdapForm, itemErrors, jwtHealth, localPathProblem, oidcHealth, oidcToForm, usesOf,
  validateIntrospection, validateOidc, withList,
} from './idproviders';
import { middlewareToForm, formToMiddlewares } from './middleware';
import type { ConfigCurrent } from './types';

const NOW = 1_800_000_000;

describe('quota PATCH semantics', () => {
  it('leaves an unchanged quota out (absent)', () => {
    expect(quotaPatch({ per_minute: 100 }, quotaToForm({ per_minute: 100 }))).toBeUndefined();
    expect(quotaPatch(null, emptyQuotaForm())).toBeUndefined();
    expect(quotaPatch(undefined, emptyQuotaForm())).toBeUndefined();
  });
  it('removes a quota whose windows were all cleared (null)', () => {
    expect(quotaPatch({ per_day: 5 }, emptyQuotaForm())).toBeNull();
  });
  it('replaces a changed quota with the whole object', () => {
    expect(quotaPatch({ per_minute: 100 }, { ...emptyQuotaForm(), minute: '50', month: '9000' })).toEqual({ per_minute: 50, per_month: 9000 });
    expect(quotaPatch(null, { ...emptyQuotaForm(), hour: ' 7 ' })).toEqual({ per_hour: 7 });
  });
  it('treats a rate limit the same way', () => {
    expect(ratePatch({ average: 10, burst: 20, period_seconds: 1 }, rateToForm({ average: 10, burst: 20, period_seconds: 1 }))).toBeUndefined();
    expect(ratePatch({ average: 10, burst: 20, period_seconds: 1 }, { on: false, average: '', burst: '', period: '' })).toBeNull();
    expect(ratePatch(null, { on: true, average: '5', burst: '10', period: '' })).toEqual({ average: 5, burst: 10, period_seconds: 1 });
    expect(ratePatch(null, { on: false, average: '', burst: '', period: '' })).toBeUndefined();
  });
  it('validates windows and buckets like the gateway', () => {
    expect(validateQuota({ ...emptyQuotaForm(), minute: '0', day: '1.5', month: String(10 ** 12 + 1) })).toEqual({ minute: expect.any(String), day: expect.any(String), month: expect.any(String) });
    expect(validateQuota({ ...emptyQuotaForm(), minute: '1000000000000' })).toEqual({});
    expect(quotaNotice({ ...emptyQuotaForm(), minute: '100', day: '50' })).toMatch(/day limit is lower/);
    expect(validateRate({ on: true, average: '0', burst: 'x', period: '3601' })).toEqual({ average: expect.any(String), burst: expect.any(String), period: expect.any(String) });
    expect(validateRate({ on: false, average: '', burst: '', period: '' })).toEqual({});
    expect(formToQuota(emptyQuotaForm())).toBeNull();
    expect(quotaSummary({ per_minute: 100, per_day: 10000 })).toBe('100/min · 10,000/day');
  });
  it('issues a key with its own quota only when one is set', () => {
    expect(keyBody({ ...emptyKey(), expiry: 'never' }, NOW)).toEqual({ scopes: [] });
    expect(keyBody({ ...emptyKey(), expiry: 'never', quota: { ...emptyQuotaForm(), minute: '3' } }, NOW)).toEqual({ scopes: [], quota: { per_minute: 3 } });
    expect(validateKey({ ...emptyKey(), quota: { ...emptyQuotaForm(), hour: '-1' } }, NOW).quota_hour).toBeTruthy();
  });
});

describe('quota usage', () => {
  const report: QuotaReport = {
    now_unix: NOW, counters: 3,
    quotas: [
      { kind: 'consumer', subject: 'acme', windows: [{ window: 'minute', limit: 10, used: 10, remaining: 0, resets_at: NOW + 20 }] },
      { kind: 'key', subject: 'acme/0000000000000001', windows: [{ window: 'day', limit: 100, used: 85, remaining: 15, resets_at: NOW + 7200 }] },
      { kind: 'route', subject: 'orders/acme', windows: [{ window: 'hour', limit: 50, used: 1, remaining: 49, resets_at: NOW + 600 }] },
      { kind: 'consumer', subject: 'acme2', windows: [] },
      { kind: 'route', subject: 'orders/acme2', windows: [] },
    ],
  };
  it('groups rows of one consumer by what they limit', () => {
    const u = usageFor(report, 'acme');
    expect(u.consumer).toHaveLength(1);
    expect(Object.keys(u.keys)).toEqual(['0000000000000001']);
    expect(u.routes.map((r) => r.route)).toEqual(['orders']);
    expect(usageFor(null, 'acme')).toEqual({ consumer: [], keys: {}, routes: [] });
  });
  it('turns a window into a meter', () => {
    const [full] = usageFor(report, 'acme').consumer;
    expect(meter(full!, NOW)).toMatchObject({ ratio: 1, tone: 'bad', resets: 'in 20 s' });
    expect(meter(usageFor(report, 'acme').keys['0000000000000001']![0]!, NOW)).toMatchObject({ tone: 'warn', text: '85 of 100 used, 15 left', resets: 'in 2 h' });
    expect(resetsIn(-5)).toBe('in 0 s');
    expect(resetsIn(86_400 * 3)).toBe('in 3 days');
  });
});

function report(over: Partial<AnalyticsReport> = {}): AnalyticsReport {
  const classes = { '1xx': 0, '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0 };
  return {
    window: '1h', bucket_seconds: 60, now_unix: NOW,
    totals: { requests: 0, errors: 0, by_class: classes, latency_avg_ms: null },
    timeline: [], matched: 0, series: [], top_errors: [], tracked_series: 0, max_series: 1000, tracked_consumers: 0, max_consumers: 500, overflowed_requests: 0,
    ...over,
  };
}

describe('analytics shaping', () => {
  it('keeps the filter in the address and builds the API query', () => {
    expect(filterFromQuery(new URLSearchParams('window=24h&route=orders'))).toMatchObject({ window: '24h', route: 'orders', consumer: '' });
    expect(filterFromQuery(new URLSearchParams('window=7d')).window).toBe('1h');
    expect(filterToQuery({ window: '1h', route: '', consumer: '', limit: 100 })).toBe('');
    expect(filterToQuery({ window: '24h', route: 'a b', consumer: 'acme', limit: 100 })).toBe('?window=24h&route=a+b&consumer=acme');
    expect(analyticsQuery({ window: '1h', route: 'r/1', consumer: '', limit: 9999 })).toBe('window=1h&limit=500&route=r%2F1');
  });
  it('knows an empty window and the bounds notice', () => {
    expect(isEmpty(report())).toBe(true);
    expect(isEmpty(report({ totals: { ...report().totals, requests: 3 } }))).toBe(false);
    expect(overflowNotice(report())).toBe('');
    expect(overflowNotice(report({ overflowed_requests: 1234, tracked_series: 1000 }))).toMatch(/^1,234 requests were counted under "_other".*1,000 of at most 1,000 series/);
  });
  it('formats series cells', () => {
    expect(errorRate(0, 0)).toBe('—');
    expect(errorRate(1, 3)).toBe('33%');
    expect(errorRate(1, 2000)).toBe('<0.1%');
    expect(errorRate(5, 100)).toBe('5.0%');
    expect(consumerLabel('-')).toBe('Unauthenticated');
    expect(consumerLabel('_other')).toMatch(/Others/);
    expect(topErrorsText([{ status: 401, count: 12 }, { status: 429, count: 3 }, { status: 0, count: 1 }, { status: 500, count: 1 }])).toBe('401 ×12 · 429 ×3 · other ×1');
    expect(uniq(['a', '', 'b', 'a'])).toEqual(['a', 'b']);
  });
  it('scales the timeline without inventing values', () => {
    expect(niceMax(0)).toBe(1);
    expect(niceMax(7)).toBe(10);
    expect(niceMax(180)).toBe(200);
    expect(niceMax(230)).toBe(250);
    const points: TimelinePoint[] = [
      { start_unix: NOW - 120, requests: 0, errors: 0, by_class: [0, 0, 0, 0, 0], latency_avg_ms: null },
      { start_unix: NOW - 60, requests: 8, errors: 2, by_class: [0, 6, 0, 2, 0], latency_avg_ms: 3 },
    ];
    const g = chartGeometry(points, 200, 100);
    expect(g.max).toBe(10);
    expect(g.bars).toHaveLength(2);
    expect(g.bars[0]).toMatchObject({ h: 0, e: 0 });
    expect(g.bars[1]).toMatchObject({ h: 80, e: 20, requests: 8, errors: 2 });
    expect(g.bars[1]!.x).toBeGreaterThan(g.bars[0]!.x);
    expect(peak(points)?.requests).toBe(8);
    expect(peak([points[0]!])).toBeNull();
    expect(bucketLabel(new Date(2026, 0, 1, 14, 37).getTime() / 1000, 3600)).toBe('14:00');
    expect(bucketLabel(new Date(2026, 0, 1, 14, 37).getTime() / 1000, 60)).toBe('14:37');
  });
});

describe('identity providers', () => {
  it('are for owners only', () => {
    expect(canEditProviders('owner')).toBe(true);
    for (const r of ['administrator', 'operator', 'viewer', null]) expect(canEditProviders(r)).toBe(false);
  });
  it('JWT providers default to discovery and drop the JWKS URL with it', () => {
    const f = providerToForm(null);
    expect(f.discovery).toBe(true);
    expect(validateProvider({ ...f, id: 'kc', issuer: 'https://sso/realm?x=1', audiences: 'api' }, []).issuer).toMatch(/query/);
    expect(validateProvider({ ...f, id: 'kc', issuer: 'http://sso', audiences: 'api' }, []).issuer).toMatch(/https/);
    const ok = { ...f, id: 'kc', issuer: 'https://sso/realm', audiences: 'api' };
    expect(validateProvider(ok, [])).toEqual({});
    expect(formToProvider({ id: 'kc', jwks_url: 'https://old/certs' }, ok)).not.toHaveProperty('jwks_url');
    expect(providerToForm({ id: 'kc', issuer: 'x', jwks_url: 'https://sso/certs' }).discovery).toBe(false);
  });
  it('refuse secret files in protected places and relative paths', () => {
    expect(filePathProblem('')).toMatch(/Required/);
    expect(filePathProblem('', false)).toBeNull();
    expect(filePathProblem('secrets/x')).toMatch(/absolute/);
    expect(filePathProblem('/etc/ployrix-gateway/secret')).toMatch(/under \/etc/);
    expect(filePathProblem('/var/lib/ployrix-gateway/s')).toMatch(/ployrix-gateway/);
    expect(filePathProblem('/home/me/s')).toMatch(/home/);
    expect(filePathProblem('/srv/../etc/passwd')).toMatch(/'\.\.'/);
    expect(filePathProblem('/etcetera/s')).toBeNull();
    expect(filePathProblem('/srv/ployrix-gateway/secrets/s')).toBeNull();
  });
  it('validate and round-trip introspection providers, keeping unknown fields', () => {
    const f = { ...introspectionToForm(null), id: 'as', introspection_url: 'https://as/introspect', client_id: 'gw', client_secret_file: '/srv/s/as', audiences: 'api' };
    expect(validateIntrospection(f, [])).toEqual({});
    expect(validateIntrospection({ ...f, audiences: '' }, []).audiences).toMatch(/Required/);
    expect(validateIntrospection({ ...f, audiences: '', accept_any_audience: true }, [])).toEqual({});
    expect(validateIntrospection({ ...f, accept_any_audience: true }, []).audiences).toMatch(/Not together/);
    expect(formToIntrospection(null, { ...f, audiences: '', accept_any_audience: true })).toMatchObject({ accept_any_audience: true });
    expect(formToIntrospection(null, { ...f, audiences: '', accept_any_audience: true })).not.toHaveProperty('audiences');
    expect(introspectionToForm({ accept_any_audience: true }).accept_any_audience).toBe(true);
    expect(validateIntrospection(f, ['as']).id).toMatch(/already/);
    const bad = validateIntrospection({ ...f, introspection_url: 'http://as', client_secret_file: '/etc/x', cache_seconds: '9999', negative_cache_seconds: '31', timeout_ms: '50', max_cache_entries: '10' }, []);
    expect(Object.keys(bad).sort()).toEqual(['cache_seconds', 'client_secret_file', 'introspection_url', 'max_cache_entries', 'negative_cache_seconds', 'timeout_ms']);
    const item = formToIntrospection({ id: 'as', future: 1 }, { ...f, client_auth: 'post', cache_seconds: '0' });
    expect(item).toEqual({ id: 'as', future: 1, introspection_url: 'https://as/introspect', client_id: 'gw', client_secret_file: '/srv/s/as', audiences: ['api'], client_auth: 'post', cache_seconds: 0 });
    expect(introspectionToForm(item)).toMatchObject({ client_auth: 'post', cache_seconds: '0' });
  });
  it('validate and round-trip OIDC clients', () => {
    const f = { ...oidcToForm(null), id: 'web', issuer: 'https://sso/realm', client_id: 'gw' };
    expect(validateOidc(f, [])).toEqual({});
    expect(formToOidc(null, f)).toEqual({ id: 'web', issuer: 'https://sso/realm', client_id: 'gw' });
    const bad = validateOidc({ ...f, scopes: 'email', redirect_path: '/x', logout_path: '/x', post_logout_path: 'nope', cookie_key_file: '/root/k', session_seconds: '10', max_sessions_per_subject: '101' }, []);
    expect(Object.keys(bad).sort()).toEqual(['cookie_key_file', 'logout_path', 'max_sessions_per_subject', 'post_logout_path', 'scopes', 'session_seconds']);
    expect(validateOidc({ ...f, groups_claim: 'my groups' }, [])).toHaveProperty('groups_claim');
    const own = formToOidc(null, { ...f, provider_logout: false, groups_claim: 'realm_access.roles' });
    expect(own).toMatchObject({ provider_logout: false, groups_claim: 'realm_access.roles' });
    expect(oidcToForm(own)).toMatchObject({ provider_logout: false, groups_claim: 'realm_access.roles' });
    expect(formToOidc(own, { ...oidcToForm(own), provider_logout: true, groups_claim: '' })).toEqual({ id: 'web', issuer: 'https://sso/realm', client_id: 'gw' });
    expect(formToOidc(null, { ...f, max_sessions_per_subject: '3' })).toMatchObject({ max_sessions_per_subject: 3 });
    expect(validateOidc({ ...f, logout_path: '/_oidc/callback' }, []).logout_path).toMatch(/differ/);
    expect(localPathProblem('/a?b')).toBeTruthy();
    expect(localPathProblem('//evil')).toBeTruthy();
  });
  it('validate and round-trip LDAP directories', () => {
    const f = { ...ldapToForm(null), id: 'corp', urls: 'ldaps://dc1.test\nldap://10.0.0.4:3389', base_dn: 'dc=x', bind_dn: 'cn=a', bind_password_file: '/srv/s/pw' };
    expect(validateLdap(f, [])).toEqual({});
    const item = { id: 'corp', urls: ['ldaps://dc1.test', 'ldap://10.0.0.4:3389'], base_dn: 'dc=x', bind_dn: 'cn=a', bind_password_file: '/srv/s/pw' };
    expect(formToLdap(null, f)).toEqual(item);
    expect(ldapToForm({ ...item, future: 1 })).toEqual(f);
    // The other way of signing in leaves nothing of the account behind.
    const direct = formToLdap({ ...item, future: 1 }, { ...f, mode: 'direct', user_dn: '{user}@corp.test' });
    expect(direct).toEqual({ id: 'corp', urls: item.urls, base_dn: 'dc=x', user_dn: '{user}@corp.test', future: 1 });
    expect(ldapToForm(direct)).toMatchObject({ mode: 'direct', bind_dn: '' });

    const bad = (over: Partial<LdapForm>) => Object.keys(validateLdap({ ...f, ...over }, ['kc'])).sort();
    expect(bad({ id: 'kc' })).toEqual(['id']);
    expect(bad({ urls: '' })).toEqual(['urls']);
    expect(bad({ urls: 'https://dc.test' })).toEqual(['urls']);
    expect(bad({ urls: 'ldaps://dc.test:99999' })).toEqual(['urls']);
    expect(bad({ urls: 'ldaps://dc.test', start_tls: false })).toEqual(['start_tls']);
    expect(bad({ base_dn: '' })).toEqual(['base_dn']);
    expect(bad({ bind_dn: '' })).toEqual(['bind_dn']);
    expect(bad({ bind_password_file: '' })).toEqual(['bind_password_file']);
    expect(bad({ mode: 'direct', user_dn: 'uid=a' })).toEqual(['user_dn']);
    expect(bad({ mode: 'direct', user_dn: '{user}@x', base_dn: '' })).toEqual(['base_dn']);
    expect(bad({ mode: 'direct', user_dn: 'uid={user},dc=x', base_dn: '' })).toEqual([]);
    expect(bad({ user_filter: 'uid={user}', group_filter: '(cn=a)' })).toEqual(['group_filter', 'user_filter']);
    expect(bad({ cache_seconds: '3601', timeout_ms: '1' })).toEqual(['cache_seconds', 'timeout_ms']);
    expect(ldapReadable({ urls: 'ldap://a', start_tls: false })).toBe(true);
    expect(ldapReadable({ urls: 'ldap://a', start_tls: true })).toBe(false);
  });
  it('share one id namespace and know what uses an entry', () => {
    const doc = {
      api_gateway: { jwt_providers: [{ id: 'kc' }], introspection_providers: [{ id: 'as' }], oidc_clients: [{ id: 'web' }], consumers: [{ id: 'acme', jwt_subjects: [{ provider: 'as', subject: 's' }] }] },
      routes: [{ id: 'r', middlewares: { oidc: { client: 'web' } } }, { id: 'q', middlewares: { introspection: { provider: 'as' } } }],
    };
    expect(allIds(doc)).toEqual(['kc', 'as', 'web']);
    expect(usesOf(doc, 'oidc_clients', 'web')).toEqual({ routes: ['r'], consumers: [] });
    expect(usesOf(doc, 'introspection_providers', 'as')).toEqual({ routes: ['q'], consumers: ['acme'] });
    expect(withList({ api_gateway: { oidc_clients: [{ id: 'web' }] } }, 'oidc_clients', [])).toEqual({ api_gateway: {} });
  });
  it("map the gateway's problems onto the form", () => {
    const problems = configProblems('2 configuration errors; api_gateway.oidc_clients[1].scopes: must contain \'openid\'; api_gateway.oidc_clients[1].leeway_seconds: must be at most 300');
    expect(itemErrors(problems, 'oidc_clients', 1, Object.keys(oidcToForm(null))).errors).toEqual({ scopes: "must contain 'openid'", leeway: 'must be at most 300' });
    expect(itemErrors(problems, 'oidc_clients', 0, ['scopes']).rest).toHaveLength(2);
  });
  it('puts a path nobody may use under its field, for an owner too', () => {
    const at = (list: string) => new ApiError(403, `/api_gateway/${list}/[web]/client_secret_file: /etc/shadow is a protected location (system or Ployrix Gateway files)`);
    const f = failureOf(at('oidc_clients'));
    if (f.kind !== 'invalid') throw new Error(`expected invalid, got ${f.kind}`);
    expect(itemErrors(f.problems, 'oidc_clients', 7, Object.keys(oidcToForm(null)))).toEqual({
      errors: { client_secret_file: '/etc/shadow is a protected location (system or Ployrix Gateway files)' }, rest: [],
    });
    expect(itemErrors(f.problems, 'ldap_directories', 0, ['client_secret_file']).rest).toHaveLength(1);
    expect(failureOf(new ApiError(403, 'only an owner may change `api_gateway.oidc_clients` (outbound identity endpoints and secret files)')).kind).toBe('denied');
    expect(failureOf(new ApiError(403, 'missing or wrong CSRF token')).kind).toBe('denied');
  });
  it('summarise live state', () => {
    expect(jwtHealth(undefined).text).toBe('Not running');
    expect(jwtHealth({ id: 'kc', issuer: '', jwks_url: null, discovery: true, state: 'stale', keys: 1, fetched_at_unix: null, age_seconds: null, fetches: 1, failures: 1, last_error: 'x' }).tone).toBe('warn');
    expect(introspectionHealth({ id: 'as', introspection_url: '', cached: 0, calls: 3, cache_hits: 0, failures: 1, last_error: 'timeout' }).tone).toBe('warn');
    expect(oidcHealth({ id: 'w', issuer: '', discovered: false, sessions: 0, used_logins: 0, logins: 0, failed_logins: 0, renewals: 0, ended_by_provider: 0, provider: null }).text).toBe('Discovering');
  });
});

describe('route form mapping', () => {
  const ctx = (over: Partial<AuthContext> = {}): AuthContext => ({
    action: 'forward', basicAuth: false, cache: false, providers: [{ id: 'kc', tenant: '' }], introspection: [{ id: 'as', tenant: '' }], oidc: [{ id: 'web', tenant: 'other' }],
    routeTenant: 't', hasSection: true, ...over,
  });
  const form = (over: Partial<ApiAuthForm> = {}): ApiAuthForm => ({ ...apiAuthToForm(null), ...over });

  it('reads and writes introspection, OIDC and the route quota', () => {
    const original = { introspection: { provider: 'as', scopes: ['a'], future: 1 }, quota: {} };
    const f = apiAuthToForm(original);
    expect(f).toMatchObject({ kind: 'introspection', provider: 'as', scopes: 'a', quota_mode: 'exempt' });
    expect(apiAuthFields(original, f)).toEqual({ introspection: { provider: 'as', scopes: ['a'], future: 1 }, quota: {} });
    const o = apiAuthFields(null, form({ kind: 'oidc', provider: 'web', email_header: 'X-Email', quota_mode: 'custom', quota: { ...emptyQuotaForm(), day: '1000' } }));
    expect(o).toEqual({ oidc: { client: 'web', email_header: 'X-Email' }, quota: { per_day: 1000 } });
    expect(apiAuthToForm({ oidc: { client: 'web' }, quota: { per_minute: 5 } })).toMatchObject({ kind: 'oidc', provider: 'web', quota_mode: 'custom', quota: { minute: '5' } });
    // Group names keep their spaces and commas.
    const g = apiAuthFields(null, form({ kind: 'oidc', provider: 'web', groups: ' Web Admins\nCN=a,OU=b\n\nWeb Admins', groups_header: 'X-Groups' })).oidc;
    expect(g).toEqual({ client: 'web', groups: ['Web Admins', 'CN=a,OU=b'], groups_header: 'X-Groups' });
    expect(apiAuthToForm({ oidc: g })).toMatchObject({ groups: 'Web Admins\nCN=a,OU=b', groups_header: 'X-Groups' });
    // No authentication: no quota either (the gateway needs one for a quota).
    expect(apiAuthFields({ quota: { per_day: 1 } }, form({ quota_mode: 'custom' })).quota).toBeUndefined();
    expect(hasApiSettings({ rate_limit: { average: 1, burst: 1, key: 'consumer' } })).toBe(true);
    expect(hasApiSettings({ rate_limit: { average: 1, burst: 1 } })).toBe(false);
  });
  it('refuses what the gateway refuses', () => {
    expect(validateApiAuth(form({ kind: 'oidc', provider: 'web' }), ctx()).auth_provider).toMatch(/tenant other/);
    expect(validateApiAuth(form({ kind: 'oidc', provider: 'web' }), ctx({ routeTenant: 'other', plainListeners: ['web80'] })).auth).toMatch(/HTTPS/);
    const groups = (over: Partial<ApiAuthForm>) => validateApiAuth(form({ kind: 'oidc', provider: 'web', email_header: 'X-Mail', ...over }), ctx({ routeTenant: 'other' }));
    expect(groups({ groups: 'a', groups_header: 'X-Groups' })).toEqual({});
    expect(groups({ groups_header: 'x-mail' }).auth_groups_header).toMatch(/differ/);
    expect(groups({ groups_header: 'Cookie' })).toHaveProperty('auth_groups_header');
    expect(groups({ groups: Array.from({ length: 65 }, (_, i) => `g${i}`).join('\n') }).auth_groups).toMatch(/64/);
    expect(validateApiAuth(form({ kind: 'introspection' }), ctx({ introspection: [] })).auth_provider).toMatch(/introspection provider first/);
    expect(validateApiAuth(form({ kind: 'oidc', provider: 'web', consumer_header: 'X-C', email_header: 'x-c' }), ctx({ routeTenant: 'other' })).auth_email_header).toMatch(/differ/);
    expect(validateApiAuth(form({ kind: 'jwt', provider: 'kc', quota_mode: 'custom' }), ctx()).auth_quota).toMatch(/at least one window/);
    expect(validateApiAuth(form({ kind: 'jwt', provider: 'kc', quota_mode: 'custom', quota: { ...emptyQuotaForm(), minute: '0' } }), ctx()).route_quota_minute).toBeTruthy();
    expect(validateApiAuth(form({ kind: 'jwt', provider: 'kc', quota_mode: 'exempt' }), ctx())).toEqual({});
  });
  it('checks what a rate limit counts by', () => {
    expect(validateApiAuth(form(), ctx({ rateKey: 'consumer' })).rl_key).toMatch(/needs API authentication/);
    expect(validateApiAuth(form(), ctx({ rateKey: 'ip' }))).toEqual({});
    expect(validateApiAuth(form({ kind: 'api_key' }), ctx({ rateKey: 'subject' })).rl_key).toBeTruthy();
    expect(validateApiAuth(form({ kind: 'jwt', provider: 'kc' }), ctx({ rateKey: 'api_key' })).rl_key).toBeTruthy();
    expect(validateApiAuth(form({ kind: 'api_key' }), ctx({ rateKey: 'api_key' }))).toEqual({});
    const mw = middlewareToForm({ rate_limit: { average: 5, burst: 10, key: 'api_key' } });
    expect(mw.rl_key).toBe('api_key');
    expect(formToMiddlewares({ rate_limit: { average: 5, burst: 10, key: 'api_key' } }, { ...mw, rl_key: 'ip' })?.rate_limit).toEqual({ average: 5, burst: 10 });
    expect(formToMiddlewares(null, { ...mw, rl_key: 'consumer' })?.rate_limit).toEqual({ average: 5, burst: 10, key: 'consumer' });
  });
  it('reads, writes and checks an LDAP sign-in', () => {
    const f = form({ kind: 'ldap', provider: 'corp', user_header: 'X-User', email_header: 'X-Mail', groups: 'ops\ncn=dev,dc=x', groups_header: 'X-Groups' });
    const ldap = { directory: 'corp', user_header: 'X-User', email_header: 'X-Mail', groups: ['ops', 'cn=dev,dc=x'], groups_header: 'X-Groups' };
    expect(apiAuthFields(null, f)).toEqual({ ldap });
    expect(apiAuthToForm({ ldap })).toEqual(f);
    expect(hasApiSettings({ ldap })).toBe(true);
    expect(authSummary({ ldap })).toBe('LDAP (corp)');
    const c = ctx({ ldap: [{ id: 'corp', tenant: '' }] });
    expect(validateApiAuth(f, c)).toEqual({});
    expect(validateApiAuth(f, ctx()).auth_provider).toMatch(/no directory 'corp'/);
    expect(validateApiAuth({ ...f, provider: '' }, ctx()).auth_provider).toMatch(/LDAP directory first/);
    expect(validateApiAuth({ ...f, email_header: 'x-user' }, c).auth_email_header).toMatch(/user header/);
    expect(validateApiAuth({ ...f, user_header: 'Cookie' }, c)).toHaveProperty('auth_user_header');
    expect(routeAuthErrors(configProblems("1 configuration error; routes[0].middlewares.ldap.directory: no ldap_directories entry 'x'"), 0)).toEqual({ auth_provider: "no ldap_directories entry 'x'" });
  });
  it("maps the gateway's errors for the new fields", () => {
    const problems = configProblems(
      "3 configuration errors; routes[0].middlewares.rate_limit.key: api_key needs middlewares.api_key; routes[0].middlewares.quota.per_day: must be 1-1000000000000; routes[0].middlewares.oidc: listener 'web' is not https; the session cookie is Secure and works only over HTTPS",
    );
    expect(routeAuthErrors(problems, 0)).toEqual({
      rl_key: 'api_key needs middlewares.api_key',
      auth_quota: 'must be 1-1000000000000',
      auth: "listener 'web' is not https; the session cookie is Secure and works only over HTTPS",
    });
    expect(routeAuthErrors(configProblems('1 configuration error; routes[2].middlewares.oidc.client: no oidc_clients entry \'x\''), 2)).toEqual({ auth_provider: "no oidc_clients entry 'x'" });
  });
});

describe('stores', () => {
  const consumer: ApiConsumer = {
    id: 'acme', name: 'Acme', tags: [], enabled: true, jwt_subjects: [], quota: { per_minute: 1 }, rate_limit: null,
    api_keys: [{ id: '0000000000000001', prefix: 'pgk_0000000000000001', scopes: [], label: null, created_at: NOW, expires_at: null, state: 'active', quota: null }],
  };
  function deps(over: Partial<ApiGwDeps> = {}): ApiGwDeps {
    let version = 3;
    return {
      list: vi.fn(async () => ({ version, consumers: [consumer] })),
      config: vi.fn(async (): Promise<ConfigCurrent> => ({ version, document: { api_gateway: { oidc_clients: [{ id: 'web' }] } } as never })),
      create: vi.fn(), update: vi.fn(async () => (version++, {})), remove: vi.fn(), issue: vi.fn(), rotate: vi.fn(), revoke: vi.fn(),
      updateKey: vi.fn(async () => (version++, {})),
      quotas: vi.fn(async (c: string | null): Promise<QuotaReport> => ({ now_unix: NOW, counters: 1, quotas: [{ kind: 'consumer', subject: c ?? '', windows: [] }] })),
      analytics: vi.fn(async () => report()),
      providers: vi.fn(async () => ({ jwt_providers: [], introspection_providers: [], oidc_clients: [] })),
      apply: vi.fn(async () => ({ version: ++version })),
      ...over,
    };
  }

  it('send quota changes with the base and read the usage again', async () => {
    const d = deps();
    const s = new ConsumersStore(d);
    await s.loader.run();
    await s.loadUsage('acme');
    expect(s.usage?.quotas[0]?.subject).toBe('acme');
    const r = await s.updateLimits(consumer, { quota: null });
    expect(r.ok).toBe(true);
    expect(d.update).toHaveBeenCalledWith('acme', { quota: null }, 3);
    expect(d.quotas).toHaveBeenCalledTimes(2);
    await s.updateKey(consumer, '0000000000000001', { quota: { per_day: 5 }, label: null });
    expect(d.updateKey).toHaveBeenCalledWith('acme', '0000000000000001', { quota: { per_day: 5 }, label: null }, 4);
    await s.loadUsage(null);
    expect(s.usage).toBeNull();
  });
  it('drop a late usage answer for another consumer and explain a failure', async () => {
    let release: (r: QuotaReport) => void = () => {};
    const d = deps({ quotas: vi.fn(() => new Promise<QuotaReport>((ok) => (release = ok))) });
    const s = new ConsumersStore(d);
    const first = s.loadUsage('acme');
    void s.loadUsage(null);
    release({ now_unix: NOW, counters: 0, quotas: [] });
    await first;
    expect(s.usage).toBeNull();
    const failing = new ConsumersStore(deps({ quotas: vi.fn(async () => Promise.reject(new ApiError(502, 'the gateway did not answer'))) }));
    await failing.loadUsage('acme');
    expect(failing.usageError).toMatch(/gateway did not answer/);
  });
  it('change OIDC clients through apply; non-owners are told why', async () => {
    const d = deps();
    const s = new ProvidersStore(d);
    await s.loader.run();
    const r = await s.save({ id: 'web2', issuer: 'https://sso' }, null, 'oidc_clients');
    expect(r.ok).toBe(true);
    expect(d.apply).toHaveBeenCalledWith({ api_gateway: { oidc_clients: [{ id: 'web' }, { id: 'web2', issuer: 'https://sso' }] } }, 3, 'add OIDC client web2');
    await s.remove(0, 'oidc_clients');
    expect(d.apply).toHaveBeenLastCalledWith({ api_gateway: {} }, 4, 'remove OIDC client web');
    const denied = new ProvidersStore(deps({ apply: vi.fn(async () => Promise.reject(new ApiError(403, 'only an owner may change `api_gateway.oidc_clients` (outbound identity endpoints and secret files)'))) }));
    await denied.loader.run();
    await denied.save({ id: 'x' }, null, 'introspection_providers');
    expect(denied.denied).toMatch(/^Only an owner/);
    await s.loadStatus();
    expect(s.status?.oidc_clients).toEqual([]);
  });
  it('read analytics for a filter', async () => {
    const d = deps();
    const s = new AnalyticsStore(d);
    await s.load({ window: '24h', route: 'orders', consumer: '', limit: 100 });
    expect(d.analytics).toHaveBeenCalledWith('window=24h&limit=100&route=orders');
    expect(s.loader.data?.window).toBe('1h');
  });
});
