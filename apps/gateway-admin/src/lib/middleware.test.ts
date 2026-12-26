import { describe, expect, it } from 'vitest';
import { corsOriginProblem, lifetimeText, warmPathProblem, formToMiddlewares, headersToRows, ipProblem, listToMatchRows, matchFields, matchRowsToList, matchToForm, middlewareSummary, middlewareToForm, originProblem, redirectOriginProblem, pathNote, rowsToHeaders, validateForwardAuth, validateMatch, validateMiddleware } from './middleware';

const HASH = '$2b$12$' + 'a'.repeat(53);
const mw = {
  ip_allowlist: ['10.0.0.0/8', '2001:db8::1'],
  rate_limit: { average: 10, burst: 20, period_seconds: 2 },
  redirect: { to: 'https://example.com', permanent: true },
  basic_auth: [{ username: 'ann', hash: HASH }],
  request_headers: { 'X-A': '1', 'X-Gone': '' },
  response_headers: { 'X-Frame-Options': 'DENY' },
  compress: true,
  cache: { preset: 'wordpress', default_ttl_seconds: 60, max_ttl_seconds: 600, bypass_paths: ['/x'], bypass_cookies: [], future: 1 },
  login_guard: { preset: 'wordpress', paths: ['/login'], max_failures: 5, window_seconds: 60, ban_seconds: 600 },
};

describe('header rows', () => {
  it('converts a map to rows and back', () => {
    const rows = headersToRows({ 'X-A': '1', 'X-B': '' });
    expect(rows).toEqual([{ name: 'X-A', value: '1' }, { name: 'X-B', value: '' }]);
    expect(rowsToHeaders(rows)).toEqual({ 'X-A': '1', 'X-B': '' });
  });
  it('skips unnamed rows and gives nothing for no rows', () => {
    expect(rowsToHeaders([{ name: ' ', value: 'x' }])).toBeUndefined();
    expect(rowsToHeaders([])).toBeUndefined();
    expect(headersToRows(null)).toEqual([]);
    expect(headersToRows([1])).toEqual([]);
  });
  it('handles match rows', () => {
    expect(matchRowsToList([{ name: ' X ', value: 'v' }, { name: '', value: '' }])).toEqual([{ name: 'X', value: 'v' }]);
    expect(listToMatchRows([{ name: 'a', value: 'b' }, 3])).toEqual([{ name: 'a', value: 'b' }]);
    expect(listToMatchRows(undefined)).toEqual([]);
    const both = [{ name: 'X', value: 'v' }, { name: 'User-Agent', regex: '(?i)bot' }];
    expect(listToMatchRows(both)[1]).toEqual({ name: 'User-Agent', value: '(?i)bot', regex: true });
    expect(matchRowsToList(listToMatchRows(both))).toEqual(both);
    // What an import wrote there is not lost when somebody edits the route.
    const joined = both.map((h) => ({ ...h, joined: true }));
    expect(matchRowsToList(listToMatchRows(joined))).toEqual(joined);
  });
});

describe('addresses', () => {
  it('accepts IPs and CIDR ranges', () => {
    for (const s of ['10.0.0.1', '10.0.0.0/8', '0.0.0.0/0', '2001:db8::1', '2001:db8::/32', '::1', '::ffff:1.2.3.4', 'fe80:0:0:0:0:0:0:1']) expect(ipProblem(s)).toBeNull();
  });
  it('rejects the rest', () => {
    for (const s of ['10.0.0', '10.0.0.256', '10.0.0.0/33', '10.0.0.0/08', 'x', '2001:db8::/129', '1:2:3', ':::', '10.0.0.0/8/8', '']) expect(ipProblem(s), s).not.toBeNull();
  });
  it('checks redirect origins', () => {
    for (const s of ['https://example.com', 'http://example.com:8080', 'https://[::1]:443', 'https://10.0.0.1']) expect(originProblem(s), s).toBeNull();
    for (const s of ['example.com', 'ftp://x.com', 'https://example.com/path', 'https://Example.com', 'https://x.com:0', 'https://x.com:99999', 'https://[::1]/x', 'https://']) expect(originProblem(s), s).not.toBeNull();
  });
});

describe('matching', () => {
  it('round-trips and omits defaults', () => {
    const r = { path_exact: true, priority: 5, methods: ['GET'], headers: [{ name: 'X', value: 'y' }] };
    const f = matchToForm(r);
    expect(f).toEqual({ path_exact: true, path_regex: '', priority: '5', methods: ['GET'], headers: [{ name: 'X', value: 'y' }], query: [] });
    expect(matchFields(f)).toEqual({ ...r, path_regex: undefined, query: undefined });
    expect(matchFields(matchToForm({ path_regex: '^/a' })).path_regex).toBe('^/a');
    expect(matchFields(matchToForm({}))).toEqual({ path_exact: undefined, path_regex: undefined, priority: undefined, methods: undefined, headers: undefined, query: undefined });
    expect(matchFields({ ...f, priority: '0' }).priority).toBeUndefined();
  });
  it('validates', () => {
    expect(validateMatch(matchToForm({}))).toEqual({});
    expect(validateMatch(matchToForm({ path_regex: '^/a' }))).toEqual({});
    expect(validateMatch(matchToForm({ path_regex: '^/a', path_exact: true })).path_regex).toBeTruthy();
    expect(validateMatch(matchToForm({ path_regex: 'a'.repeat(1025) })).path_regex).toBeTruthy();
    expect([pathNote({ path_exact: true }), pathNote({ path_regex: '^/a' }), pathNote({})]).toEqual([' (exact)', ' ~ ^/a', '']);
    const q = { query: [{ name: 'v', value: 'a b' }, { name: 'debug', value: '' }] };
    expect(matchFields(matchToForm(q)).query).toEqual(q.query);
    expect(validateMatch(matchToForm(q))).toEqual({});
    expect(validateMatch(matchToForm({ query: [...q.query, { name: 'v', value: '2' }] }))['q.2']).toBeDefined();
    expect(validateMatch({ ...matchToForm({}), priority: 'x' }).priority).toBeDefined();
    const x = (regex: string) => validateMatch(matchToForm({ headers: [{ name: 'X', regex }] }))['h.0'];
    expect([x('é{2}'), x('a'.repeat(1024))]).toEqual([undefined, undefined]);
    expect([x(''), x('a'.repeat(1025))]).toEqual([expect.stringMatching(/1,024/), expect.stringMatching(/1,024/)]);
    const e = validateMatch({ ...matchToForm({}), headers: [{ name: 'Host', value: 'a' }, { name: 'X', value: '' }, { name: 'X', value: 'b' }, { name: 'bad name', value: 'a' }] });
    expect(e['h.0']).toMatch(/cannot be matched/);
    expect(e['h.1']).toMatch(/value/);
    expect(e['h.2']).toMatch(/twice/);
    expect(e['h.3']).toMatch(/header name/);
    expect(validateMatch({ ...matchToForm({}), headers: [{ name: 'X', value: 'a' }, { name: 'X', value: 'b' }] })['h.1']).toMatch(/twice/);
  });
});

describe('middleware form', () => {
  it('round-trips a full document and keeps unknown fields', () => {
    const f = middlewareToForm(mw);
    expect(f).toMatchObject({ ips: '10.0.0.0/8\n2001:db8::1', rl_on: true, rl_average: '10', redirect_status: '301', compress: true, cache_on: true, cache_preset: 'wordpress', guard_on: true, guard_preset: 'wordpress' });
    expect(f.users).toEqual([{ username: 'ann', hash: HASH, password: '' }]);
    expect(formToMiddlewares(mw, f)).toEqual(mw);
  });
  it('is empty for no middleware', () => {
    expect(formToMiddlewares(null, middlewareToForm(null))).toBeUndefined();
    expect(formToMiddlewares({}, middlewareToForm({}))).toBeUndefined();
  });
  it('removes what is switched off', () => {
    const f = { ...middlewareToForm(mw), rl_on: false, redirect_on: false, cache_on: false, guard_on: false, compress: false, users: [], ips: '' };
    const out = formToMiddlewares(mw, f)!;
    expect(Object.keys(out).sort()).toEqual(['request_headers', 'response_headers']);
  });
  it('never puts a plain password in the output', () => {
    const f = middlewareToForm(null);
    f.users = [{ username: 'bob', hash: HASH, password: 'secret-pass' }];
    expect(JSON.stringify(formToMiddlewares(null, f))).not.toContain('secret-pass');
    expect(formToMiddlewares(null, f)).toEqual({ basic_auth: [{ username: 'bob', hash: HASH }] });
  });
  it('keeps ignored query parameters and the device split, and drops them when emptied', () => {
    const cache = { default_ttl_seconds: 60, ignore_query: ['utm_*', 'ref'], vary_device: true };
    const f = middlewareToForm({ cache });
    expect(f).toMatchObject({ cache_on: true, c_ignore: 'utm_*\nref', c_device: true });
    expect(formToMiddlewares({ cache }, f)).toEqual({ cache });
    const off = { ...f, c_ignore: '', c_device: false };
    expect(formToMiddlewares({ cache }, off)).toEqual({ cache: { default_ttl_seconds: 60 } });
    expect(middlewareToForm(null)).toMatchObject({ c_ignore: '', c_device: false });
  });
  it('keeps the private tier and its lifetime, and drops them when switched off', () => {
    const cache = { default_ttl_seconds: 60, private: true, private_max_ttl_seconds: 120 };
    const f = middlewareToForm({ cache });
    expect(f).toMatchObject({ c_private: true, c_private_ttl: '120' });
    expect(formToMiddlewares({ cache }, f)).toEqual({ cache });
    const off = { ...f, c_private: false };
    expect(formToMiddlewares({ cache }, off)).toEqual({ cache: { default_ttl_seconds: 60 } });
    expect(middlewareToForm(null)).toMatchObject({ c_private: false, c_private_ttl: '' });
    const on = (c_private_ttl: string) => ({ ...middlewareToForm({ cache: {} }), c_private: true, c_private_ttl });
    expect(validateMiddleware(on(''))).toEqual({});
    expect(validateMiddleware(on('3600'))).toEqual({});
    for (const bad of ['0', '3601', 'x']) expect(validateMiddleware(on(bad)).c_private_ttl).toBeTruthy();
  });
  it('sends soft purge only when it differs from the default and keeps the rest', () => {
    const base = { default_ttl_seconds: 60 };
    const f = middlewareToForm({ cache: base });
    expect(f).toMatchObject({ c_soft: false });
    expect(formToMiddlewares({ cache: base }, f)).toEqual({ cache: base });
    expect(formToMiddlewares({ cache: base }, { ...f, c_soft: true })).toEqual({ cache: { ...base, soft_purge: true } });
    const wp = { ...base, preset: 'wordpress' };
    expect(middlewareToForm({ cache: wp })).toMatchObject({ c_soft: true });
    expect(formToMiddlewares({ cache: wp }, middlewareToForm({ cache: wp }))).toEqual({ cache: wp });
    expect(formToMiddlewares({ cache: wp }, { ...middlewareToForm({ cache: wp }), c_soft: false })).toEqual({ cache: { ...wp, soft_purge: false } });
    expect(middlewareToForm({ cache: { ...wp, soft_purge: false } })).toMatchObject({ c_soft: false });
  });
  it('warms the lists, switches a preset warm-up off and keeps the limits', () => {
    const base = { default_ttl_seconds: 60 };
    const warm = { paths: ['/', '/shop'], sitemap: '/s.xml', max_urls: 50, concurrency: 4 };
    const f = middlewareToForm({ cache: { ...base, warm } });
    expect(f).toMatchObject({ c_warm: true, c_warm_paths: '/\n/shop', c_warm_sitemap: '/s.xml' });
    expect(formToMiddlewares({ cache: { ...base, warm } }, f)).toEqual({ cache: { ...base, warm } });
    expect(formToMiddlewares({ cache: { ...base, warm } }, { ...f, c_warm_paths: '/a' })).toEqual({ cache: { ...base, warm: { ...warm, paths: ['/a'] } } });
    expect(formToMiddlewares({ cache: { ...base, warm } }, { ...f, c_warm: false })).toEqual({ cache: base });
    // A preset warms by default; off is an empty list.
    const wp = { ...base, preset: 'wordpress' };
    const g = middlewareToForm({ cache: wp });
    expect(g.c_warm).toBe(true);
    expect(formToMiddlewares({ cache: wp }, g)).toEqual({ cache: wp });
    expect(formToMiddlewares({ cache: wp }, { ...g, c_warm: false })).toEqual({ cache: { ...wp, warm: { paths: [] } } });
    expect(middlewareToForm({ cache: { ...wp, warm: { paths: [] } } }).c_warm).toBe(false);
    const off = { ...wp, warm: { paths: [] } };
    expect(formToMiddlewares({ cache: off }, middlewareToForm({ cache: off }))).toEqual({ cache: off });
    expect(middlewareToForm(null)).toMatchObject({ c_warm: false, c_warm_paths: '', c_warm_sitemap: '' });
    const on = (over: object) => ({ ...middlewareToForm({ cache: base }), c_warm: true, ...over });
    expect(validateMiddleware(on({ c_warm_paths: '/a' }))).toEqual({});
    expect(validateMiddleware(on({})).c_warm_paths).toContain('List a path');
    for (const bad of ['a', '//x', 'http://x/', '/a b', '/a#b']) {
      expect(validateMiddleware(on({ c_warm_paths: bad })).c_warm_paths, bad).toBeTruthy();
      expect(validateMiddleware(on({ c_warm_sitemap: bad })).c_warm_sitemap, bad).toBeTruthy();
    }
    expect(validateMiddleware(on({ c_warm_paths: Array.from({ length: 65 }, (_, i) => `/p${i}`).join('\n') })).c_warm_paths).toContain('At most 64');
  });
  it('writes new sections', () => {
    const f = { ...middlewareToForm(null), rl_on: true, rl_average: '5', rl_burst: '10', cache_on: true, cache_preset: 'woocommerce' as const, c_soft: true, c_warm: true, c_cookies: 'a\nb', guard_on: true, g_paths: '/login' };
    expect(formToMiddlewares(null, f)).toEqual({ rate_limit: { average: 5, burst: 10 }, cache: { preset: 'woocommerce', bypass_cookies: ['a', 'b'] }, login_guard: { paths: ['/login'] } });
  });
});

describe('validateMiddleware', () => {
  it('checks ignored query parameter names like the gateway', () => {
    const on = (c_ignore: string) => ({ ...middlewareToForm({ cache: {} }), c_ignore });
    expect(validateMiddleware(on('utm_*\nfbclid\n_ga'))).toEqual({});
    for (const bad of ['*', 'a*b', 'a=b', 'a&b', 'x'.repeat(65), 'x'.repeat(64) + '*']) {
      expect(validateMiddleware(on(bad)).c_ignore, bad).toBeTruthy();
    }
    expect(validateMiddleware(on('x'.repeat(64))).c_ignore).toBeUndefined();
    const many = Array.from({ length: 65 }, (_, i) => `p${i}`).join('\n');
    expect(validateMiddleware(on(many)).c_ignore).toContain('At most 64');
  });
  const f = () => middlewareToForm(mw);
  it('accepts a valid form', () => {
    expect(validateMiddleware(f())).toEqual({});
  });
  it('checks each section', () => {
    const x = { ...f(), ips: '10.0.0.0/40', rl_average: '0', rl_burst: '', rl_period: '9999', redirect_to: 'nope', c_default: '700', c_swr: '9999999', c_paths: 'x', g_failures: '0', g_ban: 'a' };
    const e = validateMiddleware(x);
    expect(Object.keys(e).sort()).toEqual(['c_default', 'c_paths', 'c_swr', 'g_ban', 'g_failures', 'ips', 'redirect_to', 'rl_average', 'rl_burst', 'rl_period']);
  });
  it('checks users', () => {
    const x = f();
    x.users = [{ username: 'a:b', hash: '', password: 'longenough' }, { username: 'ann', hash: '', password: 'short' }, { username: 'ann', hash: '', password: 'longenough' }, { username: 'cy', hash: '', password: '' }, { username: 'ok', hash: HASH, password: '' }, { username: 'pw', hash: '', password: 'x'.repeat(73) }];
    const e = validateMiddleware(x);
    expect(e['user.0']).toMatch(/Username/);
    expect(e['user.1']).toMatch(/8 to 72/);
    expect(e['user.2']).toMatch(/twice/);
    expect(e['user.3']).toMatch(/Set a password/);
    expect(e['user.4']).toBeUndefined();
    expect(e['user.5']).toMatch(/8 to 72/);
  });
  it('checks headers', () => {
    const x = f();
    x.request_headers = [{ name: 'Connection', value: 'x' }, { name: 'X-A', value: 'ok' }, { name: 'x-a', value: 'dup' }, { name: 'X B', value: '' }, { name: 'X-C', value: 'é' }];
    const e = validateMiddleware(x);
    expect(e['req.0']).toMatch(/cannot be set/);
    expect(e['req.1']).toBeUndefined();
    expect(e['req.2']).toMatch(/twice/);
    expect(e['req.3']).toMatch(/header name/);
    expect(e['req.4']).toMatch(/printable/);
  });
  it('needs a preset or path for the login guard', () => {
    expect(validateMiddleware({ ...middlewareToForm(null), guard_on: true }).guard).toBeDefined();
    expect(validateMiddleware({ ...middlewareToForm(null), guard_on: true, guard_preset: 'wordpress' }).guard).toBeUndefined();
  });
  it('ignores switched-off sections', () => {
    expect(validateMiddleware({ ...middlewareToForm(null), rl_average: 'x', redirect_to: 'x', c_max: 'x', g_ban: 'x' })).toEqual({});
  });
});

describe('middlewareSummary', () => {
  it('lists what is set', () => {
    expect(middlewareSummary(mw)).toBe('IP allow list, rate limit, redirect, auth, request headers, response headers, compress, cache, login guard');
    expect(middlewareSummary({ basic_auth: [{ username: 'a', hash: 'h' }], rate_limit: {} })).toBe('rate limit, auth');
    expect(middlewareSummary({})).toBe('');
    expect(middlewareSummary(null)).toBe('');
    expect(middlewareSummary({ ip_allowlist: [], compress: false })).toBe('');
  });

  it('refuses the warm-up paths the gateway would refuse, with the reason', () => {
    const base = { default_ttl_seconds: 0, max_ttl_seconds: 1, stale_while_revalidate_seconds: 0, stale_if_error_seconds: 0, bypass_paths: [], bypass_query: [] };
    const on = (over: object) => ({ ...middlewareToForm({ cache: base }), c_warm: true, ...over });
    for (const [bad, why] of [
      ['a', 'start with'],
      ['http://x/', 'start with'],
      ['//evil.test/x', '//'],
      ['/a//b', '//'],
      ['/a#b', '#'],
      ['/a b', 'space'],
      ['/a\tb', 'control'],
      ['/caf\u00e9', 'non-ASCII'],
      ['/a\\b', 'backslash'],
      ['/a/../b', 'segment'],
      ['/..', 'segment'],
      ['/a/./b', 'segment'],
      ['/a/%2e%2e/b', 'segment'],
      ['/a/%2E%2E/b', 'segment'],
      ['/a/.%2e/b', 'segment'],
      ['/a/%2e./b', 'segment'],
      ['/a/%2e/b', 'segment'],
      ['/a%2fb', 'encoded'],
      ['/a%2Fb', 'encoded'],
      ['/a%5cb', 'encoded'],
      ['/a%5Cb', 'encoded'],
      ['/a%00b', 'encoded'],
      ['/' + 'x'.repeat(2048), '2048'],
    ] as [string, string][]) {
      expect(warmPathProblem(bad), bad).toContain(why);
      // The field is a list split on whitespace: such a path is two entries.
      if (/\s/.test(bad)) continue;
      expect(validateMiddleware(on({ c_warm_paths: bad })).c_warm_paths, bad).toContain(why);
      expect(validateMiddleware(on({ c_warm_sitemap: bad })).c_warm_sitemap, bad).toContain(why);
    }
    for (const good of ['/', '/a/b?x=1', '/a?next=%2Fb', '/a..b', '/a/.hidden', '/a/b/', '/' + 'x'.repeat(2047)]) {
      expect(warmPathProblem(good), good).toBeNull();
      expect(validateMiddleware(on({ c_warm_paths: good })), good).toEqual({});
    }
  });
});

describe('countries', () => {
  const co = { allow: ['IT', 'TR'], deny: ['IN'], unknown: 'allow' };
  it('reads and writes the filter, keeping unknown fields', () => {
    const f = middlewareToForm({ countries: co });
    expect(f).toMatchObject({ co_on: true, co_mode: 'allow', co_allow: 'IT\nTR', co_deny: 'IN', co_unknown: 'allow' });
    expect(formToMiddlewares({ countries: co }, f)).toEqual({ countries: co });
    expect(formToMiddlewares({ countries: { ...co, future: 1 } }, f)).toEqual({ countries: { ...co, future: 1 } });
    expect(middlewareToForm({ countries: { deny: ['IN'] } })).toMatchObject({ co_mode: 'deny', co_allow: '', co_unknown: '' });
    expect(middlewareToForm(null)).toMatchObject({ co_on: false, co_mode: 'deny', co_unknown: '' });
  });
  it('writes only what the mode uses', () => {
    const f = { ...middlewareToForm(null), co_on: true, co_mode: 'deny' as const, co_allow: 'IT', co_deny: 'IN\nRU' };
    expect(formToMiddlewares(null, f)).toEqual({ countries: { deny: ['IN', 'RU'] } });
    expect(formToMiddlewares(null, { ...f, co_mode: 'allow', co_deny: '', co_unknown: 'deny' })).toEqual({ countries: { allow: ['IT'], unknown: 'deny' } });
    expect(formToMiddlewares({ countries: co }, { ...middlewareToForm({ countries: co }), co_on: false })).toBeUndefined();
  });
  it('is checked like the gateway checks it', () => {
    const on = { ...middlewareToForm(null), co_on: true };
    expect(validateMiddleware(on).co_on).toMatch(/block/);
    expect(validateMiddleware({ ...on, co_mode: 'allow' }).co_on).toMatch(/may reach/);
    expect(validateMiddleware({ ...on, co_mode: 'allow', co_allow: 'IT', co_deny: 'IN' })).toEqual({});
    expect(validateMiddleware({ ...on, co_mode: 'allow', co_allow: 'it' }).co_allow).toBeDefined();
    expect(validateMiddleware({ ...on, co_deny: 'ITA' }).co_deny).toBeDefined();
    expect(validateMiddleware({ ...on, co_mode: 'allow', co_allow: 'IT\nTR', co_deny: 'TR' }).co_deny).toMatch(/TR is in both/);
    const many = Array.from({ length: 301 }, (_, i) => `${String.fromCharCode(65 + Math.floor(i / 26))}${String.fromCharCode(65 + (i % 26))}`).join('\n');
    expect(validateMiddleware({ ...on, co_deny: many }).co_deny).toMatch(/At most 300/);
    // A deny list left over from allow mode does not count when the filter is off.
    expect(validateMiddleware({ ...middlewareToForm(null), co_deny: 'xx' })).toEqual({});
  });
  it('shows in the summary and changes the form snapshot (Modal dirty)', () => {
    expect(middlewareSummary({ countries: co })).toBe('countries');
    const a = middlewareToForm(null);
    expect(JSON.stringify(a)).not.toBe(JSON.stringify({ ...a, co_on: true }));
    expect(JSON.stringify(a)).not.toBe(JSON.stringify({ ...a, co_deny: 'IN' }));
  });
});

describe('browser cache', () => {
  it('reads off, presets and custom policies', () => {
    expect(middlewareToForm(null).bc_mode).toBe('off');
    expect(middlewareToForm({ browser_cache: { preset: 'wordpress', ttl_seconds: 604800 } })).toMatchObject({ bc_mode: 'wordpress', bc_ttl: '604800' });
    expect(middlewareToForm({ browser_cache: { preset: 'static' } })).toMatchObject({ bc_mode: 'static', bc_ttl: '' });
    expect(middlewareToForm({ browser_cache: { classes: ['font'] } }).bc_mode).toBe('custom');
  });
  it('writes the preset and TTL and keeps the fields the panel does not edit', () => {
    const original = { browser_cache: { preset: 'static', classes: ['css'], mode: 'override', ttl_seconds: 60 } };
    const f = { ...middlewareToForm(original), bc_mode: 'wordpress' as const, bc_ttl: '' };
    expect(formToMiddlewares(original, f)?.browser_cache).toEqual({ preset: 'wordpress', classes: ['css'], mode: 'override' });
    const custom = { ...f, bc_mode: 'custom' as const, bc_ttl: '0' };
    expect(formToMiddlewares(original, custom)?.browser_cache).toEqual({ classes: ['css'], mode: 'override', ttl_seconds: 0 });
    expect(formToMiddlewares(original, { ...f, bc_mode: 'off' as const })).toBeUndefined();
    expect(formToMiddlewares(null, { ...middlewareToForm(null), bc_mode: 'static' })).toEqual({ browser_cache: { preset: 'static' } });
  });
  it('checks the TTL like the gateway', () => {
    const f = (bc_ttl: string) => validateMiddleware({ ...middlewareToForm(null), bc_mode: 'static', bc_ttl }).bc_ttl;
    expect(f('')).toBeUndefined();
    expect(f('0')).toBeUndefined();
    expect(f('31536000')).toBeUndefined();
    expect(f('31536001')).toBeDefined();
    expect(f('1.5')).toBeDefined();
    expect(f('-1')).toBeDefined();
    expect(validateMiddleware({ ...middlewareToForm(null), bc_mode: 'off', bc_ttl: 'x' }).bc_ttl).toBeUndefined();
  });
  it('names lifetimes and shows in the summary', () => {
    expect(lifetimeText(2592000)).toBe('30 days');
    expect(lifetimeText(86400)).toBe('1 day');
    expect(lifetimeText(7200)).toBe('2 hours');
    expect(lifetimeText(90)).toBe('90 seconds');
    expect(lifetimeText(0)).toBe('left alone');
    expect(middlewareSummary({ browser_cache: { preset: 'static' } })).toBe('browser cache');
  });

  it('reads and writes the security header profile', () => {
    expect(middlewareToForm(null).sh_profile).toBe('');
    expect(middlewareToForm({ security_headers: { profile: 'strict' } }).sh_profile).toBe('strict');
    expect(formToMiddlewares(null, { ...middlewareToForm(null), sh_profile: 'standard' })).toEqual({ security_headers: { profile: 'standard' } });
    const custom = { security_headers: { profile: 'custom', cross_origin_opener_policy: 'same-origin' } };
    expect(formToMiddlewares(custom, middlewareToForm(custom))).toEqual(custom);
    expect(formToMiddlewares(custom, { ...middlewareToForm(custom), sh_profile: '' })).toBeUndefined();
    expect(middlewareSummary({ security_headers: { profile: 'standard' } })).toBe('security headers');
  });
});

describe('header rules', () => {
  const problems = (side: 'request_headers' | 'response_headers', rules: Record<string, string>) => {
    const m = { [side]: rules };
    const f = middlewareToForm(m);
    expect(formToMiddlewares(m, f)).toEqual(m);
    return Object.keys(validateMiddleware(f)).length;
  };
  it('takes the host, removed and added headers', () => {
    expect(problems('request_headers', { Host: 'app.internal:8080', 'X-A': '', 'x-b': '1', '+X-B': '2' })).toBe(0);
    expect(problems('response_headers', { '+Set-Cookie': 'a=b', Server: '' })).toBe(0);
  });
  it('refuses what the gateway refuses', () => {
    const bad: Record<string, string>[] = [{ Host: '' }, { Host: 'a/b' }, { '+Host': 'a' }, { '+': 'a' }, { '+x': '' }, { '+Connection': 'x' }, { 'a b': 'x' }];
    for (const r of bad) expect(problems('request_headers', r), JSON.stringify(r)).toBe(1);
    expect(problems('response_headers', { Host: 'a.test' })).toBe(1);
  });
});

describe('redirect host and path', () => {
  it('takes {host} for the host alone', () => {
    for (const ok of ['https://{host}', 'http://{host}:8080', 'https://a.test']) expect(redirectOriginProblem(ok), ok).toBeNull();
    for (const bad of ['{host}', 'https://{host}/x', 'https://{host}.a.test', 'https://a.{host}', 'https://{host}:0']) expect(redirectOriginProblem(bad), bad).toBeTruthy();
  });
  it('reads, checks and writes the path', () => {
    for (const path of [{ type: 'replace', path: '/new/' }, { type: 'replace_prefix', with: '/' }]) {
      const m = { redirect: { to: 'https://{host}', path } };
      const f = middlewareToForm(m);
      expect(validateMiddleware(f)).toEqual({});
      expect(formToMiddlewares(m, f)).toEqual(m);
      expect(formToMiddlewares(m, { ...f, redirect_path_kind: '' })).toEqual({ redirect: { to: 'https://{host}' } });
      for (const bad of ['', 'x', '/a?b', '/a#b']) expect(validateMiddleware({ ...f, redirect_path: bad }).redirect_path, bad).toBeTruthy();
    }
  });
});

describe('redirect with an expression', () => {
  it('keeps, checks and writes the expression', () => {
    const m = { redirect: { to: 'https://{host}', path: { type: 'replace_regex', regex: '^/blog/([0-9]+)/', with: '/posts/$1/' } } };
    const f = middlewareToForm(m);
    expect(validateMiddleware(f)).toEqual({});
    expect(formToMiddlewares(m, f)).toEqual(m);
    // Nothing in its place is a new path too.
    expect(validateMiddleware({ ...f, redirect_path: '' })).toEqual({});
    expect(validateMiddleware({ ...f, redirect_regex: ' ' }).redirect_regex).toBeTruthy();
    for (const bad of ['/a?b', '/a#b', '/a b', '/%2e', '/a;b', '\\a']) expect(validateMiddleware({ ...f, redirect_path: bad }).redirect_path, bad).toBeTruthy();
  });
});

describe('redirect status', () => {
  const round = (redirect: Record<string, unknown>, status: '301' | '302' | '307' | '308') => {
    const f = { ...middlewareToForm({ redirect }), redirect_status: status };
    return (formToMiddlewares({ redirect }, f) as { redirect?: unknown } | undefined)?.redirect;
  };
  it('reads status first, then permanent', () => {
    expect(middlewareToForm({ redirect: { to: 'https://a.test', status: 307 } }).redirect_status).toBe('307');
    expect(middlewareToForm({ redirect: { to: 'https://a.test', permanent: true } }).redirect_status).toBe('301');
    expect(middlewareToForm({ redirect: { to: 'https://a.test' } }).redirect_status).toBe('302');
  });
  it('writes the form the gateway validates and drops stale keys', () => {
    expect(round({ to: 'https://a.test', status: 307 }, '301')).toEqual({ to: 'https://a.test', permanent: true });
    expect(round({ to: 'https://a.test', permanent: true }, '307')).toEqual({ to: 'https://a.test', status: 307 });
    expect(round({ to: 'https://a.test' }, '308')).toEqual({ to: 'https://a.test', permanent: true, status: 308 });
    expect(round({ to: 'https://a.test', permanent: true, status: 308 }, '302')).toEqual({ to: 'https://a.test' });
  });
});

describe('middlewareSummary marks switched-off middlewares', () => {
  it('appends (off) to a disabled middleware and keeps the order of the list', () => {
    expect(
      middlewareSummary({ ip_allowlist: ['10.0.0.0/8'], compress: true, disabled: ['compress'] }),
    ).toBe('IP allow list, compress (off)');
    expect(middlewareSummary({ rate_limit: { average: 1 } })).toBe('rate limit');
  });
});

describe('forward auth', () => {
  const fa = { upstream: 'auth', path: '/check', response_headers: ['Remote-User'], timeout_ms: 900 };
  const c = { upstreams: [{ id: 'auth', tenant: 't' }, { id: 'theirs', tenant: 'o' }], tenant: 't', apiAuth: false };
  const form = (more: object = {}, rest: object = {}) => middlewareToForm({ forward_auth: { ...fa, ...more }, ...rest });

  it('round-trips and keeps fields the panel does not know', () => {
    const m = { forward_auth: { ...fa, future: 1 } };
    expect(formToMiddlewares(m, middlewareToForm(m))).toEqual(m);
    expect(formToMiddlewares(m, { ...middlewareToForm(m), fa_on: false })).toBeUndefined();
    expect(middlewareSummary(m)).toBe('forward auth');
  });
  it('accepts a service of the tenant', () => {
    expect(validateForwardAuth(form(), c)).toEqual({});
    expect(validateForwardAuth(form({ response_headers: ['Authorization', 'X-authentik-username'] }), c)).toEqual({});
    expect(validateForwardAuth(middlewareToForm(null), c)).toEqual({});
  });
  it('refuses what the gateway refuses', () => {
    for (const upstream of ['', 'nope', 'theirs']) expect(validateForwardAuth(form({ upstream }), c).fa_upstream).toBeTruthy();
    for (const path of ['', 'check', '/a b', '/a#b']) expect(validateForwardAuth(form({ path }), c).fa_path).toBeTruthy();
    for (const h of [['Cookie'], ['X_Forwarded_For'], ['a:b'], ['Remote-User', 'remote_user'], ['X-Ployrix-A']]) expect(validateForwardAuth(form({ response_headers: h }), c).fa_headers).toBeTruthy();
    expect(validateForwardAuth(form({ timeout_ms: 99 }), c).fa_timeout).toBeTruthy();
    expect(validateForwardAuth(form({ max_in_flight: 5000 }), c).fa_max).toBeTruthy();
    expect(validateForwardAuth(form(), { ...c, apiAuth: true }).fa_on).toBeTruthy();
    expect(validateForwardAuth(form({}, { basic_auth: [{ username: 'a', hash: HASH }] }), c).fa_on).toBeTruthy();
    expect(validateForwardAuth(form({}, { cache: {} }), c).fa_on).toBeTruthy();
  });
});

describe('client certificate', () => {
  const ca = '-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n';
  const cc = { ca, allow: ['Doe, Ann', `sha256:${'aB'.repeat(32)}`], deny: ['Roe, Al'], crl: '-----BEGIN X509 CRL-----\nAA==\n-----END X509 CRL-----\n', name_header: 'X-Client-Name', fingerprint_header: 'X-Client-Print' };
  const errors = (more: object) => Object.keys(validateMiddleware(middlewareToForm({ client_certificate: { ...cc, ...more } })));
  it('round-trips and keeps fields the panel does not know', () => {
    const m = { client_certificate: { ...cc, future: 1 } };
    expect(formToMiddlewares(m, middlewareToForm(m))).toEqual(m);
    expect(formToMiddlewares(m, { ...middlewareToForm(m), cc_on: false })).toBeUndefined();
    expect(middlewareSummary(m)).toBe('client certificate');
  });
  it('refuses what the gateway refuses', () => {
    expect(errors({})).toEqual([]);
    expect(errors({ ca: '' })).toEqual(['cc_ca']);
    expect(errors({ ca: `${ca}-----BEGIN PRIVATE KEY-----` })).toEqual(['cc_ca']);
    expect(errors({ allow: ['sha256:12'] })).toEqual(['cc_allow']);
    expect(errors({ deny: ['sha256:12'] })).toEqual(['cc_deny']);
    expect(errors({ crl: ca })).toEqual(['cc_crl']);
    expect(errors({ crl: '-----BEGIN X509 CRL-----\nAA==\n-----END X509 CRL-----\n' })).toEqual([]);
    for (const h of ['Host', 'Authorization', 'x_forwarded_for', 'a b']) expect(errors({ name_header: h })).toEqual(['cc_name']);
    expect(errors({ name_header: 'X-A', fingerprint_header: 'x_a' })).toEqual(['cc_print']);
  });
});

describe('CORS and the IP deny list', () => {
  const cors = { allow_origins: ['https://app.test'], allow_methods: ['GET', 'PUT'], allow_headers: ['Authorization'], allow_credentials: true, max_age_seconds: 60 };
  it('round-trips', () => {
    const m = { ip_denylist: ['203.0.113.0/24'], cors };
    expect(formToMiddlewares(m, middlewareToForm(m))).toEqual(m);
    expect(validateMiddleware(middlewareToForm(m))).toEqual({});
    expect(middlewareSummary(m)).toBe('IP deny list, CORS');
    const off = { ...middlewareToForm(m), deny: '', cors_on: false };
    expect(formToMiddlewares(m, off)).toBeUndefined();
  });
  it('keeps an empty list of methods apart from the default', () => {
    expect(middlewareToForm({ cors: { allow_origins: ['*'] } }).cors_methods).toBe('GET\nHEAD\nPOST');
    expect(middlewareToForm({ cors: { allow_origins: ['*'], allow_methods: [] } }).cors_methods).toBe('');
  });
  it('checks origins as the gateway does', () => {
    for (const s of ['*', 'https://a.test', 'https://A.test:8443', 'https://*.a.test', 'http://localhost:3000', 'http://[::1]:3000', 'capacitor://localhost']) expect(corsOriginProblem(s), s).toBeNull();
    for (const s of ['', 'null', 'a.test', 'https://a.test/', 'https://a.test:443', 'http://a.test:80', 'https://a.test:0', 'https://*', 'https://*.com', 'https://a.*.test', 'https://u@a.test', 'https://a..test', 'capacitor://*.a.test', 'https://*.0.0.1']) expect(corsOriginProblem(s), s).not.toBeNull();
  });
  it('refuses what the gateway refuses', () => {
    const f = middlewareToForm({ cors });
    const bad = (over: Partial<typeof f>) => Object.keys(validateMiddleware({ ...f, ...over }));
    expect(bad({ deny: '10.0.0.0/33' })).toEqual(['deny']);
    expect(bad({ cors_origins: '' })).toEqual(['cors_origins']);
    expect(bad({ cors_origins: '*' })).toEqual(['cors_origins']);
    expect(bad({ cors_origins: '*', cors_credentials: false })).toEqual([]);
    expect(bad({ cors_methods: 'put' })).toEqual(['cors_methods']);
    expect(bad({ cors_headers: '*' })).toEqual(['cors_headers']);
    expect(bad({ cors_max_age: '86401' })).toEqual(['cors_max_age']);
    expect(bad({ response_headers: [{ name: 'Access-Control-Allow-Origin', value: '*' }] })).toEqual(['cors_on']);
  });
});

describe('networks', () => {
  const asn = { allow: [64496], deny: [64497], unknown: 'allow' };
  const on = { ...middlewareToForm(null), as_on: true };
  it('reads and writes the filter, keeping unknown fields', () => {
    const f = middlewareToForm({ asn });
    expect(f).toMatchObject({ as_on: true, as_mode: 'allow', as_allow: 'AS64496', as_deny: 'AS64497', as_unknown: 'allow' });
    expect(formToMiddlewares({ asn: { ...asn, future: 1 } }, f)).toEqual({ asn: { ...asn, future: 1 } });
    expect(formToMiddlewares(null, { ...on, as_allow: '1', as_deny: 'AS7 8' })).toEqual({ asn: { deny: [7, 8] } });
    expect(middlewareSummary({ asn })).toBe('networks');
  });
  it('is checked like the gateway checks it', () => {
    expect(validateMiddleware(on).as_on).toMatch(/block/);
    expect(validateMiddleware({ ...on, as_mode: 'allow' }).as_on).toMatch(/may reach/);
    expect(validateMiddleware({ ...on, as_deny: 'AS7' })).toEqual({});
    expect(validateMiddleware({ ...on, as_deny: 'Hetzner' }).as_deny).toMatch(/not an AS number/);
    expect(validateMiddleware({ ...on, as_mode: 'allow', as_allow: '7', as_deny: 'AS7' }).as_deny).toMatch(/both/);
  });
});
