// Route middlewares and request matching as form state, with the checks of the gateway's own
// validation (crates/config, `middlewares`, `header_matches`). A basic-auth password lives in
// the form only until it is turned into a hash by the server; the draft only ever has the hash.
import { isDnsName, pathPrefixProblem, splitList } from './validation';
import { isObject, merge, str, strs, type Item } from './gwconfig';
import { asnListProblem, asnsOf, asnText } from './asn';
import { countryProblem, MAX_COUNTRIES } from './countries';
import { errorPagesToForm, formToErrorPages, validateErrorPages, type ErrorPagesForm } from './errorpages';
import { securityProfileOf, toSecurityHeaders, type SecurityProfile } from './securityHeaders';

export interface Row {
  name: string;
  value: string;
  /** A condition: `value` is a regular expression looked for in the header. */
  regex?: boolean;
  /** A condition: several lines of the header are one value. Kept as it came. */
  joined?: boolean;
}
export interface UserRow {
  username: string;
  /** Present for an existing user; `password` set means "replace it". */
  hash: string;
  password: string;
}

export const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'] as const;
export const RESERVED_HEADERS = ['host', 'content-length', 'transfer-encoding', 'connection', 'upgrade', 'te', 'trailer', 'keep-alive', 'proxy-connection', 'x-forwarded-prefix'];
const UNMATCHABLE = ['host', 'connection', 'transfer-encoding', 'content-length', 'te', 'upgrade'];
const TOKEN = /^[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,64}$/;

const numStr = (v: unknown) => (typeof v === 'number' ? String(v) : '');
const optNum = (s: string): number | undefined => (s.trim() === '' ? undefined : Number(s));
const optList = (s: string): string[] | undefined => {
  const l = splitList(s);
  return l.length ? l : undefined;
};
const optAsns = (s: string): number[] | undefined => {
  const l = asnsOf(s);
  return l.length ? l : undefined;
};
const obj = (v: unknown): Item | null => (isObject(v) ? v : null);
/** A query parameter name for the cache key: a trailing `*` makes it a prefix, and only there. */
export const ignoredNameOk = (n: string) => {
  const name = n.endsWith('*') ? n.slice(0, -1) : n;
  return name !== '' && n.length <= 64 && !/[\s&=*]/.test(name);
};
const isInt = (s: string, lo: number, hi: number) => s.trim() !== '' && Number.isInteger(Number(s)) && Number(s) >= lo && Number(s) <= hi;

// ---- header rows -----------------------------------------------------------------------------

export function headersToRows(map: unknown): Row[] {
  return isObject(map) ? Object.entries(map).map(([name, v]) => ({ name, value: typeof v === 'string' ? v : '' })) : [];
}
/** Rows with a name become a map (an empty value removes the header); no rows: nothing. */
export function rowsToHeaders(rows: readonly Row[]): Record<string, string> | undefined {
  const named = rows.filter((r) => r.name.trim() !== '');
  return named.length ? Object.fromEntries(named.map((r) => [r.name.trim(), r.value])) : undefined;
}
export function matchRowsToList(rows: readonly Row[]): { name: string; value?: string; regex?: string; joined?: boolean }[] | undefined {
  const named = rows.filter((r) => r.name.trim() !== '');
  return named.length ? named.map((r) => ({ name: r.name.trim(), [r.regex ? 'regex' : 'value']: r.value, ...(r.joined ? { joined: true } : {}) })) : undefined;
}
export function listToMatchRows(list: unknown): Row[] {
  if (!Array.isArray(list)) return [];
  return list.filter(isObject).map((h) => {
    const row: Row = typeof h.regex === 'string' ? { name: str(h, 'name'), value: h.regex, regex: true } : { name: str(h, 'name'), value: str(h, 'value') };
    return h.joined === true ? { ...row, joined: true } : row;
  });
}

// ---- addresses -------------------------------------------------------------------------------

const V4 = /^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
function v6ok(s: string): boolean {
  if (!/^[0-9a-fA-F:.]+$/.test(s) || !s.includes(':') || s.includes(':::') || (s.match(/::/g)?.length ?? 0) > 1) return false;
  let groups = s.split(':');
  const last = groups[groups.length - 1] ?? '';
  let extra = 0;
  if (last.includes('.')) {
    if (!V4.test(last)) return false;
    groups = groups.slice(0, -1);
    extra = 2;
  }
  const compressed = s.includes('::');
  const parts = groups.filter((g) => g !== '');
  if (parts.some((g) => !/^[0-9a-fA-F]{1,4}$/.test(g))) return false;
  const n = parts.length + extra;
  return compressed ? n < 8 : n === 8;
}

/** An IP address or CIDR range (`10.0.0.0/8`, `2001:db8::1`). */
export function ipProblem(s: string): string | null {
  const [addr = '', bits, ...more] = s.split('/');
  if (more.length) return `'${s}' is not an IP address or CIDR range.`;
  const v4 = V4.test(addr);
  if (!v4 && !v6ok(addr)) return `'${s}' is not an IP address or CIDR range.`;
  if (bits !== undefined) {
    const max = v4 ? 32 : 128;
    if (!/^(0|[1-9]\d*)$/.test(bits) || Number(bits) > max) return `'${s}' has an invalid prefix length.`;
  }
  return null;
}

/** `https://host[:port]` with nothing after it. */
export function originProblem(to: string): string | null {
  const rest = to.startsWith('https://') ? to.slice(8) : to.startsWith('http://') ? to.slice(7) : null;
  if (rest === null) return 'Must start with http:// or https://.';
  let port: string | undefined;
  if (rest.startsWith('[')) {
    const end = rest.indexOf(']');
    if (end < 0 || !v6ok(rest.slice(1, end))) return 'Invalid IPv6 address.';
    const after = rest.slice(end + 1);
    if (after) {
      if (!after.startsWith(':')) return 'Must be an origin such as https://example.com (no path).';
      port = after.slice(1);
    }
  } else {
    const i = rest.indexOf(':');
    const host = i >= 0 ? rest.slice(0, i) : rest;
    if (i >= 0) port = rest.slice(i + 1);
    if (!V4.test(host) && !(isDnsName(host) && !host.includes('_') && host === host.toLowerCase())) return 'Must be an origin such as https://example.com (lower-case host, no path).';
  }
  if (port !== undefined && !(/^[1-9]\d*$/.test(port) && Number(port) <= 65535)) return 'The port must be 1 to 65535.';
  return null;
}

/** The header a rule's name is about: without the `+` of an added value. */
export const ruledHeader = (name: string) => name.trim().toLowerCase().replace(/^\+/, '');

/** A `redirect` rule's origin: `{host}` as the host stands for the one asked for. */
export function redirectOriginProblem(to: string): string | null {
  return originProblem(to.replace(/^(https?:\/\/)\{host\}(?=:|$)/, '$1host'));
}

// ---- matching --------------------------------------------------------------------------------

export interface MatchForm {
  path_exact: boolean;
  path_regex: string;
  priority: string;
  methods: string[];
  headers: Row[];
  query: Row[];
}

/** What a list shows after a route's path: that it is the whole path, or the expression it must also match. */
export function pathNote(r: Item | { path_exact?: boolean; path_regex?: string | null }): string {
  if (typeof r.path_regex === 'string' && r.path_regex) return ` ~ ${r.path_regex}`;
  return r.path_exact === true ? ' (exact)' : '';
}

export const matchToForm = (r: Item | null): MatchForm => ({ path_exact: r?.path_exact === true, path_regex: typeof r?.path_regex === 'string' ? r.path_regex : '', priority: numStr(r?.priority), methods: strs(r ?? {}, 'methods'), headers: listToMatchRows(r?.headers), query: listToMatchRows(r?.query) });

/** The route fields the matching tab owns (undefined removes a field). */
export function matchFields(f: MatchForm): Item {
  const p = optNum(f.priority);
  return { path_exact: f.path_exact ? true : undefined, path_regex: f.path_regex.trim() || undefined, priority: p === undefined || p === 0 ? undefined : p, methods: f.methods.length ? [...f.methods] : undefined, headers: matchRowsToList(f.headers), query: matchRowsToList(f.query) };
}

export function validateMatch(f: MatchForm): Record<string, string> {
  const e: Record<string, string> = {};
  if (f.priority.trim() !== '' && !isInt(f.priority, -2147483648, 2147483647)) e.priority = 'A whole number (higher wins).';
  const x = f.path_regex.trim();
  if (x && f.path_exact) e.path_regex = 'Not together with an exact path.';
  else if (new TextEncoder().encode(x).length > 1024) e.path_regex = 'At most 1,024 bytes.';
  if (f.methods.length > 9) e.methods = 'At most 9 methods.';
  if (f.headers.filter((r) => r.name.trim() !== '').length > 8) e.headers = 'At most 8 header conditions.';
  const seen = new Set<string>();
  f.headers.forEach((r, i) => {
    const n = r.name.trim();
    if (n === '' && r.value === '') return;
    if (!TOKEN.test(n)) e[`h.${i}`] = 'Not an HTTP header name.';
    else if (UNMATCHABLE.includes(n.toLowerCase())) e[`h.${i}`] = `'${n}' cannot be matched; use hosts or the protocol.`;
    else if (seen.has(n)) e[`h.${i}`] = `'${n}' is listed twice.`;
    else if (r.regex) {
      const n = new TextEncoder().encode(r.value).length;
      if (n < 1 || n > 1024) e[`h.${i}`] = 'The expression is 1 to 1,024 bytes.';
    } else if (r.value.length < 1 || r.value.length > 256 || /[^\x20-\x7e]/.test(r.value)) e[`h.${i}`] = 'The value is 1 to 256 printable ASCII characters.';
    seen.add(n);
  });
  if (f.query.filter((r) => r.name.trim() !== '').length > 8) e.query = 'At most 8 query conditions.';
  const params = new Set<string>();
  f.query.forEach((r, i) => {
    const n = r.name.trim();
    if (n === '' && r.value === '') return;
    if (n === '') e[`q.${i}`] = 'A parameter name.';
    else if (params.has(n)) e[`q.${i}`] = `'${n}' is listed twice.`;
    else if (new TextEncoder().encode(n).length > 128) e[`q.${i}`] = 'The name is at most 128 bytes.';
    else if (new TextEncoder().encode(r.value).length > 256) e[`q.${i}`] = 'The value is at most 256 bytes.';
    params.add(n);
  });
  return e;
}

// ---- middlewares -----------------------------------------------------------------------------

export interface MiddlewareForm {
  ips: string;
  /** Refused addresses (`ip_denylist`). */
  deny: string;
  /** Which websites' scripts may read the answers (`cors`); lists one per line. */
  cors_on: boolean;
  cors_origins: string;
  cors_methods: string;
  cors_headers: string;
  cors_expose: string;
  cors_credentials: boolean;
  cors_max_age: string;
  rl_on: boolean;
  rl_average: string;
  rl_burst: string;
  rl_period: string;
  /** What one bucket belongs to: the client address, or on API routes the consumer, key or token subject. */
  rl_key: 'ip' | 'consumer' | 'api_key' | 'subject';
  redirect_on: boolean;
  redirect_to: string;
  /** 301, 302, 307 or 308. */
  redirect_status: RedirectStatus;
  /** What becomes of the path: kept, always `redirect_path`, or that instead of the route's prefix or of what `redirect_regex` finds. */
  redirect_path_kind: '' | 'replace' | 'replace_prefix' | 'replace_regex';
  redirect_path: string;
  redirect_regex: string;
  users: UserRow[];
  /** Only clients with a certificate of these authorities (`client_certificate`). */
  cc_on: boolean;
  cc_ca: string;
  /** Names or `sha256:` fingerprints, one per line (a name may hold a comma); empty: every one. */
  cc_allow: string;
  cc_deny: string;
  cc_crl: string;
  cc_name: string;
  cc_print: string;
  /** An external sign-in service asked about every request (`forward_auth`). */
  fa_on: boolean;
  fa_upstream: string;
  fa_path: string;
  /** Headers of its answer set on the request; one per line. */
  fa_headers: string;
  /** Milliseconds; empty: 5000. */
  fa_timeout: string;
  /** Questions at once; empty: 256. */
  fa_max: string;
  request_headers: Row[];
  response_headers: Row[];
  compress: boolean;
  cache_on: boolean;
  cache_preset: '' | 'wordpress' | 'woocommerce';
  c_default: string;
  c_max: string;
  c_swr: string;
  c_sie: string;
  c_cookies: string;
  c_paths: string;
  c_query: string;
  /** Query parameter names left out of the cache key; a trailing * is a prefix. */
  c_ignore: string;
  /** Separate cached copies for mobile and desktop visitors. */
  c_device: boolean;
  /** Also cache logged-in visitors' pages, per visitor, in memory only. */
  c_private: boolean;
  /** Longest lifetime of a private page in seconds; empty: 600. */
  c_private_ttl: string;
  /** Purges by URL or tag from the application mark pages stale (the effective value; a preset turns it on). */
  c_soft: boolean;
  /** The gateway fetches pages itself to fill the cache (a preset warms / and the WordPress sitemap). */
  c_warm: boolean;
  c_warm_paths: string;
  c_warm_sitemap: string;
  /** Country filter (`countries`): `allow` lists the only countries let in, `deny` blocks the listed ones. */
  co_on: boolean;
  co_mode: 'allow' | 'deny';
  /** Allowed countries (mode allow); one code per line. */
  co_allow: string;
  /** Blocked countries (always blocked in mode allow too); one code per line. */
  co_deny: string;
  /** What to do with an address without a country: '' is the gateway's default (blocked when `allow` is set). */
  co_unknown: '' | 'allow' | 'deny';
  /** Network filter (`asn`), as the country filter; AS numbers, one per line. */
  as_on: boolean;
  as_mode: 'allow' | 'deny';
  as_allow: string;
  as_deny: string;
  as_unknown: '' | 'allow' | 'deny';
  guard_on: boolean;
  guard_preset: '' | 'wordpress';
  g_paths: string;
  g_failures: string;
  g_window: string;
  g_ban: string;
  /** The route's own error pages (`errors`). */
  ep: ErrorPagesForm;
  /** Browser cache policy (`browser_cache`): off, a preset, or custom (no preset). */
  bc_mode: 'off' | 'static' | 'wordpress' | 'custom';
  /** Lifetime of unversioned assets in seconds; empty: 2592000 (30 days). */
  bc_ttl: string;
  /** Security header profile (`security_headers`); `''`: the document's default. */
  sh_profile: SecurityProfile | '';
}

/** Default lifetime of unversioned assets (30 days) and the longest allowed (365 days). */
export const BROWSER_TTL = 2_592_000;
export const BROWSER_MAX_TTL = 31_536_000;

/** "30 days", "12 hours", "90 seconds": a lifetime in seconds for a hint. */
export function lifetimeText(seconds: number): string {
  const unit = (n: number, w: string) => `${n} ${w}${n === 1 ? '' : 's'}`;
  if (seconds === 0) return 'left alone';
  if (seconds % 86_400 === 0) return unit(seconds / 86_400, 'day');
  if (seconds % 3_600 === 0) return unit(seconds / 3_600, 'hour');
  if (seconds % 60 === 0) return unit(seconds / 60, 'minute');
  return unit(seconds, 'second');
}

export const REDIRECT_STATUSES = ['301', '302', '307', '308'] as const;
export type RedirectStatus = (typeof REDIRECT_STATUSES)[number];

/** The status a redirect answers with: `status` when set, else 301 or 302 from `permanent`. */
export function redirectStatus(rd: Item | null): RedirectStatus {
  const s = String(rd?.status ?? '');
  if ((REDIRECT_STATUSES as readonly string[]).includes(s)) return s as RedirectStatus;
  return rd?.permanent === true ? '301' : '302';
}

function redirectPath(f: MiddlewareForm): Item | undefined {
  const v = f.redirect_path.trim();
  if (f.redirect_path_kind === '') return undefined;
  if (f.redirect_path_kind === 'replace_regex') return { type: 'replace_regex', regex: f.redirect_regex.trim(), with: v };
  return f.redirect_path_kind === 'replace' ? { type: 'replace', path: v } : { type: 'replace_prefix', with: v };
}

/** 301 and 302 keep the older `permanent` form; 307 and 308 need `status`. */
function redirectFields(s: RedirectStatus): Item {
  return {
    permanent: s === '301' || s === '308' ? true : undefined,
    status: s === '307' || s === '308' ? Number(s) : undefined,
  };
}

export function middlewareToForm(m: Item | null): MiddlewareForm {
  const rl = obj(m?.rate_limit);
  const rd = obj(m?.redirect);
  const rdPath = obj(rd?.path);
  const c = obj(m?.cache);
  const g = obj(m?.login_guard);
  const fa = obj(m?.forward_auth);
  const cc = obj(m?.client_certificate);
  const co = obj(m?.countries);
  const as = obj(m?.asn);
  const asUnknown = str(as ?? {}, 'unknown');
  const cors = obj(m?.cors);
  const unknown = str(co ?? {}, 'unknown');
  const preset = str(c ?? {}, 'preset');
  const gp = str(g ?? {}, 'preset');
  const bc = obj(m?.browser_cache);
  const bcPreset = str(bc ?? {}, 'preset');
  return {
    ips: strs(m ?? {}, 'ip_allowlist').join('\n'),
    deny: strs(m ?? {}, 'ip_denylist').join('\n'),
    cors_on: cors !== null,
    cors_origins: strs(cors ?? {}, 'allow_origins').join('\n'),
    // Absent is the gateway's default; an empty list is one of its own.
    cors_methods: (Array.isArray(cors?.allow_methods) ? strs(cors, 'allow_methods') : ['GET', 'HEAD', 'POST']).join('\n'),
    cors_headers: strs(cors ?? {}, 'allow_headers').join('\n'),
    cors_expose: strs(cors ?? {}, 'expose_headers').join('\n'),
    cors_credentials: cors?.allow_credentials === true,
    cors_max_age: numStr(cors?.max_age_seconds),
    rl_on: rl !== null,
    rl_average: numStr(rl?.average),
    rl_burst: numStr(rl?.burst),
    rl_period: numStr(rl?.period_seconds),
    rl_key: rl?.key === 'consumer' || rl?.key === 'api_key' || rl?.key === 'subject' ? rl.key : 'ip',
    redirect_on: rd !== null,
    redirect_to: str(rd ?? {}, 'to'),
    redirect_status: redirectStatus(rd),
    redirect_path_kind: rdPath === null ? '' : rdPath.type === 'replace' || rdPath.type === 'replace_regex' ? rdPath.type : 'replace_prefix',
    redirect_path: str(rdPath ?? {}, 'path') || str(rdPath ?? {}, 'with'),
    redirect_regex: str(rdPath ?? {}, 'regex'),
    users: Array.isArray(m?.basic_auth) ? m.basic_auth.filter(isObject).map((u) => ({ username: str(u, 'username'), hash: str(u, 'hash'), password: '' })) : [],
    cc_on: cc !== null,
    cc_ca: str(cc ?? {}, 'ca'),
    cc_allow: strs(cc ?? {}, 'allow').join('\n'),
    cc_deny: strs(cc ?? {}, 'deny').join('\n'),
    cc_crl: str(cc ?? {}, 'crl'),
    cc_name: str(cc ?? {}, 'name_header'),
    cc_print: str(cc ?? {}, 'fingerprint_header'),
    fa_on: fa !== null,
    fa_upstream: str(fa ?? {}, 'upstream'),
    fa_path: str(fa ?? {}, 'path'),
    fa_headers: strs(fa ?? {}, 'response_headers').join('\n'),
    fa_timeout: numStr(fa?.timeout_ms),
    fa_max: numStr(fa?.max_in_flight),
    request_headers: headersToRows(m?.request_headers),
    response_headers: headersToRows(m?.response_headers),
    compress: m?.compress === true,
    cache_on: c !== null,
    cache_preset: preset === 'wordpress' || preset === 'woocommerce' ? preset : '',
    c_default: numStr(c?.default_ttl_seconds),
    c_max: numStr(c?.max_ttl_seconds),
    c_swr: numStr(c?.stale_while_revalidate_seconds),
    c_sie: numStr(c?.stale_if_error_seconds),
    c_cookies: strs(c ?? {}, 'bypass_cookies').join('\n'),
    c_paths: strs(c ?? {}, 'bypass_paths').join('\n'),
    c_query: strs(c ?? {}, 'bypass_query').join('\n'),
    c_ignore: strs(c ?? {}, 'ignore_query').join('\n'),
    c_device: c?.vary_device === true,
    c_private: c?.private === true,
    c_private_ttl: numStr(c?.private_max_ttl_seconds),
    c_soft: typeof c?.soft_purge === 'boolean' ? c.soft_purge : preset === 'wordpress' || preset === 'woocommerce',
    c_warm: c === null ? false : isObject(c.warm) ? strs(c.warm, 'paths').length > 0 || str(c.warm, 'sitemap') !== '' : preset === 'wordpress' || preset === 'woocommerce',
    c_warm_paths: strs(obj(c?.warm) ?? {}, 'paths').join('\n'),
    c_warm_sitemap: str(obj(c?.warm) ?? {}, 'sitemap'),
    co_on: co !== null,
    co_mode: strs(co ?? {}, 'allow').length > 0 ? 'allow' : 'deny',
    co_allow: strs(co ?? {}, 'allow').join('\n'),
    co_deny: strs(co ?? {}, 'deny').join('\n'),
    co_unknown: unknown === 'allow' || unknown === 'deny' ? unknown : '',
    as_on: as !== null,
    as_mode: asnText(as?.allow) !== '' ? 'allow' : 'deny',
    as_allow: asnText(as?.allow),
    as_deny: asnText(as?.deny),
    as_unknown: asUnknown === 'allow' || asUnknown === 'deny' ? asUnknown : '',
    guard_on: g !== null,
    guard_preset: gp === 'wordpress' ? 'wordpress' : '',
    g_paths: strs(g ?? {}, 'paths').join('\n'),
    g_failures: numStr(g?.max_failures),
    g_window: numStr(g?.window_seconds),
    g_ban: numStr(g?.ban_seconds),
    ep: errorPagesToForm(obj(m?.errors)),
    bc_mode: bc === null ? 'off' : bcPreset === 'static' || bcPreset === 'wordpress' ? bcPreset : 'custom',
    bc_ttl: numStr(bc?.ttl_seconds),
    sh_profile: securityProfileOf(m?.security_headers),
  };
}

/** One entry per line, commas kept: a certificate's name may hold one. */
function lines(text: string): string[] {
  return text.split('\n').map((l) => l.trim()).filter((l) => l !== '');
}
function optLines(text: string): string[] | undefined {
  const l = lines(text);
  return l.length ? l : undefined;
}

/**
 * The route's `middlewares` object, or undefined when nothing is set. Every user row must
 * already have a `hash` (the caller turns new passwords into hashes first).
 */
export function formToMiddlewares(original: Item | null, f: MiddlewareForm): Item | undefined {
  const cOrig = obj(original?.cache);
  const cookies = optList(f.c_cookies);
  const warmOrig = obj(cOrig?.warm);
  const warmPaths = optList(f.c_warm_paths);
  const warmSitemap = f.c_warm_sitemap.trim();
  let warm: Item | undefined;
  if (f.c_warm && (warmPaths || warmSitemap)) warm = merge(warmOrig, { paths: warmPaths, sitemap: warmSitemap || undefined });
  // A preset warms by default: off is an empty list (kept as it was, if it already was).
  else if (!f.c_warm && f.cache_preset) warm = warmOrig && !strs(warmOrig, 'paths').length && !str(warmOrig, 'sitemap') ? warmOrig : { paths: [] };
  const out = merge(original, {
    ip_allowlist: optList(f.ips),
    ip_denylist: optList(f.deny),
    cors: f.cors_on
      ? merge(obj(original?.cors), {
          allow_origins: splitList(f.cors_origins),
          allow_methods: splitList(f.cors_methods),
          allow_headers: optList(f.cors_headers),
          expose_headers: optList(f.cors_expose),
          allow_credentials: f.cors_credentials ? true : undefined,
          max_age_seconds: optNum(f.cors_max_age),
        })
      : undefined,
    rate_limit: f.rl_on ? merge(obj(original?.rate_limit), { average: optNum(f.rl_average), burst: optNum(f.rl_burst), period_seconds: optNum(f.rl_period), key: f.rl_key === 'ip' ? undefined : f.rl_key }) : undefined,
    redirect: f.redirect_on ? merge(obj(original?.redirect), { to: f.redirect_to.trim(), ...redirectFields(f.redirect_status), path: redirectPath(f) }) : undefined,
    basic_auth: f.users.length ? f.users.map((u) => ({ username: u.username.trim(), hash: u.hash })) : undefined,
    client_certificate: f.cc_on
      ? merge(obj(original?.client_certificate), { ca: f.cc_ca, allow: optLines(f.cc_allow), deny: optLines(f.cc_deny), crl: f.cc_crl.trim() === '' ? undefined : f.cc_crl, name_header: f.cc_name.trim() || undefined, fingerprint_header: f.cc_print.trim() || undefined })
      : undefined,
    forward_auth: f.fa_on
      ? merge(obj(original?.forward_auth), { upstream: f.fa_upstream.trim(), path: f.fa_path.trim(), response_headers: optList(f.fa_headers), timeout_ms: optNum(f.fa_timeout), max_in_flight: optNum(f.fa_max) })
      : undefined,
    request_headers: rowsToHeaders(f.request_headers),
    response_headers: rowsToHeaders(f.response_headers),
    compress: f.compress ? true : undefined,
    cache: f.cache_on
      ? merge(cOrig, {
          preset: f.cache_preset || undefined,
          default_ttl_seconds: optNum(f.c_default),
          max_ttl_seconds: optNum(f.c_max),
          stale_while_revalidate_seconds: optNum(f.c_swr),
          stale_if_error_seconds: optNum(f.c_sie),
          bypass_cookies: cookies ?? (Array.isArray(cOrig?.bypass_cookies) && cOrig.bypass_cookies.length === 0 ? [] : undefined),
          bypass_paths: optList(f.c_paths),
          bypass_query: optList(f.c_query),
          ignore_query: optList(f.c_ignore),
          vary_device: f.c_device ? true : undefined,
          private: f.c_private ? true : undefined,
          private_max_ttl_seconds: f.c_private ? optNum(f.c_private_ttl) : undefined,
          // Only what differs from the default (on with a preset, off without).
          soft_purge: f.c_soft !== (f.cache_preset !== '') ? f.c_soft : undefined,
          warm,
        })
      : undefined,
    countries: f.co_on ? merge(obj(original?.countries), { allow: f.co_mode === 'allow' ? optList(f.co_allow) : undefined, deny: optList(f.co_deny), unknown: f.co_unknown || undefined }) : undefined,
    asn: f.as_on ? merge(obj(original?.asn), { allow: f.as_mode === 'allow' ? optAsns(f.as_allow) : undefined, deny: optAsns(f.as_deny), unknown: f.as_unknown || undefined }) : undefined,
    login_guard: f.guard_on ? merge(obj(original?.login_guard), { preset: f.guard_preset || undefined, paths: optList(f.g_paths), max_failures: optNum(f.g_failures), window_seconds: optNum(f.g_window), ban_seconds: optNum(f.g_ban) }) : undefined,
    errors: formToErrorPages(obj(original?.errors), f.ep),
    // Fields the panel does not edit (classes, paths, mode...) stay as they were.
    browser_cache: f.bc_mode === 'off' ? undefined : merge(obj(original?.browser_cache), { preset: f.bc_mode === 'custom' ? undefined : f.bc_mode, ttl_seconds: optNum(f.bc_ttl) }),
    security_headers: toSecurityHeaders(original?.security_headers, f.sh_profile),
  });
  return Object.keys(out).length ? out : undefined;
}

/**
 * Why a warm-up path would be refused, or null. The same rules as the
 * gateway's `warm_path_ok`: absolute, at most 2048 visible ASCII characters,
 * no `#`, and in the path (before any `?`) no `//`, backslash, encoded `/`,
 * `\` or NUL (any case), and no `.` or `..` segment (also encoded).
 */
export function warmPathProblem(p: string): string | null {
  if (!p.startsWith('/')) return 'must start with "/"';
  if (p.length > 2048) return 'is longer than 2048 characters';
  if (!/^[\x21-\x7e]+$/.test(p)) return 'has a space, control or non-ASCII character';
  if (p.includes('#')) return 'has a "#"';
  const path = p.split('?')[0] ?? '';
  if (path.includes('//')) return 'has "//"';
  if (path.includes('\\')) return 'has a backslash';
  const lower = path.toLowerCase();
  if (['%2f', '%5c', '%00'].some((e) => lower.includes(e))) return 'has an encoded "/", backslash or NUL';
  if (lower.split('/').some((s) => ['.', '..', '%2e', '%2e%2e', '.%2e', '%2e.'].includes(s))) return 'has a "." or ".." segment';
  return null;
}

/** Headers `forward_auth` cannot take from an answer (crates/config `forward_auth.rs`), `_` read as `-`. */
const NOT_IDENTITY = [
  'cookie', 'set-cookie', 'proxy-authorization', 'proxy-authenticate', 'expect', 'content-type', 'x-real-ip', 'forwarded',
  'x-forwarded-for', 'x-forwarded-proto', 'x-forwarded-host', 'x-forwarded-port', 'x-forwarded-server',
];

/** Known sign-in services: what to ask and which headers they answer with. */
export const FORWARD_AUTH_PRESETS = [
  { id: 'authelia', label: 'Authelia', path: '/api/authz/forward-auth', headers: ['Remote-User', 'Remote-Groups', 'Remote-Name', 'Remote-Email'] },
  { id: 'authentik', label: 'Authentik', path: '/outpost.goauthentik.io/auth/traefik', headers: ['X-authentik-username', 'X-authentik-groups', 'X-authentik-email', 'X-authentik-name', 'X-authentik-uid'] },
] as const;

/** The gateway's rules for `forward_auth`; `upstreams` are the ones of the route's tenant. */
export function validateForwardAuth(f: MiddlewareForm, c: { upstreams: readonly { id: string; tenant: string }[]; tenant: string; apiAuth: boolean }): Record<string, string> {
  const e: Record<string, string> = {};
  if (!f.fa_on) return e;
  const up = c.upstreams.find((u) => u.id === f.fa_upstream.trim());
  if (f.fa_upstream.trim() === '') e.fa_upstream = 'Choose the upstream the sign-in service runs on.';
  else if (!up) e.fa_upstream = `There is no upstream '${f.fa_upstream.trim()}'.`;
  else if (up.tenant !== c.tenant.trim()) e.fa_upstream = `Upstream '${up.id}' belongs to tenant ${up.tenant}; this route is tenant ${c.tenant.trim() || '(none)'}.`;
  const path = f.fa_path.trim();
  if (!/^\/[\x21-\x7e]*$/.test(path) || path.length > 1024 || /[#\\]/.test(path)) e.fa_path = "Starts with '/', without spaces, '#' or a backslash.";
  const names = splitList(f.fa_headers);
  const folded = names.map((n) => n.toLowerCase().replaceAll('_', '-'));
  const bad = names.find((n, i) => !TOKEN.test(n) || n.length > 64 || RESERVED_HEADERS.includes(folded[i] ?? '') || NOT_IDENTITY.includes(folded[i] ?? '') || (folded[i] ?? '').startsWith('x-ployrix-'));
  if (names.length > 32) e.fa_headers = 'At most 32 headers.';
  else if (bad !== undefined) e.fa_headers = TOKEN.test(bad) && bad.length <= 64 ? `'${bad}' cannot be taken from the answer.` : `'${bad.slice(0, 80)}' is not an HTTP header name.`;
  else if (new Set(folded).size !== folded.length) e.fa_headers = 'A header is listed twice.';
  if (f.fa_timeout.trim() !== '' && !isInt(f.fa_timeout, 100, 30_000)) e.fa_timeout = '100 to 30000 milliseconds.';
  if (f.fa_max.trim() !== '' && !isInt(f.fa_max, 1, 4_096)) e.fa_max = '1 to 4096.';
  if (f.users.length || c.apiAuth) e.fa_on = `Forward auth and ${f.users.length ? 'basic authentication' : 'API authentication'} both authenticate the request; keep one.`;
  else if (f.cache_on) e.fa_on = 'A cached response would be served to every visitor. Turn caching off for this route.';
  return e;
}

/** The gateway's rules for `client_certificate`; whether the authority loads is checked by the server. */
function validateClientCertificate(f: MiddlewareForm): Record<string, string> {
  const e: Record<string, string> = {};
  if (f.cc_ca.length > 64 * 1024) e.cc_ca = 'At most 64 KiB.';
  else if (f.cc_ca.includes('PRIVATE KEY-----')) e.cc_ca = "This holds a private key. Paste only the authority's certificate.";
  else if (!f.cc_ca.includes('-----BEGIN CERTIFICATE-----')) e.cc_ca = "Paste the authority's certificate (PEM).";
  if (f.cc_crl.trim() !== '') {
    if (f.cc_crl.length > 256 * 1024) e.cc_crl = 'At most 256 KiB.';
    else if (f.cc_crl.includes('PRIVATE KEY-----')) e.cc_crl = 'This holds a private key. Paste only the revocation list.';
    else if (!f.cc_crl.includes('-----BEGIN X509 CRL-----')) e.cc_crl = 'Paste the revocation list as PEM (BEGIN X509 CRL).';
  }
  for (const key of ['cc_allow', 'cc_deny'] as const) {
    const list = lines(f[key]);
    const bad = list.find((a) => (a.startsWith('sha256:') ? !/^sha256:[0-9a-fA-F]{64}$/.test(a) : new TextEncoder().encode(a).length > 512));
    if (list.length > 256) e[key] = 'At most 256 entries.';
    else if (bad !== undefined) e[key] = bad.startsWith('sha256:') ? 'A fingerprint is sha256: and 64 hex digits, without colons between them.' : 'A name has at most 512 bytes.';
  }
  const names = [f.cc_name.trim(), f.cc_print.trim()];
  const folded = names.map((n) => n.toLowerCase().replaceAll('_', '-'));
  (['cc_name', 'cc_print'] as const).forEach((key, i) => {
    const [n = '', low = ''] = [names[i], folded[i]];
    if (n === '') return;
    if (!TOKEN.test(n) || n.length > 64) e[key] = 'Not an HTTP header name.';
    else if (low === 'authorization' || RESERVED_HEADERS.includes(low) || NOT_IDENTITY.includes(low) || low.startsWith('x-ployrix-')) e[key] = `'${n}' cannot carry it.`;
  });
  if (folded[0] !== '' && folded[0] === folded[1]) e.cc_print = 'The same header twice.';
  return e;
}

/** Why the gateway would refuse an entry of `cors.allow_origins`, or null (crates/config `cors.rs`). */
export function corsOriginProblem(origin: string): string | null {
  if (origin === '*') return null;
  if (origin === 'null') return "'null' is what any sandboxed page sends; name the real origins.";
  const shape = `'${origin.slice(0, 80)}' is not an origin such as https://app.example.com or https://*.example.com.`;
  const m = /^([a-z][a-z0-9+.-]*):\/\/(\[[0-9a-f:.]+\]|[a-z0-9*._-]+)(?::(\d{1,5}))?$/.exec(origin.toLowerCase());
  const [, scheme = '', host = '', port] = m ?? [];
  if (!m || origin.length > 300) return shape;
  const web = scheme === 'http' || scheme === 'https';
  if (port !== undefined && (Number(port) < 1 || Number(port) > 65_535 || port.startsWith('0'))) return shape;
  if ((scheme === 'https' && port === '443') || (scheme === 'http' && port === '80')) return `Browsers leave out the default port: drop ':${port}'.`;
  if (host.startsWith('[')) return web && ipProblem(host.slice(1, -1)) === null ? null : shape;
  const wild = host.startsWith('*.');
  const labels = (wild ? host.slice(2) : host).split('.');
  if (labels.some((l) => !/^[a-z0-9_-]{1,63}$/.test(l))) return shape;
  if (wild && (!web || labels.length < 2 || /^\d+$/.test(labels.at(-1) ?? ''))) return 'A wildcard needs http or https and a domain of at least two names (https://*.example.com).';
  return null;
}

/** The gateway's rules for `cors`. */
function validateCors(f: MiddlewareForm): Record<string, string> {
  const e: Record<string, string> = {};
  const twice = (l: string[]) => new Set(l.map((x) => x.toLowerCase())).size !== l.length;
  const origins = splitList(f.cors_origins);
  const bad = origins.map(corsOriginProblem).find(Boolean);
  if (origins.length === 0) e.cors_origins = 'List the websites that may read this route, or * for any.';
  else if (origins.length > 64) e.cors_origins = 'At most 64 origins.';
  else if (bad) e.cors_origins = bad;
  else if (origins.includes('*') && origins.length > 1) e.cors_origins = "'*' allows every website; list it alone.";
  else if (origins.includes('*') && f.cors_credentials) e.cors_origins = "'*' cannot be used with cookies: every website could act as the signed-in visitor. Name the origins.";
  else if (twice(origins)) e.cors_origins = 'An origin is listed twice.';
  const methods = splitList(f.cors_methods);
  const badMethod = methods.find((x) => x !== '*' && (!/^[A-Z]{1,32}$/.test(x) || x === 'CONNECT' || x === 'TRACE'));
  if (methods.length > 16) e.cors_methods = 'At most 16 methods.';
  else if (badMethod !== undefined) e.cors_methods = `'${badMethod.slice(0, 80)}' cannot be allowed; methods are in upper case, such as PUT.`;
  else if (twice(methods)) e.cors_methods = 'A method is listed twice.';
  const headers = splitList(f.cors_headers);
  const expose = splitList(f.cors_expose);
  for (const [key, list] of [['cors_headers', headers], ['cors_expose', expose]] as const) {
    const name = list.find((h) => h !== '*' && !TOKEN.test(h));
    if (list.length > 64) e[key] = 'At most 64 headers.';
    else if (name !== undefined) e[key] = `'${name.slice(0, 80)}' is not an HTTP header name.`;
    else if (twice(list)) e[key] = 'A header is listed twice.';
  }
  if (f.cors_credentials) {
    for (const [key, list] of [['cors_methods', methods], ['cors_headers', headers], ['cors_expose', expose]] as const) if (list.includes('*')) e[key] = "Browsers do not read '*' as any when cookies are allowed; name them.";
  }
  if (f.cors_max_age.trim() !== '' && !isInt(f.cors_max_age, 0, 86_400)) e.cors_max_age = '0 to 86400 seconds (a day).';
  const own = f.response_headers.find((r) => ruledHeader(r.name).startsWith('access-control-'));
  if (own) e.cors_on = `The response header ${own.name.trim()} is written by this policy; remove it from the list of response headers.`;
  return e;
}

export function validateMiddleware(f: MiddlewareForm): Record<string, string> {
  const e: Record<string, string> = {};
  for (const [key, text] of [['ips', f.ips], ['deny', f.deny]] as const) {
    const ips = splitList(text);
    const bad = ips.map(ipProblem).find(Boolean);
    if (ips.length > 256) e[key] = 'At most 256 entries.';
    else if (bad) e[key] = bad;
  }
  if (f.cors_on) Object.assign(e, validateCors(f));
  if (f.cc_on) Object.assign(e, validateClientCertificate(f));
  if (f.rl_on) {
    if (!isInt(f.rl_average, 1, 1_000_000)) e.rl_average = 'Required: 1 to 1000000.';
    if (!isInt(f.rl_burst, 1, 1_000_000)) e.rl_burst = 'Required: 1 to 1000000.';
    if (f.rl_period.trim() !== '' && !isInt(f.rl_period, 1, 3600)) e.rl_period = '1 to 3600 seconds.';
  }
  if (f.redirect_on) {
    const p = redirectOriginProblem(f.redirect_to.trim());
    if (p) e.redirect_to = p;
    if (f.redirect_path_kind === 'replace_regex') {
      const bytes = (v: string) => new TextEncoder().encode(v.trim()).length;
      if (f.redirect_regex.trim() === '') e.redirect_regex = 'Required.';
      else if (bytes(f.redirect_regex) > 1024) e.redirect_regex = 'At most 1,024 bytes.';
      if (/[?#%;\\\s]/.test(f.redirect_path.trim())) e.redirect_path = 'No spaces and none of ? # % ; \\.';
      else if (bytes(f.redirect_path) > 1024) e.redirect_path = 'At most 1,024 bytes.';
    } else if (f.redirect_path_kind !== '') {
      const v = f.redirect_path.trim();
      const why = pathPrefixProblem(v.length > 1 && v.endsWith('/') ? v.slice(0, -1) : v);
      if (why) e.redirect_path = why;
    }
  }
  if (f.users.length > 64) e.users = 'At most 64 users.';
  const names = new Set<string>();
  f.users.forEach((u, i) => {
    const n = u.username.trim();
    if (!n || n.length > 64 || /[^\x21-\x7e]|:/.test(n)) e[`user.${i}`] = 'Username: 1 to 64 printable characters without a colon.';
    else if (names.has(n)) e[`user.${i}`] = `'${n}' is listed twice.`;
    else if (u.password !== '') {
      if ([...u.password].length < 8 || new TextEncoder().encode(u.password).length > 72 || [...u.password].some((c) => c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127)) e[`user.${i}`] = 'A password needs 8 to 72 bytes and no control characters.';
    } else if (!u.hash) e[`user.${i}`] = 'Set a password.';
    names.add(n);
  });
  for (const [key, rows, label] of [['req', f.request_headers, 'request'], ['res', f.response_headers, 'response']] as const) {
    if (rows.filter((r) => r.name.trim()).length > 32) e[key] = `At most 32 ${label} headers.`;
    const seen = new Set<string>();
    rows.forEach((r, i) => {
      const n = r.name.trim();
      if (n === '' && r.value === '') return;
      const lower = n.toLowerCase();
      const of = ruledHeader(n);
      const host = key === 'req' && lower === 'host';
      if (!TOKEN.test(of)) e[`${key}.${i}`] = 'Not an HTTP header name.';
      else if (host && originProblem(`http://${r.value}`)) e[`${key}.${i}`] = 'Host is a host name or address, with a port if it needs one: app.internal:8080.';
      else if (of !== lower && r.value === '') e[`${key}.${i}`] = 'An added header needs a value.';
      else if (RESERVED_HEADERS.includes(of) && !host && !(key === 'req' && of === 'x-forwarded-prefix')) e[`${key}.${i}`] = `'${n}' cannot be set by a middleware.`;
      else if (seen.has(lower)) e[`${key}.${i}`] = `'${n}' is listed twice (names ignore case).`;
      else if (r.value.length > 1024 || [...r.value].some((c) => c !== '\t' && (c.charCodeAt(0) < 32 || c.charCodeAt(0) > 126))) e[`${key}.${i}`] = 'The value is at most 1024 printable ASCII characters.';
      seen.add(lower);
    });
  }
  if (f.cache_on) {
    const max = f.c_max.trim() === '' ? 86400 : Number(f.c_max);
    if (f.c_max.trim() !== '' && !isInt(f.c_max, 1, 31_536_000)) e.c_max = '1 to 31536000 seconds.';
    if (f.c_default.trim() !== '' && !isInt(f.c_default, 0, 31_536_000)) e.c_default = 'A whole number of seconds.';
    else if (f.c_default.trim() !== '' && !e.c_max && Number(f.c_default) > max) e.c_default = 'More than the maximum freshness.';
    for (const [k, v] of [['c_swr', f.c_swr], ['c_sie', f.c_sie]] as const) if (v.trim() !== '' && !isInt(v, 0, 604_800)) e[k] = '0 to 604800 seconds (a week).';
    for (const [k, v] of [['c_cookies', f.c_cookies], ['c_query', f.c_query]] as const) {
      const l = splitList(v);
      if (l.length > 64) e[k] = 'At most 64 entries.';
      else if (l.some((n) => n.length > 128 || /[;=,]/.test(n))) e[k] = "Names without ';', '=' or ','.";
    }
    const ignored = splitList(f.c_ignore);
    if (ignored.length > 64) e.c_ignore = 'At most 64 entries.';
    else if (ignored.some((n) => !ignoredNameOk(n))) e.c_ignore = "Names of 1 to 64 characters without spaces, '&' or '=', optionally ending in * (a prefix).";
    if (f.c_private && f.c_private_ttl.trim() !== '' && !isInt(f.c_private_ttl, 1, 3_600)) e.c_private_ttl = '1 to 3600 seconds.';
    if (f.c_warm) {
      const paths = splitList(f.c_warm_paths);
      const sitemap = f.c_warm_sitemap.trim();
      const badPath = paths.find((p) => warmPathProblem(p) !== null);
      if (paths.length > 64) e.c_warm_paths = 'At most 64 paths.';
      else if (badPath !== undefined) e.c_warm_paths = `"${badPath.slice(0, 80)}" ${warmPathProblem(badPath)}.`;
      const smProblem = sitemap === '' ? null : warmPathProblem(sitemap);
      if (smProblem) e.c_warm_sitemap = `The sitemap path ${smProblem}, such as /wp-sitemap.xml.`;
      if (paths.length === 0 && sitemap === '' && f.cache_preset === '') e.c_warm_paths = 'List a path or a sitemap, or choose a preset.';
    }
    const paths = splitList(f.c_paths);
    if (paths.length > 64) e.c_paths = 'At most 64 entries.';
    else {
      const bad = paths.map((p) => pathPrefixProblem(p)).find(Boolean);
      if (bad) e.c_paths = bad;
    }
  }
  if (f.co_on) {
    const allow = f.co_mode === 'allow' ? splitList(f.co_allow) : [];
    const deny = splitList(f.co_deny);
    if (f.co_mode === 'allow' ? allow.length === 0 : deny.length === 0) e.co_on = f.co_mode === 'allow' ? 'Add the countries that may reach this route, or switch to blocking.' : 'Add the countries to block.';
    for (const [k, l] of [['co_allow', allow], ['co_deny', deny]] as const) {
      if (l.length > MAX_COUNTRIES) e[k] = `At most ${MAX_COUNTRIES} countries.`;
      else if (l.some((c) => countryProblem(c) !== null)) e[k] = 'Fix the marked codes.';
    }
    const both = deny.find((c) => allow.includes(c));
    if (both !== undefined && !e.co_deny) e.co_deny = `${both} is in both lists.`;
  }
  if (f.as_on) {
    const allow = f.as_mode === 'allow' ? asnsOf(f.as_allow) : [];
    const deny = asnsOf(f.as_deny);
    if (f.as_mode === 'allow' ? allow.length === 0 : deny.length === 0) e.as_on = f.as_mode === 'allow' ? 'Add the networks that may reach this route, or switch to blocking.' : 'Add the networks to block.';
    const [inAllow, inDeny] = [f.as_mode === 'allow' ? asnListProblem(f.as_allow) : undefined, asnListProblem(f.as_deny)];
    if (inAllow) e.as_allow = inAllow;
    const both = deny.find((n) => allow.includes(n));
    if (inDeny) e.as_deny = inDeny;
    else if (both !== undefined) e.as_deny = `AS${both} is in both lists.`;
  }
  if (f.guard_on) {
    const paths = splitList(f.g_paths);
    if (!f.guard_preset && paths.length === 0) e.guard = 'Choose a preset or list at least one path.';
    if (paths.length > 32) e.g_paths = 'At most 32 paths.';
    else if (paths.some((p) => !p.startsWith('/') || p.length > 1024 || p.includes('?'))) e.g_paths = "Paths start with '/', without a query.";
    if (f.g_failures.trim() !== '' && !isInt(f.g_failures, 1, 1000)) e.g_failures = '1 to 1000.';
    if (f.g_window.trim() !== '' && !isInt(f.g_window, 1, 86_400)) e.g_window = '1 to 86400 seconds.';
    if (f.g_ban.trim() !== '' && !isInt(f.g_ban, 1, 604_800)) e.g_ban = '1 to 604800 seconds.';
  }
  if (f.bc_mode !== 'off' && f.bc_ttl.trim() !== '' && !isInt(f.bc_ttl, 0, BROWSER_MAX_TTL)) e.bc_ttl = '0 to 31536000 seconds (365 days); 0 leaves unversioned assets alone.';
  Object.assign(e, validateErrorPages(f.ep));
  return e;
}

/** "IP allow list, rate limit, auth" for the route table. */
export function middlewareSummary(m: unknown): string {
  if (!isObject(m)) return '';
  const list = (v: unknown) => Array.isArray(v) && v.length > 0;
  const map = (v: unknown) => isObject(v) && Object.keys(v).length > 0;
  // [kind as in `middlewares.disabled`, label, set on this route]
  const kinds: [string, string, boolean][] = [
    ['ip_denylist', 'IP deny list', list(m.ip_denylist)],
    ['ip_allowlist', 'IP allow list', list(m.ip_allowlist)],
    ['rate_limit', 'rate limit', !!m.rate_limit],
    ['redirect', 'redirect', !!m.redirect],
    ['basic_auth', 'auth', list(m.basic_auth)],
    ['client_certificate', 'client certificate', isObject(m.client_certificate)],
    ['forward_auth', 'forward auth', isObject(m.forward_auth)],
    ['request_headers', 'request headers', map(m.request_headers)],
    ['response_headers', 'response headers', map(m.response_headers)],
    ['compress', 'compress', m.compress === true],
    ['cache', 'cache', !!m.cache],
    ['browser_cache', 'browser cache', !!m.browser_cache],
    ['security_headers', 'security headers', !!m.security_headers],
    ['countries', 'countries', !!m.countries],
    ['asn', 'networks', !!m.asn],
    ['login_guard', 'login guard', !!m.login_guard],
    ['errors', 'error pages', !!m.errors],
    ['cors', 'CORS', isObject(m.cors)],
    ['api_key', 'API key', isObject(m.api_key)],
    ['jwt', 'JWT', isObject(m.jwt)],
  ];
  const off = Array.isArray(m.disabled) ? m.disabled : [];
  return kinds
    .filter(([, , set]) => set)
    .map(([kind, label]) => (off.includes(kind) ? `${label} (off)` : label))
    .join(', ');
}
