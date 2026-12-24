// API Gateway (ADR G0011, docs/CONFIGURATION.md §11b): the shapes of
// `/api/v1/api-gateway/consumers`, form state for consumers, keys, JWT providers and the
// route middlewares `api_key` / `jwt`, the gateway's own rules for them, and how a refused
// change (403, 409, 422) is told to the user. A key's secret never passes through here.
import { ApiError, errorMessage } from './api';
import { isObject, merge, str, strs, type Doc, type Item } from './gwconfig';
import { RESERVED_HEADERS } from './middleware';
import { emptyQuotaForm, formToQuota, quotaToForm, validateQuota, WINDOWS, type Quota, type QuotaForm, type RateLimit, type RateLimitKey } from './apiquota';
import { idProblem, splitList } from './validation';

export type KeyState = 'active' | 'expired' | 'revoked';

/** A key as listed: id, prefix and state, never a digest or the secret. */
export interface ApiKeyInfo {
  id: string;
  prefix: string;
  scopes: string[];
  label: string | null;
  created_at: number | null;
  expires_at: number | null;
  state: KeyState;
  /** The key's own quota, counted besides its consumer's; null or absent when unset. */
  quota?: Quota | null;
}
export interface JwtSubject {
  provider: string;
  subject: string;
}
export interface ApiConsumer {
  id: string;
  name: string;
  tags: string[];
  enabled: boolean;
  api_keys: ApiKeyInfo[];
  jwt_subjects: JwtSubject[];
  quota?: Quota | null;
  rate_limit?: RateLimit | null;
  /** Not in the listing: filled in from the configuration document when it can be read. */
  tenant?: string | null;
}
export interface ConsumerList {
  /** The configuration version the list was read from: the `base` of the next change. */
  version: number | null;
  consumers: ApiConsumer[];
}
/** The answer of an issue or a rotation: the only place a key's secret ever appears. */
export interface IssuedKey {
  consumer: string;
  id: string;
  key: string;
  scopes: string[];
  expires_at?: number | null;
  replaces?: string;
  old_ends_at?: number | null;
  notice?: string;
  version?: number;
}
export interface NewConsumer {
  id: string;
  name: string;
  tenant?: string;
  tags: string[];
  enabled: boolean;
  quota?: Quota;
  rate_limit?: RateLimit;
}
/** `quota` and `rate_limit`: absent = unchanged, null = removed, an object = replaced. */
export interface ConsumerPatch {
  name?: string;
  tags?: string[];
  enabled?: boolean;
  jwt_subjects?: JwtSubject[];
  quota?: Quota | null;
  rate_limit?: RateLimit | null;
}
export interface IssueBody {
  scopes: string[];
  label?: string;
  expires_at?: number;
  quota?: Quota;
}
/** `PATCH .../keys/{key}`: absent = unchanged, null = removed. */
export interface KeyPatch {
  quota?: Quota | null;
  label?: string | null;
}

export const MAX_SCOPES = 32;
export const MAX_TAGS = 16;
export const MAX_KEYS = 16;
export const MAX_PROVIDERS = 16;
/** Longest rotation overlap the server accepts: 30 days. */
export const MAX_OVERLAP = 30 * 86_400;

// ---- rules ---------------------------------------------------------------------------------

const HEADER = /^[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,64}$/;
const NOT_CREDENTIAL = ['cookie', 'set-cookie', 'proxy-authorization'];
const hasControl = (s: string) => [...s].some((c) => c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127 || (c.charCodeAt(0) >= 0x80 && c.charCodeAt(0) <= 0x9f));

/** 1-128 characters without control characters (names, labels). */
export function textProblem(s: string, max = 128): string | null {
  if (s.length === 0 || s.length > max || hasControl(s)) return `1 to ${max} characters without control characters.`;
  return null;
}

/** A scope: 1-128 visible ASCII characters without spaces, `"` or `\`. */
export const isScope = (s: string) => s.length >= 1 && s.length <= 128 && /^[\x21-\x7e]+$/.test(s) && !/["\\]/.test(s);

/** Why a scope list is refused, or null. */
export function scopesProblem(list: readonly string[]): string | null {
  if (list.length > MAX_SCOPES) return `At most ${MAX_SCOPES} scopes.`;
  const bad = list.find((s) => !isScope(s));
  if (bad !== undefined) return `"${bad.slice(0, 40)}" is not a scope: 1 to 128 visible characters without spaces, quotes or backslashes.`;
  const twice = list.find((s, i) => list.indexOf(s) !== i);
  if (twice !== undefined) return `"${twice}" is listed twice.`;
  return null;
}

const isTag = (t: string) => /^[a-z0-9._-]{1,64}$/.test(t);
export function tagsProblem(list: readonly string[]): string | null {
  if (list.length > MAX_TAGS) return `At most ${MAX_TAGS} tags.`;
  const bad = list.find((t) => !isTag(t));
  if (bad !== undefined) return `"${bad.slice(0, 40)}": tags are 1 to 64 of a-z, 0-9, '.', '_' or '-'.`;
  return null;
}

/** A header that may carry an API key (`api_key.header`). */
export function keyHeaderProblem(h: string): string | null {
  const lower = h.toLowerCase();
  if (!HEADER.test(h)) return 'Not an HTTP header name.';
  if (RESERVED_HEADERS.includes(lower) || NOT_CREDENTIAL.includes(lower)) return `'${lower}' cannot carry an API key.`;
  return null;
}

/** The header the consumer id is sent upstream in. */
export function consumerHeaderProblem(h: string, keyHeader: string | null = null): string | null {
  const lower = h.toLowerCase();
  if (!HEADER.test(h)) return 'Not an HTTP header name.';
  if (RESERVED_HEADERS.includes(lower) || NOT_CREDENTIAL.includes(lower) || lower === 'authorization' || lower === 'x-api-key' || (keyHeader !== null && keyHeader.toLowerCase() === lower)) {
    return `'${lower}' cannot be the consumer header.`;
  }
  return null;
}

// ---- server answers ------------------------------------------------------------------------

/** One problem of a refused document: `routes[2].middlewares.cache` and what is wrong. */
export interface ConfigProblem {
  path: string;
  message: string;
}

/**
 * The problems in a validation message ("2 configuration errors; a.b: x; c: y", possibly after
 * "the configuration is not valid: "). A message without that shape is one problem without a path.
 */
export function configProblems(message: string): ConfigProblem[] {
  const at = message.search(/\d+ configuration errors?(;|$)/);
  if (at < 0) return message.trim() ? [{ path: '', message: message.trim() }] : [];
  const parts = message.slice(at).split('; ').slice(1);
  const out: ConfigProblem[] = [];
  for (const p of parts) {
    if (/^and \d+ more$/.test(p)) continue;
    const i = p.indexOf(': ');
    const path = i > 0 ? p.slice(0, i) : '';
    const last = out[out.length - 1];
    if (/^[A-Za-z0-9_.[\]-]+$/.test(path)) out.push({ path, message: p.slice(i + 2) });
    // A message with "; " in it ("… Authorization; choose one") continues the previous problem.
    else if (last) last.message += `; ${p}`;
    else out.push({ path: '', message: p });
  }
  return out;
}

export type Failure =
  /** Someone else changed the configuration: reload, then redo the change. */
  | { kind: 'conflict'; message: string }
  /** The account may not do this. */
  | { kind: 'denied'; message: string }
  /** The change is refused; `problems` name the fields. */
  | { kind: 'invalid'; message: string; problems: ConfigProblem[] }
  | { kind: 'error'; message: string };

/**
 * A 403 about a value nobody may set, an owner included: a file path in a protected place or
 * with `..` in it. `/api_gateway/oidc_clients/[web]/client_secret_file: … is a protected location`
 * is that field's problem, not a missing permission. Null: the account is what is refused.
 */
export function refusedValue(message: string): ConfigProblem | null {
  const m = /^(\/[^:]*): (.*(?:is a protected location|use an absolute path).*)$/s.exec(message);
  return m ? { path: m[1]!, message: m[2]! } : null;
}

/** What the user should be told when the account lacks a permission. */
export function deniedText(e: ApiError): string {
  if (/owner/i.test(e.message)) return `Only an owner can do this: ${e.message}.`;
  return `Your account cannot change the API Gateway: changing consumers and keys needs the configuration permission (owners, administrators and operators). ${e.message ? `The server said: ${e.message}.` : ''}`.trim();
}

export function failureOf(e: unknown): Failure {
  if (e instanceof ApiError) {
    if (e.status === 409 && /changed since you opened it/.test(e.message)) {
      return { kind: 'conflict', message: 'Someone else changed the configuration meanwhile. The list was reloaded; check it and try again.' };
    }
    // A taken id is also a 409, but it is the form's problem, not a stale page.
    if (e.status === 409 && /exists/.test(e.message)) return { kind: 'invalid', message: e.message, problems: [{ path: 'id', message: 'Another consumer already uses this id.' }] };
    if (e.status === 403) {
      const value = refusedValue(e.message);
      return value ? { kind: 'invalid', message: e.message, problems: [value] } : { kind: 'denied', message: deniedText(e) };
    }
    if (e.status === 422 || e.status === 400) return { kind: 'invalid', message: e.message, problems: configProblems(e.message) };
  }
  return { kind: 'error', message: errorMessage(e) };
}

/**
 * Field errors for a form from the server's problems: the last path segment
 * (`api_gateway.consumers[3].tags[0]` → `tags`) when the form has such a field.
 * Problems without a known field stay in `rest`.
 */
export function fieldErrors(problems: readonly ConfigProblem[], fields: readonly string[]): { errors: Record<string, string>; rest: ConfigProblem[] } {
  const errors: Record<string, string> = {};
  const rest: ConfigProblem[] = [];
  for (const p of problems) {
    const seg = p.path.replace(/\[\d+\]/g, '').split('.').pop() ?? '';
    if (fields.includes(seg) && !errors[seg]) errors[seg] = p.message;
    else rest.push(p);
  }
  return { errors, rest };
}

// ---- consumers -----------------------------------------------------------------------------

export interface ConsumerForm {
  id: string;
  name: string;
  tenant: string;
  tags: string;
  enabled: boolean;
}
export const emptyConsumer = (tenant = ''): ConsumerForm => ({ id: '', name: '', tenant, tags: '', enabled: true });

/** An id from a name: "Acme Corp" → "acme-corp". */
export function idFromName(name: string): string {
  return name
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^[-._]+|-+$/g, '')
    .slice(0, 64);
}

export function validateConsumer(f: ConsumerForm, taken: readonly string[], creating = true): Record<string, string> {
  const e: Record<string, string> = {};
  if (creating) {
    const id = idProblem(f.id);
    if (id) e.id = id;
    else if (taken.includes(f.id)) e.id = 'Another consumer already uses this id.';
    if (f.tenant.trim() !== '') {
      const t = idProblem(f.tenant.trim());
      if (t) e.tenant = t;
    }
  }
  const n = textProblem(f.name.trim());
  if (n) e.name = n;
  const t = tagsProblem(splitList(f.tags));
  if (t) e.tags = t;
  return e;
}

export function consumerBody(f: ConsumerForm): NewConsumer {
  const tenant = f.tenant.trim();
  return { id: f.id, name: f.name.trim(), ...(tenant ? { tenant } : {}), tags: splitList(f.tags), enabled: f.enabled };
}

/** Tenants of consumers from the configuration document (the listing leaves them out). */
export function consumerTenants(doc: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  const gw = isObject(doc) && isObject(doc.api_gateway) ? doc.api_gateway : null;
  if (gw && Array.isArray(gw.consumers)) for (const c of gw.consumers) if (isObject(c) && str(c, 'tenant')) out[str(c, 'id')] = str(c, 'tenant');
  return out;
}

export const KEY_STATE: Record<KeyState, { tone: 'ok' | 'warn' | 'neutral'; text: string }> = {
  active: { tone: 'ok', text: 'Active' },
  expired: { tone: 'neutral', text: 'Expired' },
  revoked: { tone: 'neutral', text: 'Revoked' },
};

/** "2 active · 1 revoked" for a consumer's keys. */
export function keyCounts(keys: readonly ApiKeyInfo[]): string {
  const n = (s: KeyState) => keys.filter((k) => k.state === s).length;
  const parts = (['active', 'expired', 'revoked'] as const).filter((s) => n(s) > 0).map((s) => `${n(s)} ${s}`);
  return parts.length ? parts.join(' · ') : 'No keys';
}

// ---- keys ----------------------------------------------------------------------------------

export type Expiry = 'never' | '30' | '90' | '365' | 'custom';
export interface KeyForm {
  label: string;
  scopes: string;
  expiry: Expiry;
  /** `YYYY-MM-DD` when `expiry` is custom; the key ends at the start of that day (local time). */
  date: string;
  /** The key's own quota (all windows empty: none). */
  quota?: QuotaForm;
}
export const emptyKey = (): KeyForm => ({ label: '', scopes: '', expiry: '90', date: '', quota: emptyQuotaForm() });

/** Quota errors under `quota_<window>` keys, for forms that hold more than a quota. */
export function quotaErrors(f: QuotaForm | undefined, prefix = 'quota_'): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [w, m] of Object.entries(f ? validateQuota(f) : {})) out[`${prefix}${w}`] = m;
  return out;
}

/** Unix seconds the key ends, or undefined for "until revoked"; NaN when the date is unreadable. */
export function expiresAt(f: KeyForm, now: number): number | undefined {
  if (f.expiry === 'never') return undefined;
  if (f.expiry === 'custom') {
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(f.date);
    if (!m) return NaN;
    return Math.floor(new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3])).getTime() / 1000);
  }
  return now + Number(f.expiry) * 86_400;
}

export function validateKey(f: KeyForm, now: number, keysSoFar = 0): Record<string, string> {
  const e: Record<string, string> = {};
  if (keysSoFar >= MAX_KEYS) e.form = `A consumer has at most ${MAX_KEYS} keys. Delete the consumer's old keys by revoking and recreating it, or use another consumer.`;
  if (f.label.trim() !== '') {
    const l = textProblem(f.label.trim());
    if (l) e.label = l;
  }
  const s = scopesProblem(splitList(f.scopes));
  if (s) e.scopes = s;
  const at = expiresAt(f, now);
  if (at !== undefined && (Number.isNaN(at) || at <= now)) e.date = 'Choose a day in the future.';
  return { ...e, ...quotaErrors(f.quota) };
}

export function keyBody(f: KeyForm, now: number): IssueBody {
  const at = expiresAt(f, now);
  const label = f.label.trim();
  const quota = f.quota ? formToQuota(f.quota) : null;
  return { scopes: splitList(f.scopes), ...(label ? { label } : {}), ...(at !== undefined ? { expires_at: at } : {}), ...(quota ? { quota } : {}) };
}

/** Rotation overlaps offered: how long the old key keeps working. */
export const OVERLAPS: { seconds: number; label: string }[] = [
  { seconds: 0, label: 'End it now' },
  { seconds: 3_600, label: '1 hour' },
  { seconds: 86_400, label: '1 day' },
  { seconds: 7 * 86_400, label: '7 days' },
  { seconds: 30 * 86_400, label: '30 days' },
];

// ---- JWT providers -------------------------------------------------------------------------

export const JWT_ALGORITHMS = ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'EdDSA'] as const;

export interface ProviderForm {
  id: string;
  tenant: string;
  issuer: string;
  audiences: string;
  /** Find the JWKS URL through the issuer's OpenID discovery document (no `jwks_url`). */
  discovery: boolean;
  jwks_url: string;
  algorithms: string[];
  allow_private_addresses: boolean;
  ca_bundle: string;
  leeway: string;
  refresh: string;
  min_refetch: string;
  max_stale: string;
  consumer_claim: string;
  scope_claim: string;
}

const numStr = (v: unknown) => (typeof v === 'number' ? String(v) : '');
const optNum = (s: string): number | undefined => (s.trim() === '' ? undefined : Number(s));
const isInt = (s: string, lo: number, hi: number) => /^\d+$/.test(s.trim()) && Number(s) >= lo && Number(s) <= hi;

export function providers(doc: unknown): Item[] {
  const gw = isObject(doc) && isObject(doc.api_gateway) ? doc.api_gateway : null;
  return gw && Array.isArray(gw.jwt_providers) ? gw.jwt_providers.filter(isObject) : [];
}

export function providerToForm(p: Item | null): ProviderForm {
  const algs = strs(p ?? {}, 'algorithms');
  return {
    id: str(p ?? {}, 'id'),
    tenant: str(p ?? {}, 'tenant'),
    issuer: str(p ?? {}, 'issuer'),
    audiences: strs(p ?? {}, 'audiences').join('\n'),
    // A new provider starts with discovery; an existing one without a JWKS URL uses it.
    discovery: p === null || str(p, 'jwks_url') === '',
    jwks_url: str(p ?? {}, 'jwks_url'),
    algorithms: algs.length ? algs : ['RS256'],
    allow_private_addresses: p?.allow_private_addresses === true,
    ca_bundle: str(p ?? {}, 'ca_bundle'),
    leeway: numStr(p?.leeway_seconds),
    refresh: numStr(p?.refresh_seconds),
    min_refetch: numStr(p?.min_refetch_seconds),
    max_stale: numStr(p?.max_stale_seconds),
    consumer_claim: str(p ?? {}, 'consumer_claim'),
    scope_claim: str(p ?? {}, 'scope_claim'),
  };
}

/** The provider entry; fields the form does not show are kept from `original`. */
export function formToProvider(original: Item | null, f: ProviderForm): Item {
  const algs = f.algorithms.length === 1 && f.algorithms[0] === 'RS256' && !original?.algorithms ? undefined : [...f.algorithms];
  return merge(original, {
    id: f.id.trim(),
    tenant: f.tenant.trim() || undefined,
    issuer: f.issuer.trim(),
    audiences: splitList(f.audiences),
    jwks_url: f.discovery ? undefined : f.jwks_url.trim(),
    algorithms: algs,
    allow_private_addresses: f.allow_private_addresses ? true : undefined,
    ca_bundle: f.ca_bundle.trim() || undefined,
    leeway_seconds: optNum(f.leeway),
    refresh_seconds: optNum(f.refresh),
    min_refetch_seconds: optNum(f.min_refetch),
    max_stale_seconds: optNum(f.max_stale),
    consumer_claim: f.consumer_claim.trim() || undefined,
    scope_claim: f.scope_claim.trim() || undefined,
  });
}

/** `https://` URL without credentials or fragment. */
export function jwksUrlProblem(u: string): string | null {
  if (u === '') return 'Required.';
  if (u.length > 2048) return 'At most 2048 characters.';
  let url: URL;
  try {
    url = new URL(u);
  } catch {
    return 'Not a URL.';
  }
  if (url.protocol !== 'https:') return 'Must start with https://.';
  if (url.username || url.password) return 'No user name or password in the URL.';
  if (u.includes('#')) return 'No fragment (#…).';
  return null;
}

export function validateProvider(f: ProviderForm, taken: readonly string[]): Record<string, string> {
  const e: Record<string, string> = {};
  const id = idProblem(f.id.trim());
  if (id) e.id = id;
  else if (taken.includes(f.id.trim())) e.id = 'Another provider already uses this id.';
  if (f.tenant.trim() !== '') {
    const t = idProblem(f.tenant.trim());
    if (t) e.tenant = t;
  }
  const iss = f.issuer.trim();
  if (iss.length === 0 || iss.length > 2048) e.issuer = 'Required: the exact `iss` of the tokens, up to 2048 characters.';
  else if (f.discovery) {
    const p = jwksUrlProblem(iss);
    if (p) e.issuer = `Discovery needs an https:// issuer: ${p}`;
    else if (iss.includes('?')) e.issuer = 'Discovery needs an issuer without a query (?…).';
  }
  const aud = splitList(f.audiences);
  if (aud.length === 0 || aud.length > 16) e.audiences = '1 to 16 audiences; a token must name one of them.';
  if (!f.discovery) {
    const url = jwksUrlProblem(f.jwks_url.trim());
    if (url) e.jwks_url = url;
  }
  if (f.algorithms.length === 0) e.algorithms = 'Allow at least one algorithm.';
  else if (f.algorithms.some((a) => !(JWT_ALGORITHMS as readonly string[]).includes(a))) e.algorithms = 'Only RS, PS, ES and EdDSA algorithms exist here.';
  if (f.ca_bundle.trim() !== '' && !f.ca_bundle.trim().startsWith('/')) e.ca_bundle = 'An absolute path to a PEM file on the gateway host.';
  if (f.leeway.trim() !== '' && !isInt(f.leeway, 0, 300)) e.leeway = '0 to 300 seconds.';
  if (f.refresh.trim() !== '' && !isInt(f.refresh, 60, 86_400)) e.refresh = '60 to 86400 seconds.';
  if (f.min_refetch.trim() !== '' && !isInt(f.min_refetch, 1, 3_600)) e.min_refetch = '1 to 3600 seconds.';
  if (f.max_stale.trim() !== '') {
    const refresh = f.refresh.trim() === '' ? 3_600 : Number(f.refresh);
    if (!isInt(f.max_stale, 60, 604_800)) e.max_stale = '60 to 604800 seconds.';
    else if (Number(f.max_stale) < refresh) e.max_stale = 'At least the refresh interval.';
  }
  for (const k of ['consumer_claim', 'scope_claim'] as const) if (f[k].trim() !== '' && textProblem(f[k].trim())) e[k] = 'A claim name of 1 to 128 characters.';
  return e;
}

/** The document with `api_gateway.jwt_providers` replaced (an empty list drops the field). */
export function withProviders(doc: Doc, list: Item[]): Doc {
  const gw = isObject(doc.api_gateway) ? { ...doc.api_gateway } : {};
  if (list.length) gw.jwt_providers = list;
  else delete gw.jwt_providers;
  return { ...doc, api_gateway: gw };
}

/** Routes whose `jwt` middleware names a provider (it cannot be removed while they do). */
export function routesUsingProvider(doc: unknown, id: string): string[] {
  const routes = isObject(doc) && Array.isArray(doc.routes) ? doc.routes.filter(isObject) : [];
  return routes.filter((r) => isObject(r.middlewares) && isObject(r.middlewares.jwt) && str(r.middlewares.jwt, 'provider') === id).map((r) => str(r, 'id'));
}

/** Only owners change providers (they make the gateway fetch from URLs and read a CA file). */
export const canEditProviders = (role: string | null | undefined) => role === 'owner';

// ---- route middlewares ---------------------------------------------------------------------

export type AuthKind = 'none' | 'api_key' | 'jwt' | 'introspection' | 'oidc' | 'ldap';
export const AUTH_KINDS: { id: AuthKind; label: string }[] = [
  { id: 'none', label: 'None' },
  { id: 'api_key', label: 'API key' },
  { id: 'jwt', label: 'JWT' },
  { id: 'introspection', label: 'Token introspection' },
  { id: 'oidc', label: 'Browser login (OIDC)' },
  { id: 'ldap', label: 'LDAP password' },
];
/** The route's `quota`: none of its own, exempt (`{}`), or its own windows per caller. */
export type RouteQuotaMode = 'inherit' | 'exempt' | 'custom';

export interface ApiAuthForm {
  kind: AuthKind;
  /** `default`: `Authorization: Bearer` or `X-API-Key`; `custom`: only `header`. */
  header_mode: 'default' | 'custom';
  header: string;
  query_parameter: string;
  scopes: string;
  consumer_header: string;
  /** The JWT or introspection provider, the OIDC client or the LDAP directory. */
  provider: string;
  require_consumer: boolean;
  forward_token: boolean;
  /** LDAP: the user's name upstream. */
  user_header: string;
  /** OIDC and LDAP: the user's e-mail upstream. */
  email_header: string;
  /** OIDC and LDAP: groups that may pass, one per line; empty: everybody who can log in. */
  groups: string;
  /** OIDC and LDAP: the user's groups upstream. */
  groups_header: string;
  quota_mode: RouteQuotaMode;
  quota: QuotaForm;
}

export function apiAuthToForm(mws: Item | null): ApiAuthForm {
  const k = isObject(mws?.api_key) ? mws.api_key : null;
  const j = isObject(mws?.jwt) ? mws.jwt : null;
  const t = isObject(mws?.introspection) ? mws.introspection : null;
  const o = isObject(mws?.oidc) ? mws.oidc : null;
  const l = isObject(mws?.ldap) ? mws.ldap : null;
  const person = o ?? l;
  const m = k ?? j ?? t ?? person ?? {};
  const q = isObject(mws?.quota) ? mws.quota : null;
  return {
    kind: k ? 'api_key' : j ? 'jwt' : t ? 'introspection' : o ? 'oidc' : l ? 'ldap' : 'none',
    header_mode: k && str(k, 'header') ? 'custom' : 'default',
    header: k ? str(k, 'header') : '',
    query_parameter: k ? str(k, 'query_parameter') : '',
    scopes: strs(m, 'scopes').join('\n'),
    consumer_header: str(m, 'consumer_header'),
    provider: o ? str(o, 'client') : l ? str(l, 'directory') : j || t ? str(m, 'provider') : '',
    require_consumer: (j ?? t)?.require_consumer === true,
    forward_token: (j ?? t)?.forward_token === true,
    user_header: l ? str(l, 'user_header') : '',
    email_header: person ? str(person, 'email_header') : '',
    groups: person ? strs(person, 'groups').join('\n') : '',
    groups_header: person ? str(person, 'groups_header') : '',
    quota_mode: q === null ? 'inherit' : Object.keys(q).length === 0 ? 'exempt' : 'custom',
    quota: quotaToForm(q as Quota | null),
  };
}

export interface ApiAuthFieldsOut extends Item {
  api_key: Item | undefined;
  jwt: Item | undefined;
  introspection: Item | undefined;
  oidc: Item | undefined;
  ldap: Item | undefined;
  quota: Item | undefined;
}

/** Group names, one per line: they may hold spaces and commas. */
export const groupLines = (text: string): string[] => [...new Set(text.split('\n').map((g) => g.trim()).filter(Boolean))];

/** The route's API entries (undefined removes one); other fields of the original are kept. */
export function apiAuthFields(original: Item | null, f: ApiAuthForm): ApiAuthFieldsOut {
  const scopes = splitList(f.scopes);
  const orig = (name: string) => (isObject(original?.[name]) ? (original[name] as Item) : null);
  const token = (name: 'jwt' | 'introspection') =>
    f.kind === name
      ? merge(orig(name), {
          provider: f.provider.trim(),
          scopes: scopes.length ? scopes : undefined,
          require_consumer: f.require_consumer ? true : undefined,
          consumer_header: f.consumer_header.trim() || undefined,
          forward_token: f.forward_token ? true : undefined,
        })
      : undefined;
  const person = {
    email_header: f.email_header.trim() || undefined,
    groups: groupLines(f.groups).length ? groupLines(f.groups) : undefined,
    groups_header: f.groups_header.trim() || undefined,
  };
  let quota: Item | undefined;
  if (f.kind !== 'none' && f.quota_mode === 'exempt') quota = {};
  else if (f.kind !== 'none' && f.quota_mode === 'custom') quota = (formToQuota(f.quota) as Item | null) ?? {};
  return {
    api_key:
      f.kind === 'api_key'
        ? merge(orig('api_key'), {
            header: f.header_mode === 'custom' && f.header.trim() ? f.header.trim() : undefined,
            query_parameter: f.query_parameter.trim() || undefined,
            scopes: scopes.length ? scopes : undefined,
            consumer_header: f.consumer_header.trim() || undefined,
          })
        : undefined,
    jwt: token('jwt'),
    introspection: token('introspection'),
    oidc:
      f.kind === 'oidc'
        ? merge(orig('oidc'), {
            client: f.provider.trim(),
            consumer_header: f.consumer_header.trim() || undefined,
            ...person,
          })
        : undefined,
    ldap: f.kind === 'ldap' ? merge(orig('ldap'), { directory: f.provider.trim(), user_header: f.user_header.trim() || undefined, ...person }) : undefined,
    quota,
  };
}

/** Whether a route's middlewares hold any of the API Gateway's settings. */
export const hasApiSettings = (mws: Item | null | undefined) =>
  !!mws && (['api_key', 'jwt', 'introspection', 'oidc', 'ldap', 'quota'].some((k) => isObject(mws[k])) || (isObject(mws.rate_limit) && !!mws.rate_limit.key && mws.rate_limit.key !== 'ip'));

export interface AuthContext {
  action: string;
  basicAuth: boolean;
  cache: boolean;
  /** JWT providers of the document with their tenants. */
  providers: { id: string; tenant: string }[];
  introspection?: { id: string; tenant: string }[];
  oidc?: { id: string; tenant: string }[];
  ldap?: { id: string; tenant: string }[];
  routeTenant: string;
  /** Whether the document has an `api_gateway` section (the API keeps one). */
  hasSection: boolean;
  /** Listeners of the route that are not https (an OIDC session cookie is Secure). */
  plainListeners?: string[];
  /** What the route's rate limit counts by, when it has one. */
  rateKey?: RateLimitKey | null;
}

const KIND_TEXT: Record<Exclude<AuthKind, 'none'>, string> = { api_key: 'API keys', jwt: 'JWT', introspection: 'Token introspection', oidc: 'Browser login', ldap: 'LDAP passwords' };
const LIST_HINT: Record<Exclude<AuthKind, 'none' | 'api_key'>, { none: string; what: string }> = {
  jwt: { none: 'Add a JWT provider first (API Gateway → Identity providers; owners only).', what: 'provider' },
  introspection: { none: 'Add an introspection provider first (API Gateway → Identity providers; owners only).', what: 'provider' },
  oidc: { none: 'Add an OIDC client first (API Gateway → Identity providers; owners only).', what: 'client' },
  ldap: { none: 'Add an LDAP directory first (API Gateway → Identity providers; owners only).', what: 'directory' },
};

/** The same refusals as the gateway's validation of the API middlewares on a route. */
export function validateApiAuth(f: ApiAuthForm, c: AuthContext): Record<string, string> {
  const e: Record<string, string> = {};
  const rk = c.rateKey ?? 'ip';
  if (f.kind === 'none') {
    if (rk !== 'ip') e.rl_key = 'Counting by consumer, key or subject needs API authentication on the route. Count by client address instead.';
    return e;
  }
  const what = KIND_TEXT[f.kind];
  if (c.action !== 'forward' && c.action !== 'php' && c.action !== 'ai') e.auth = `${what} guard an API: the route's action must be Forward, PHP or AI Gateway.`;
  else if (c.basicAuth) e.auth = `Basic authentication and ${what} both authenticate the request. Remove the basic-auth users first.`;
  else if (c.cache) e.auth = `A cached response would be served to every consumer, so ${what} cannot be combined with the cache. Turn caching off for this route.`;
  if (f.kind === 'api_key') {
    if (f.header_mode === 'custom') {
      const h = f.header.trim() === '' ? 'Required: the header the key is read from.' : keyHeaderProblem(f.header.trim());
      if (h) e.auth_header = h;
    }
    const q = f.query_parameter.trim();
    if (q !== '' && !/^[A-Za-z0-9_.-]{1,64}$/.test(q)) e.auth_query = "1 to 64 of A-Z, a-z, 0-9, '_', '-' or '.'.";
    if (rk === 'subject') e.rl_key = 'Subject is for token routes; with API keys count by consumer or by key.';
  } else {
    const kind = f.kind;
    const list = kind === 'jwt' ? c.providers : kind === 'introspection' ? (c.introspection ?? []) : kind === 'oidc' ? (c.oidc ?? []) : (c.ldap ?? []);
    const id = f.provider.trim();
    const p = list.find((x) => x.id === id);
    const hint = LIST_HINT[kind];
    if (!id) e.auth_provider = list.length ? `Choose a ${hint.what}.` : hint.none;
    else if (!p) e.auth_provider = `There is no ${hint.what} '${id}'.`;
    else if (p.tenant && p.tenant !== c.routeTenant.trim()) e.auth_provider = `The ${hint.what} '${id}' belongs to tenant ${p.tenant}; this route is tenant ${c.routeTenant || '(none)'}.`;
    if (rk === 'api_key') e.rl_key = 'Counting by key needs API key authentication; count by consumer or subject.';
    if (kind === 'oidc' && c.plainListeners?.length) e.auth = `Browser login needs HTTPS: listener${c.plainListeners.length > 1 ? 's' : ''} ${c.plainListeners.join(', ')} ${c.plainListeners.length > 1 ? 'are' : 'is'} not https (the session cookie is Secure).`;
  }
  const person = f.kind === 'oidc' || f.kind === 'ldap';
  if (!person) {
    const s = scopesProblem(splitList(f.scopes));
    if (s) e.auth_scopes = s;
  }
  // The first header of a person's route: the consumer with OIDC, the user's name with LDAP.
  const ch = (f.kind === 'ldap' ? f.user_header : f.consumer_header).trim();
  if (f.kind === 'ldap' && ch !== '') {
    const p = consumerHeaderProblem(ch);
    if (p) e.auth_user_header = p.replace('consumer header', 'user header');
  } else if (ch !== '') {
    const p = consumerHeaderProblem(ch, f.kind === 'api_key' && f.header_mode === 'custom' && f.header.trim() ? f.header.trim() : null);
    if (p) e.auth_consumer_header = p;
  }
  const first = f.kind === 'ldap' ? 'user' : 'consumer';
  if (person && f.email_header.trim() !== '') {
    const p = consumerHeaderProblem(f.email_header.trim());
    if (p) e.auth_email_header = p.replace('consumer header', 'e-mail header');
    else if (ch !== '' && ch.toLowerCase() === f.email_header.trim().toLowerCase()) e.auth_email_header = `Must differ from the ${first} header.`;
  }
  if (person) {
    const gh = f.groups_header.trim();
    if (gh !== '') {
      const p = consumerHeaderProblem(gh);
      if (p) e.auth_groups_header = p.replace('consumer header', 'groups header');
      else if ([ch, f.email_header.trim()].some((h) => h.toLowerCase() === gh.toLowerCase())) e.auth_groups_header = `Must differ from the ${first} and the e-mail header.`;
    }
    const groups = groupLines(f.groups);
    if (groups.length > 64) e.auth_groups = 'At most 64 groups.';
    else if (groups.some((g) => new TextEncoder().encode(g).length > 256)) e.auth_groups = 'At most 256 bytes per group.';
  }
  if (f.quota_mode === 'custom') {
    Object.assign(e, quotaErrors(f.quota, 'route_quota_'));
    if (WINDOWS.every((w) => f.quota[w].trim() === '')) e.auth_quota = 'Set at least one window, or choose "Exempt" to let callers through without a quota.';
  }
  return e;
}

/**
 * The gateway's problems with this route's API settings, as form fields: `routes[i].middlewares`
 * (and its `basic_auth`, `cache`) → `auth`; `.api_key.header` → `auth_header`; `.quota…` →
 * `auth_quota`; `.rate_limit.key` → `rl_key`. Problems of other routes or sections are not returned.
 */
export function routeAuthErrors(problems: readonly ConfigProblem[], index: number): Record<string, string> {
  const e: Record<string, string> = {};
  const p = `routes[${index}].middlewares`;
  const add = (k: string, m: string) => {
    if (!e[k]) e[k] = m;
  };
  const map: Record<string, string> = {
    header: 'auth_header', query_parameter: 'auth_query', scopes: 'auth_scopes', consumer_header: 'auth_consumer_header', provider: 'auth_provider', client: 'auth_provider', directory: 'auth_provider', user_header: 'auth_user_header', email_header: 'auth_email_header', groups: 'auth_groups', groups_header: 'auth_groups_header',
  };
  for (const x of problems) {
    if (x.path !== p && !x.path.startsWith(`${p}.`)) continue;
    const rest = x.path.slice(p.length).replace(/^\./, '');
    const field = rest.replace(/^(api_key|jwt|introspection|oidc|ldap)\.?/, '').replace(/\[\d+\]$/, '');
    if (rest === 'rate_limit.key') add('rl_key', x.message);
    else if (rest === 'quota' || rest.startsWith('quota.')) add('auth_quota', x.message);
    else if (['', 'basic_auth', 'cache', 'api_key', 'jwt', 'introspection', 'oidc', 'ldap'].includes(rest)) {
      if (rest === '' || rest === 'basic_auth' || rest === 'cache' || rest === 'oidc' || rest === 'ldap' || /api_key|jwt|introspection|oidc|ldap|api_gateway|module/.test(x.message)) add('auth', x.message);
    } else if (/^(api_key|jwt|introspection|oidc|ldap)\./.test(rest)) {
      add(map[field] ?? 'auth', x.message);
    }
  }
  return e;
}

/** "API key (orders:read)" for the route table. */
export function authSummary(mws: unknown): string {
  if (!isObject(mws)) return '';
  if (isObject(mws.api_key)) return 'API key';
  if (isObject(mws.jwt)) return `JWT (${str(mws.jwt, 'provider')})`;
  if (isObject(mws.introspection)) return `Introspection (${str(mws.introspection, 'provider')})`;
  if (isObject(mws.oidc)) return `OIDC login (${str(mws.oidc, 'client')})`;
  if (isObject(mws.ldap)) return `LDAP (${str(mws.ldap, 'directory')})`;
  return '';
}
