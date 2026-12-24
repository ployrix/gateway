// Identity providers of the API Gateway beyond JWT issuers (docs/CONFIGURATION.md §11b
// IntrospectionProvider, OidcClient, LdapDirectory) and the live state of all four (`GET
// /api/v1/api-gateway/providers`). They live in the configuration document and only owners
// change them. Secrets are never values here: only paths of files that hold them.
import { textProblem } from './apigw';
import { isObject, merge, str, strs, type Doc, type Item } from './gwconfig';
import { idProblem, splitList } from './validation';

export type ProviderList = 'jwt_providers' | 'introspection_providers' | 'oidc_clients' | 'ldap_directories';
export const LIST_LABEL: Record<ProviderList, string> = { jwt_providers: 'JWT provider', introspection_providers: 'introspection provider', oidc_clients: 'OIDC client', ldap_directories: 'LDAP directory' };

// ---- live state ----------------------------------------------------------------------------

export type JwksState = 'ok' | 'pending' | 'stale' | 'unavailable';
export interface JwtProviderStatus {
  id: string;
  issuer: string;
  jwks_url: string | null;
  discovery: boolean;
  state: JwksState;
  keys: number;
  key_ids?: string[];
  fetched_at_unix: number | null;
  age_seconds: number | null;
  fetches: number;
  failures: number;
  last_error: string | null;
}
export interface IntrospectionStatus {
  id: string;
  introspection_url: string;
  /** Answers held now, active and inactive together. */
  cached: number;
  calls: number;
  cache_hits: number;
  failures: number;
  last_error: string | null;
}
export interface OidcClientStatus {
  id: string;
  issuer: string;
  discovered: boolean;
  sessions: number;
  /** Used logins remembered (so a replayed callback is refused). */
  used_logins: number;
  logins: number;
  failed_logins: number;
  /** Sessions confirmed at the provider with a refresh token. */
  renewals: number;
  /** Sessions ended because the provider no longer confirmed them. */
  ended_by_provider: number;
  provider: JwtProviderStatus | null;
}
export interface LdapDirectoryStatus {
  id: string;
  urls: string[];
  /** Sign-ins remembered now, right and wrong passwords together. */
  cached: number;
  calls: number;
  cache_hits: number;
  /** Wrong names or passwords. */
  refused: number;
  failures: number;
  last_error: string | null;
}
export interface ProvidersReport {
  jwt_providers: JwtProviderStatus[];
  introspection_providers: IntrospectionStatus[];
  oidc_clients: OidcClientStatus[];
  /** Absent from a gateway of an earlier version. */
  ldap_directories?: LdapDirectoryStatus[];
}

export type Tone = 'ok' | 'warn' | 'bad' | 'busy' | 'neutral';
export const JWKS_STATE: Record<JwksState, { tone: Tone; text: string }> = {
  ok: { tone: 'ok', text: 'Keys loaded' },
  pending: { tone: 'busy', text: 'Fetching keys' },
  stale: { tone: 'warn', text: 'Stale keys' },
  unavailable: { tone: 'bad', text: 'No keys' },
};

/** A badge for a JWT provider: its key state, or "Not running" when the gateway does not report it. */
export function jwtHealth(s: JwtProviderStatus | undefined): { tone: Tone; text: string } {
  return s ? JWKS_STATE[s.state] : { tone: 'neutral', text: 'Not running' };
}
export function introspectionHealth(s: IntrospectionStatus | LdapDirectoryStatus | undefined): { tone: Tone; text: string } {
  if (!s) return { tone: 'neutral', text: 'Not running' };
  if (s.last_error && s.failures > 0) return { tone: 'warn', text: 'Failing calls' };
  // Nothing was asked of it so far: whether it answers is not known.
  return s.calls > 0 ? { tone: 'ok', text: 'Answering' } : { tone: 'neutral', text: 'Not asked yet' };
}
export function oidcHealth(s: OidcClientStatus | undefined): { tone: Tone; text: string } {
  if (!s) return { tone: 'neutral', text: 'Not running' };
  if (!s.discovered) return s.provider?.last_error ? { tone: 'bad', text: 'Discovery failed' } : { tone: 'busy', text: 'Discovering' };
  if (s.provider && s.provider.state !== 'ok') return JWKS_STATE[s.provider.state];
  return { tone: 'ok', text: 'Ready' };
}

// ---- files that hold secrets -------------------------------------------------------------

/**
 * Places the admin panel refuses for any file a document names, for everyone (crates/admin
 * `guard.rs`): system directories and the gateway's and panel's own data and runtime directories.
 */
export const PROTECTED_DIRS = [
  '/etc', '/proc', '/sys', '/dev', '/root', '/boot', '/home',
  '/var/lib/ployrix-gateway', '/var/lib/ployrix-gateway-admin',
  '/run/ployrix-gateway', '/var/run/ployrix-gateway', '/run/ployrix-gateway-admin', '/var/run/ployrix-gateway-admin',
];
export const SECRET_FILE_HINT =
  'An absolute path on the gateway host to a file whose first line is the secret (at most 4 KiB), a regular file (not a symbolic link) of mode 0600 or 0400, readable by the gateway\'s account. On Kubernetes mount the secret with defaultMode 0400 and name the file under ..data/ (the mounted name itself is a link). Not under /etc, /root, /home or the gateway\'s own directories: keep secrets in a directory of their own, e.g. /srv/ployrix-gateway/secrets (mode 0700). The secret itself is never entered here.';

/** Why a file path is refused, or null. `required` false accepts an empty path. */
export function filePathProblem(p: string, required = true): string | null {
  const v = p.trim();
  if (v === '') return required ? 'Required: the path of the file that holds the secret.' : null;
  if (!v.startsWith('/')) return 'An absolute path (starting with /).';
  if (v.length > 4096 || [...v].some((c) => c.charCodeAt(0) < 32)) return 'Not a usable path.';
  if (v.split('/').some((s) => s === '..' || s === '.')) return "No '.' or '..' parts.";
  const dir = PROTECTED_DIRS.find((d) => v === d || v.startsWith(`${d}/`));
  if (dir) return `Files under ${dir} are refused: the gateway must not read system or its own files. Use a directory of its own, such as /srv/ployrix-gateway/secrets.`;
  return null;
}

// ---- shared rules --------------------------------------------------------------------------

/** `https://` URL without credentials or fragment. */
export function httpsUrlProblem(u: string, { query = true } = {}): string | null {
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
  if (!query && u.includes('?')) return 'No query (?…): the discovery document is read from <issuer>/.well-known/openid-configuration.';
  return null;
}

const isInt = (s: string, lo: number, hi: number) => /^\d+$/.test(s.trim()) && Number(s) >= lo && Number(s) <= hi;
const numStr = (v: unknown) => (typeof v === 'number' ? String(v) : '');
const optNum = (s: string): number | undefined => (s.trim() === '' ? undefined : Number(s));
const clientIdProblem = (s: string) => (s.length < 1 || s.length > 256 || !/^[\x20-\x7e]+$/.test(s) ? '1 to 256 printable characters.' : null);
const claimProblem = (s: string) => (s !== '' && (s.length > 64 || !/^[\x21-\x7e]+$/.test(s)) ? '1 to 64 printable characters without spaces.' : null);
/** A local path on the route's host: one leading `/`, printable ASCII without `?`, `#` or `\`. */
export const localPathProblem = (s: string) =>
  !s.startsWith('/') || s.startsWith('//') || s.length > 1024 || !/^[\x21-\x7e]+$/.test(s) || /[?#\\]/.test(s) ? "A path starting with one '/', without spaces, '?', '#' or '\\'." : null;

/** Lists of the document by kind. */
export function listOf(doc: unknown, kind: ProviderList): Item[] {
  const gw = isObject(doc) && isObject(doc.api_gateway) ? doc.api_gateway : null;
  const l = gw?.[kind];
  return Array.isArray(l) ? l.filter(isObject) : [];
}
/** Ids of all providers and clients: they share one namespace. */
export function allIds(doc: unknown): string[] {
  return (['jwt_providers', 'introspection_providers', 'oidc_clients', 'ldap_directories'] as const).flatMap((k) => listOf(doc, k).map((p) => str(p, 'id')));
}

/** The document with one of the lists replaced (an empty list drops the field). */
export function withList(doc: Doc, kind: ProviderList, list: Item[]): Doc {
  const gw = isObject(doc.api_gateway) ? { ...doc.api_gateway } : {};
  if (list.length) gw[kind] = list;
  else delete gw[kind];
  return { ...doc, api_gateway: gw };
}

/** What still refers to a provider or client: routes and consumers' subjects. */
export function usesOf(doc: unknown, kind: ProviderList, id: string): { routes: string[]; consumers: string[] } {
  const [field, ref] = ({ jwt_providers: ['jwt', 'provider'], introspection_providers: ['introspection', 'provider'], oidc_clients: ['oidc', 'client'], ldap_directories: ['ldap', 'directory'] } as const)[kind];
  const routes = isObject(doc) && Array.isArray(doc.routes) ? doc.routes.filter(isObject) : [];
  const gw = isObject(doc) && isObject(doc.api_gateway) ? doc.api_gateway : null;
  const consumers = gw && Array.isArray(gw.consumers) ? gw.consumers.filter(isObject) : [];
  return {
    routes: routes.filter((r) => isObject(r.middlewares) && isObject(r.middlewares[field]) && str(r.middlewares[field], ref) === id).map((r) => str(r, 'id')),
    consumers: consumers.filter((c) => Array.isArray(c.jwt_subjects) && c.jwt_subjects.some((s) => isObject(s) && s.provider === id)).map((c) => str(c, 'id')),
  };
}

// ---- introspection providers ---------------------------------------------------------------

export interface IntrospectionForm {
  id: string;
  tenant: string;
  introspection_url: string;
  client_id: string;
  client_secret_file: string;
  client_auth: 'basic' | 'post';
  issuer: string;
  audiences: string;
  accept_any_audience: boolean;
  ca_bundle: string;
  allow_private_addresses: boolean;
  cache_seconds: string;
  negative_cache_seconds: string;
  max_cache_entries: string;
  timeout_ms: string;
  leeway: string;
  consumer_claim: string;
  scope_claim: string;
}

export function introspectionToForm(p: Item | null): IntrospectionForm {
  const o = p ?? {};
  return {
    id: str(o, 'id'),
    tenant: str(o, 'tenant'),
    introspection_url: str(o, 'introspection_url'),
    client_id: str(o, 'client_id'),
    client_secret_file: str(o, 'client_secret_file'),
    client_auth: str(o, 'client_auth') === 'post' ? 'post' : 'basic',
    issuer: str(o, 'issuer'),
    audiences: strs(o, 'audiences').join('\n'),
    accept_any_audience: o.accept_any_audience === true,
    ca_bundle: str(o, 'ca_bundle'),
    allow_private_addresses: o.allow_private_addresses === true,
    cache_seconds: numStr(o.cache_seconds),
    negative_cache_seconds: numStr(o.negative_cache_seconds),
    max_cache_entries: numStr(o.max_cache_entries),
    timeout_ms: numStr(o.timeout_ms),
    leeway: numStr(o.leeway_seconds),
    consumer_claim: str(o, 'consumer_claim'),
    scope_claim: str(o, 'scope_claim'),
  };
}

export function formToIntrospection(original: Item | null, f: IntrospectionForm): Item {
  const aud = splitList(f.audiences);
  return merge(original, {
    id: f.id.trim(),
    tenant: f.tenant.trim() || undefined,
    introspection_url: f.introspection_url.trim(),
    client_id: f.client_id.trim(),
    client_secret_file: f.client_secret_file.trim(),
    client_auth: f.client_auth === 'post' ? 'post' : undefined,
    issuer: f.issuer.trim() || undefined,
    audiences: f.accept_any_audience ? undefined : aud.length ? aud : undefined,
    accept_any_audience: f.accept_any_audience ? true : undefined,
    ca_bundle: f.ca_bundle.trim() || undefined,
    allow_private_addresses: f.allow_private_addresses ? true : undefined,
    cache_seconds: optNum(f.cache_seconds),
    negative_cache_seconds: optNum(f.negative_cache_seconds),
    max_cache_entries: optNum(f.max_cache_entries),
    timeout_ms: optNum(f.timeout_ms),
    leeway_seconds: optNum(f.leeway),
    consumer_claim: f.consumer_claim.trim() || undefined,
    scope_claim: f.scope_claim.trim() || undefined,
  });
}

export function validateIntrospection(f: IntrospectionForm, taken: readonly string[]): Record<string, string> {
  const e: Record<string, string> = {};
  const id = idProblem(f.id.trim());
  if (id) e.id = id;
  else if (taken.includes(f.id.trim())) e.id = 'Another provider, client or directory already uses this id.';
  if (f.tenant.trim() !== '' && idProblem(f.tenant.trim())) e.tenant = idProblem(f.tenant.trim()) as string;
  const url = httpsUrlProblem(f.introspection_url.trim());
  if (url) e.introspection_url = url;
  const cid = clientIdProblem(f.client_id.trim());
  if (cid) e.client_id = cid;
  const sec = filePathProblem(f.client_secret_file);
  if (sec) e.client_secret_file = sec;
  const ca = filePathProblem(f.ca_bundle, false);
  if (ca) e.ca_bundle = ca.replace('the secret', 'the CA bundle');
  if (f.issuer.trim() !== '' && textProblem(f.issuer.trim(), 1024)) e.issuer = 'Up to 1024 characters.';
  const aud = splitList(f.audiences);
  if (f.accept_any_audience) {
    if (aud.length > 0) e.audiences = 'Not together with "accept any audience": clear the list or untick the box.';
  } else if (aud.length === 0) e.audiences = 'Required: name the audience of your API, or accept tokens for any audience.';
  else if (aud.length > 16) e.audiences = '1 to 16 audiences.';
  if (f.cache_seconds.trim() !== '' && !isInt(f.cache_seconds, 0, 3_600)) e.cache_seconds = '0 to 3600 seconds.';
  if (f.negative_cache_seconds.trim() !== '' && !isInt(f.negative_cache_seconds, 0, 30)) e.negative_cache_seconds = '0 to 30 seconds.';
  if (f.max_cache_entries.trim() !== '' && !isInt(f.max_cache_entries, 100, 100_000)) e.max_cache_entries = '100 to 100000.';
  if (f.timeout_ms.trim() !== '' && !isInt(f.timeout_ms, 100, 10_000)) e.timeout_ms = '100 to 10000 ms.';
  if (f.leeway.trim() !== '' && !isInt(f.leeway, 0, 300)) e.leeway = '0 to 300 seconds.';
  for (const k of ['consumer_claim', 'scope_claim'] as const) {
    const c = claimProblem(f[k].trim());
    if (c) e[k] = c;
  }
  return e;
}

// ---- OIDC clients --------------------------------------------------------------------------

export interface OidcForm {
  id: string;
  tenant: string;
  issuer: string;
  client_id: string;
  /** Empty: a public client (PKCE only). */
  client_secret_file: string;
  client_auth: 'basic' | 'post';
  scopes: string;
  redirect_path: string;
  logout_path: string;
  /** End the provider's session too on logout. */
  provider_logout: boolean;
  post_logout_path: string;
  groups_claim: string;
  cookie_key_file: string;
  session_seconds: string;
  max_sessions: string;
  max_sessions_per_subject: string;
  max_pending: string;
  algorithms: string[];
  leeway: string;
  ca_bundle: string;
  allow_private_addresses: boolean;
}

export function oidcToForm(c: Item | null): OidcForm {
  const o = c ?? {};
  const algs = strs(o, 'algorithms');
  const scopes = strs(o, 'scopes');
  return {
    id: str(o, 'id'),
    tenant: str(o, 'tenant'),
    issuer: str(o, 'issuer'),
    client_id: str(o, 'client_id'),
    client_secret_file: str(o, 'client_secret_file'),
    client_auth: str(o, 'client_auth') === 'post' ? 'post' : 'basic',
    scopes: (scopes.length ? scopes : ['openid']).join('\n'),
    redirect_path: str(o, 'redirect_path'),
    logout_path: str(o, 'logout_path'),
    provider_logout: o.provider_logout !== false,
    post_logout_path: str(o, 'post_logout_path'),
    groups_claim: str(o, 'groups_claim'),
    cookie_key_file: str(o, 'cookie_key_file'),
    session_seconds: numStr(o.session_seconds),
    max_sessions: numStr(o.max_sessions),
    max_sessions_per_subject: numStr(o.max_sessions_per_subject),
    max_pending: numStr(o.max_pending),
    algorithms: algs.length ? algs : ['RS256'],
    leeway: numStr(o.leeway_seconds),
    ca_bundle: str(o, 'ca_bundle'),
    allow_private_addresses: o.allow_private_addresses === true,
  };
}

export function formToOidc(original: Item | null, f: OidcForm): Item {
  const scopes = splitList(f.scopes);
  const defaultScopes = scopes.length === 1 && scopes[0] === 'openid' && !original?.scopes;
  const defaultAlgs = f.algorithms.length === 1 && f.algorithms[0] === 'RS256' && !original?.algorithms;
  return merge(original, {
    id: f.id.trim(),
    tenant: f.tenant.trim() || undefined,
    issuer: f.issuer.trim(),
    client_id: f.client_id.trim(),
    client_secret_file: f.client_secret_file.trim() || undefined,
    client_auth: f.client_auth === 'post' ? 'post' : undefined,
    scopes: defaultScopes ? undefined : scopes,
    redirect_path: f.redirect_path.trim() || undefined,
    logout_path: f.logout_path.trim() || undefined,
    provider_logout: f.provider_logout ? undefined : false,
    post_logout_path: f.post_logout_path.trim() || undefined,
    groups_claim: f.groups_claim.trim() || undefined,
    cookie_key_file: f.cookie_key_file.trim() || undefined,
    session_seconds: optNum(f.session_seconds),
    max_sessions: optNum(f.max_sessions),
    max_sessions_per_subject: optNum(f.max_sessions_per_subject),
    max_pending: optNum(f.max_pending),
    algorithms: defaultAlgs ? undefined : [...f.algorithms],
    leeway_seconds: optNum(f.leeway),
    ca_bundle: f.ca_bundle.trim() || undefined,
    allow_private_addresses: f.allow_private_addresses ? true : undefined,
  });
}

export function validateOidc(f: OidcForm, taken: readonly string[]): Record<string, string> {
  const e: Record<string, string> = {};
  const id = idProblem(f.id.trim());
  if (id) e.id = id;
  else if (taken.includes(f.id.trim())) e.id = 'Another provider, client or directory already uses this id.';
  if (f.tenant.trim() !== '' && idProblem(f.tenant.trim())) e.tenant = idProblem(f.tenant.trim()) as string;
  const iss = httpsUrlProblem(f.issuer.trim(), { query: false });
  if (iss) e.issuer = iss;
  const cid = clientIdProblem(f.client_id.trim());
  if (cid) e.client_id = cid;
  for (const k of ['client_secret_file', 'cookie_key_file'] as const) {
    const p = filePathProblem(f[k], false);
    if (p) e[k] = k === 'cookie_key_file' ? p.replace('the secret', 'the cookie key') : p;
  }
  const ca = filePathProblem(f.ca_bundle, false);
  if (ca) e.ca_bundle = ca;
  const scopes = splitList(f.scopes);
  if (!scopes.includes('openid')) e.scopes = "Must contain 'openid'.";
  else if (scopes.length > 32) e.scopes = 'At most 32 scopes.';
  if (f.groups_claim.trim() !== '' && !/^[\x21-\x7e]{1,64}$/.test(f.groups_claim.trim())) e.groups_claim = '1 to 64 printable ASCII characters without spaces.';
  const redirect = f.redirect_path.trim() || '/_oidc/callback';
  const logout = f.logout_path.trim() || '/_oidc/logout';
  for (const k of ['redirect_path', 'logout_path', 'post_logout_path'] as const) {
    const v = f[k].trim();
    if (v !== '' && localPathProblem(v)) e[k] = localPathProblem(v) as string;
  }
  if (!e.logout_path && !e.redirect_path && redirect === logout) e.logout_path = 'Must differ from the redirect path.';
  if (f.session_seconds.trim() !== '' && !isInt(f.session_seconds, 300, 604_800)) e.session_seconds = '300 to 604800 seconds.';
  if (f.max_sessions.trim() !== '' && !isInt(f.max_sessions, 10, 100_000)) e.max_sessions = '10 to 100000.';
  if (f.max_sessions_per_subject.trim() !== '' && !isInt(f.max_sessions_per_subject, 1, 100)) e.max_sessions_per_subject = '1 to 100.';
  if (f.max_pending.trim() !== '' && !isInt(f.max_pending, 10, 10_000)) e.max_pending = '10 to 10000.';
  if (f.algorithms.length === 0) e.algorithms = 'Allow at least one algorithm.';
  if (f.leeway.trim() !== '' && !isInt(f.leeway, 0, 300)) e.leeway = '0 to 300 seconds.';
  return e;
}

// ---- LDAP directories ----------------------------------------------------------------------

export interface LdapForm {
  id: string;
  tenant: string;
  urls: string;
  start_tls: boolean;
  ca_bundle: string;
  /** `search`: look the user up, then try their password; `direct`: try it under a name made from what they typed. */
  mode: 'search' | 'direct';
  bind_dn: string;
  bind_password_file: string;
  user_dn: string;
  base_dn: string;
  user_filter: string;
  user_attribute: string;
  email_attribute: string;
  group_attribute: string;
  group_base_dn: string;
  group_filter: string;
  cache_seconds: string;
  timeout_ms: string;
}

export function ldapToForm(d: Item | null): LdapForm {
  const o = d ?? {};
  return {
    id: str(o, 'id'),
    tenant: str(o, 'tenant'),
    urls: strs(o, 'urls').join('\n'),
    start_tls: o.start_tls !== false,
    ca_bundle: str(o, 'ca_bundle'),
    mode: str(o, 'user_dn') ? 'direct' : 'search',
    bind_dn: str(o, 'bind_dn'),
    bind_password_file: str(o, 'bind_password_file'),
    user_dn: str(o, 'user_dn'),
    base_dn: str(o, 'base_dn'),
    user_filter: str(o, 'user_filter'),
    user_attribute: str(o, 'user_attribute'),
    email_attribute: str(o, 'email_attribute'),
    group_attribute: str(o, 'group_attribute'),
    group_base_dn: str(o, 'group_base_dn'),
    group_filter: str(o, 'group_filter'),
    cache_seconds: numStr(o.cache_seconds),
    timeout_ms: numStr(o.timeout_ms),
  };
}

/** What Active Directory calls the things OpenLDAP calls `uid`. */
export const ACTIVE_DIRECTORY = { user_filter: '(sAMAccountName={user})', user_attribute: 'sAMAccountName' } as const;

export function formToLdap(original: Item | null, f: LdapForm): Item {
  const direct = f.mode === 'direct';
  const text = (s: string) => s.trim() || undefined;
  return merge(original, {
    id: f.id.trim(),
    tenant: text(f.tenant),
    urls: splitList(f.urls),
    start_tls: f.start_tls ? undefined : false,
    ca_bundle: text(f.ca_bundle),
    bind_dn: direct ? undefined : text(f.bind_dn),
    bind_password_file: direct ? undefined : text(f.bind_password_file),
    user_dn: direct ? text(f.user_dn) : undefined,
    base_dn: text(f.base_dn),
    user_filter: text(f.user_filter),
    user_attribute: text(f.user_attribute),
    email_attribute: text(f.email_attribute),
    group_attribute: text(f.group_attribute),
    group_base_dn: text(f.group_base_dn),
    group_filter: text(f.group_filter),
    cache_seconds: optNum(f.cache_seconds),
    timeout_ms: optNum(f.timeout_ms),
  });
}

function ldapUrlProblem(u: string): string | null {
  const m = /^ldaps?:\/\/(\[[0-9a-f:.]+\]|[a-z0-9._-]+)(?::(\d{1,5}))?\/?$/i.exec(u);
  if (!m) return `'${u}' is not ldaps://host or ldap://host, with a port if it is not the usual one.`;
  return m[2] && (Number(m[2]) < 1 || Number(m[2]) > 65_535) ? `'${u}': not a port.` : null;
}

/** Whether passwords cross the network readable with this form. */
export const ldapReadable = (f: Pick<LdapForm, 'urls' | 'start_tls'>) => !f.start_tls && splitList(f.urls).some((u) => /^ldap:/i.test(u));

export function validateLdap(f: LdapForm, taken: readonly string[]): Record<string, string> {
  const e: Record<string, string> = {};
  const id = idProblem(f.id.trim());
  if (id) e.id = id;
  else if (taken.includes(f.id.trim())) e.id = 'Another provider, client or directory already uses this id.';
  const tenant = f.tenant.trim() === '' ? null : idProblem(f.tenant.trim());
  if (tenant) e.tenant = tenant;
  const urls = splitList(f.urls);
  const bad = urls.map(ldapUrlProblem).find(Boolean);
  if (urls.length < 1 || urls.length > 4) e.urls = '1 to 4 servers of the same directory.';
  else if (bad) e.urls = bad;
  if (!f.start_tls && !urls.some((u) => /^ldap:/i.test(u))) e.start_tls = 'Only ldap:// servers can go without encryption.';
  const ca = filePathProblem(f.ca_bundle, false);
  if (ca) e.ca_bundle = ca.replace('the secret', 'the CA bundle');
  if (f.mode === 'direct') {
    const dn = f.user_dn.trim();
    if (!dn.includes('{user}')) e.user_dn = 'Required, with {user} where the typed name goes.';
    else if (!/^[a-z][a-z0-9-]*\s*=/i.test(dn) && f.base_dn.trim() === '') e.base_dn = 'Required with a login name: the user is looked up below it after the sign-in.';
  } else {
    if (f.base_dn.trim() === '') e.base_dn = 'Required: where users are looked up.';
    if (f.bind_dn.trim() !== '' || f.bind_password_file.trim() !== '') {
      const p = filePathProblem(f.bind_password_file);
      if (f.bind_dn.trim() === '') e.bind_dn = 'Required with a password file.';
      if (p) e.bind_password_file = p.replace('the secret', "the account's password");
    }
  }
  for (const k of ['user_filter', 'group_filter'] as const) {
    const v = f[k].trim();
    if (v === '') continue;
    if (!v.startsWith('(') || !v.endsWith(')')) e[k] = 'A filter in parentheses, such as (uid={user}).';
    else if (k === 'user_filter' && !v.includes('{user}')) e[k] = 'Needs {user} where the typed name goes.';
    else if (k === 'group_filter' && !v.includes('{user}') && !v.includes('{dn}')) e[k] = "Needs {dn} (the user's entry) or {user}.";
  }
  for (const k of ['user_attribute', 'email_attribute', 'group_attribute'] as const) {
    if (f[k].trim() !== '' && !/^[A-Za-z][A-Za-z0-9-]{0,63}$/.test(f[k].trim())) e[k] = 'An attribute name: letters, digits and -.';
  }
  if (f.cache_seconds.trim() !== '' && !isInt(f.cache_seconds, 0, 3_600)) e.cache_seconds = '0 to 3600 seconds.';
  if (f.timeout_ms.trim() !== '' && !isInt(f.timeout_ms, 100, 30_000)) e.timeout_ms = '100 to 30000 ms.';
  return e;
}

/** The address to register at the identity provider for a host. */
export const callbackUrl = (host: string, f: Pick<OidcForm, 'redirect_path'>) => `https://${host || '<host>'}${f.redirect_path.trim() || '/_oidc/callback'}`;

/**
 * Form fields of the gateway's problems for item `index` of `kind`: `api_gateway.oidc_clients[2].scopes[0]`
 * → `scopes`; `leeway_seconds` → `leeway`. Problems elsewhere are returned in `rest`.
 * A refused value comes as `/api_gateway/oidc_clients/[web]/scopes`: one entry changes at a time, so it is this one.
 */
export function itemErrors(problems: readonly { path: string; message: string }[], kind: ProviderList, index: number, fields: readonly string[]): { errors: Record<string, string>; rest: { path: string; message: string }[] } {
  const prefix = `api_gateway.${kind}[${index}]`;
  const errors: Record<string, string> = {};
  const rest: { path: string; message: string }[] = [];
  for (const p of problems) {
    const refused = p.path.startsWith(`/api_gateway/${kind}/[`) ? /\]\/([^/]+)/.exec(p.path)?.[1] : undefined;
    if (!refused && p.path !== prefix && !p.path.startsWith(`${prefix}.`)) {
      rest.push(p);
      continue;
    }
    const field = refused ?? (p.path.slice(prefix.length + 1).split('.')[0] ?? '').replace(/\[\d+\]$/, '');
    const name = field === 'leeway_seconds' ? 'leeway' : field === 'refresh_seconds' ? 'refresh' : field === 'min_refetch_seconds' ? 'min_refetch' : field === 'max_stale_seconds' ? 'max_stale' : field;
    if (name && fields.includes(name) && !errors[name]) errors[name] = p.message;
    else rest.push(p);
  }
  return { errors, rest };
}
