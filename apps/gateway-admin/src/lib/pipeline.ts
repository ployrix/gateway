// Middleware order (`middlewares.order`) and switches (`middlewares.disabled`) of a route. The
// gateway's phase model decides what runs when; only the access checks can be reordered. The
// preview of a route comes from the server (`POST /config/pipeline`), which uses the gateway's
// own code, so what is shown is what the gateway runs. These helpers only edit the form.
import { isObject, type Item } from './gwconfig';

/** The access checks, in the order they run without `order`. */
export const ACCESS = ['ip_denylist', 'ip_allowlist', 'countries', 'asn', 'rate_limit', 'login_guard', 'redirect'] as const;
export type AccessStep = (typeof ACCESS)[number];

/** Every middleware a route can switch off, in the order the gateway runs them. */
export const KINDS = [
  'ip_denylist', 'ip_allowlist', 'countries', 'asn', 'rate_limit', 'login_guard', 'redirect',
  'client_certificate', 'basic_auth', 'api_key', 'jwt', 'introspection', 'oidc', 'ldap', 'forward_auth', 'quota',
  'cache', 'request_headers', 'response_headers', 'browser_cache', 'compress', 'security_headers', 'errors', 'cors',
] as const;
export type Kind = (typeof KINDS)[number];

export const LABELS: Record<string, string> = {
  ip_denylist: 'IP deny list', ip_allowlist: 'IP allow list', countries: 'Countries', asn: 'Networks', rate_limit: 'Rate limit', login_guard: 'Login guard',
  redirect: 'Redirect', client_certificate: 'Client certificate', basic_auth: 'Basic authentication', api_key: 'API key', jwt: 'JWT',
  introspection: 'Token introspection', oidc: 'OpenID Connect login', ldap: 'LDAP sign-in', forward_auth: 'Forward auth', quota: 'Quota', cache: 'Response cache',
  request_headers: 'Request headers', response_headers: 'Response headers', browser_cache: 'Browser cache',
  compress: 'Compression', security_headers: 'Security headers', errors: 'Error pages', cors: 'CORS',
  request_limits: 'Request limits', scopes: 'Scopes', route_limits: 'In-flight limits', waf: 'WAF',
  forward: 'Forward to upstream', static: 'Static files', php: 'PHP', ai: 'AI', respond: 'Fixed answer',
  redirect_https: 'Redirect to HTTPS', retry: 'Retries', mirror: 'Mirror', access_log: 'Access log',
};

export const PHASES: Record<string, string> = {
  connection: 'Connection', access: 'Access', authentication: 'Authentication', authorization: 'Authorization',
  limits: 'Limits', cache: 'Cache', request_transform: 'Request', upstream: 'Upstream',
  response_transform: 'Response', compression: 'Compression', finish: 'Finish',
};

export interface PipelineStep {
  phase: string;
  step: string;
  disabled?: boolean;
}
export interface PipelineCheck {
  pipeline: PipelineStep[];
  errors: { path: string; message: string }[];
  warnings: { path: string; message: string }[];
}

/** Whether `m` sets the middleware (as the gateway's `Middlewares::has`). */
export function has(m: Item | undefined | null, k: string): boolean {
  const v = m?.[k];
  if (v === undefined || v === null || v === false) return false;
  if (Array.isArray(v)) return v.length > 0;
  if (k === 'request_headers' || k === 'response_headers') return isObject(v) && Object.keys(v).length > 0;
  return true;
}

/** The middlewares `m` sets. */
export const present = (m: Item | undefined | null): Kind[] => KINDS.filter((k) => has(m, k));

/** A rate limit keyed by consumer or API key counts after authentication. */
const inAccess = (m: Item | undefined | null, s: string) => s !== 'rate_limit' || !isObject(m?.rate_limit) || !m.rate_limit.key || m.rate_limit.key === 'ip';

/** The access checks that run, in the order they run (`Middlewares::access_order`). */
export function accessOrder(m: Item | undefined | null, order: readonly string[], disabled: readonly string[]): AccessStep[] {
  const out: AccessStep[] = [];
  for (const s of [...order, ...ACCESS]) {
    const step = s as AccessStep;
    if ((ACCESS as readonly string[]).includes(s) && has(m, s) && !disabled.includes(s) && inAccess(m, s) && !out.includes(step)) out.push(step);
  }
  return out;
}

/** `list` with the entry at `from` moved to `to`. */
export function move<T>(list: readonly T[], from: number, to: number): T[] {
  if (from === to || from < 0 || to < 0 || from >= list.length || to >= list.length) return [...list];
  const out = [...list];
  out.splice(to, 0, ...out.splice(from, 1));
  return out;
}

/**
 * `m` with `order` and `disabled` as chosen, both left out when they say nothing: an order equal
 * to the canonical one is dropped, entries for middlewares no longer set are removed.
 */
export function withOrder(m: Item | undefined, order: readonly string[], disabled: readonly string[]): Item | undefined {
  if (!m) return m;
  const off = KINDS.filter((k) => disabled.includes(k) && has(m, k));
  const running = accessOrder(m, order, off);
  const canonical = accessOrder(m, [], off);
  const out: Item = { ...m };
  delete out.order;
  delete out.disabled;
  if (running.join() !== canonical.join()) out.order = running;
  if (off.length) out.disabled = off;
  return out;
}
