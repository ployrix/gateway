// Conversions between document items and the strings the forms edit. Fields a form does not
// show stay on the item (`merge` keeps them), so editing a route never drops its middlewares.
import { isObject, merge, str, strs, type Item } from './gwconfig';
import { redirectStatus } from './middleware';
import { HASH_NAMED, isHttpsTarget, lines, type CertificateForm, type ListenerForm, type RouteForm, type UpstreamForm } from './validation';

export const ACTIONS = [
  { value: 'forward', label: 'Forward to an upstream' },
  { value: 'redirect_https', label: 'Redirect to HTTPS' },
  { value: 'redirect', label: 'Redirect to a URL' },
  { value: 'respond', label: 'Answer with a status' },
  { value: 'static', label: 'Serve static files' },
  { value: 'php', label: 'Run PHP (FastCGI)' },
  { value: 'ai', label: 'AI Gateway (OpenAI-compatible)' },
] as const;

/** The statuses a redirect to a URL may send, with what each one tells the browser. */
export const REDIRECT_CHOICES = [
  { value: '302', label: '302 Found', hint: 'temporary; the default' },
  { value: '307', label: '307 Temporary', hint: 'temporary, keeps the method and body' },
  { value: '301', label: '301 Moved permanently', hint: 'browsers remember it' },
  { value: '308', label: '308 Permanent', hint: 'permanent, keeps the method and body' },
] as const;

export const BALANCING = [
  { value: 'round_robin', label: 'Round robin (avoids slow and failing targets)' },
  { value: 'least_connections', label: 'Least connections' },
  { value: 'consistent_hash', label: 'Consistent hash (same client or key)' },
  { value: 'strict_round_robin', label: 'Strict round robin (only takes turns)' },
] as const;

/** What consistent hash keeps on one target. */
export const HASH_BY = [
  { value: 'client', label: "Client's address" },
  { value: 'path', label: 'Path' },
  { value: 'uri', label: 'Path and query' },
  { value: 'header', label: 'Request header' },
  { value: 'cookie', label: 'Cookie' },
  { value: 'query', label: 'Query parameter' },
] as const;

const action = (i: Item): Item => (isObject(i.action) ? i.action : {});
const numStr = (v: unknown) => (typeof v === 'number' ? String(v) : '');
const optNum = (s: string): number | undefined => (s.trim() === '' ? undefined : Number(s));

export function routeToForm(i: Item | null, d: { tenant: string; listeners: string[] }): RouteForm {
  const a = action(i ?? {});
  return {
    id: str(i ?? {}, 'id'),
    tenant: i ? str(i, 'tenant') : d.tenant,
    hosts: strs(i ?? {}, 'hosts'),
    path_prefix: i ? str(i, 'path_prefix') || '/' : '/',
    listeners: i ? strs(i, 'listeners') : d.listeners,
    action: i ? (str(a, 'type') || 'forward') : 'forward',
    upstream: str(a, 'upstream'),
    status: numStr(a.status),
    to: str(a, 'to'),
    keep_query: a.keep_query === true,
    root: str(a, 'root'),
    fpm: str(a, 'fpm'),
    ai_models: strs(a, 'models'),
  };
}

export function formToRoute(original: Item | null, f: RouteForm): Item {
  const prev = action(original ?? {});
  const same = str(prev, 'type') === f.action;
  const base: Item = same ? prev : { type: f.action };
  let next: Item;
  if (f.action === 'forward') next = merge(base, { type: 'forward', upstream: f.upstream });
  else if (f.action === 'redirect_https') next = merge(base, { type: 'redirect_https', status: optNum(f.status) });
  else if (f.action === 'redirect') {
    // 302 is the gateway's default: written only when the document already names a status.
    const status = f.status.trim() === '302' && base.status === undefined ? undefined : optNum(f.status);
    next = merge(base, { type: 'redirect', to: (f.to ?? '').trim(), status, keep_query: f.keep_query ? true : undefined });
  }
  else if (f.action === 'respond') next = merge(base, { type: 'respond', status: Number(f.status) });
  else if (f.action === 'static') next = merge(base, { type: 'static', root: f.root.trim() });
  else if (f.action === 'ai') next = merge(base, { type: 'ai', models: f.ai_models?.length ? [...f.ai_models] : undefined });
  else next = merge(base, { type: 'php', root: f.root.trim(), fpm: f.fpm.trim() });
  return merge(original, { id: f.id, tenant: f.tenant.trim(), listeners: [...f.listeners], hosts: [...f.hosts], path_prefix: f.path_prefix, action: next });
}

export function upstreamToForm(i: Item | null, d: { tenant: string }): UpstreamForm {
  const targets = Array.isArray(i?.targets) ? (i.targets as unknown[]).filter(isObject) : [];
  const hc = isObject(i?.health_check) ? i.health_check : null;
  const sticky = isObject(i?.sticky) ? i.sticky : null;
  const tls = isObject(i?.tls) ? i.tls : {};
  const own = isObject(tls.client_certificate) ? tls.client_certificate : {};
  const [hashKind, hashName] = isObject(i?.hash_by) ? (Object.entries(i.hash_by)[0] ?? ['client', '']) : [str(i ?? {}, 'hash_by') || 'client', ''];
  return {
    id: str(i ?? {}, 'id'),
    tenant: i ? str(i, 'tenant') : d.tenant,
    targets: targets.length || i ? targets.map((t) => ({ address: str(t, 'address'), weight: numStr(t.weight) })) : [{ address: '', weight: '' }],
    balancing: str(i ?? {}, 'balancing') || 'round_robin',
    hash_by: hashKind,
    hash_name: typeof hashName === 'string' ? hashName : '',
    sticky_on: sticky !== null,
    sticky_cookie: str(sticky ?? {}, 'cookie'),
    sticky_age: numStr(sticky?.max_age_seconds),
    tls_name: str(tls, 'server_name'),
    tls_ca: str(tls, 'ca'),
    tls_pins: strs(tls, 'pins').join('\n'),
    tls_cert: str(own, 'cert_path'),
    tls_key: str(own, 'key_path'),
    hc_enabled: hc !== null,
    hc_path: hc ? str(hc, 'path') || '/' : '/',
    hc_interval_ms: hc ? numStr(hc.interval_ms) : '',
    hc_status: hc ? str(hc, 'expect_status') || numStr(hc.expect_status) : '',
    hc_body: hc ? str(hc, 'expect_body') : '',
  };
}

/** The `tls` block; none when no target is https:// or nothing is set. */
function upstreamTls(original: Item | null, f: UpstreamForm): Item | undefined {
  if (!f.targets.some((t) => isHttpsTarget(t.address))) return undefined;
  const prev = isObject(original?.tls) ? original.tls : null;
  const pins = lines(f.tls_pins);
  const cert = f.tls_cert.trim();
  const tls = merge(prev, {
    server_name: f.tls_name.trim() || undefined,
    ca: f.tls_ca.trim() === '' ? undefined : f.tls_ca,
    pins: pins.length ? pins : undefined,
    client_certificate: cert ? { cert_path: cert, key_path: f.tls_key.trim() } : undefined,
  });
  return Object.keys(tls).length ? tls : undefined;
}

export function formToUpstream(original: Item | null, f: UpstreamForm): Item {
  const hcPrev = isObject(original?.health_check) ? original.health_check : null;
  const targets = f.targets.map((t) => {
    const w = optNum(t.weight);
    return w === undefined ? { address: t.address.trim() } : { address: t.address.trim(), weight: w };
  });
  return merge(original, {
    id: f.id,
    tenant: f.tenant.trim(),
    targets,
    balancing: f.balancing === 'round_robin' && original?.balancing === undefined ? undefined : f.balancing,
    hash_by: f.balancing !== 'consistent_hash' || f.hash_by === 'client' ? undefined : HASH_NAMED.has(f.hash_by) ? { [f.hash_by]: f.hash_name.trim() } : f.hash_by,
    sticky: f.sticky_on ? merge(isObject(original?.sticky) ? original.sticky : null, { cookie: f.sticky_cookie.trim() || undefined, max_age_seconds: optNum(f.sticky_age) }) : undefined,
    tls: upstreamTls(original, f),
    health_check: f.hc_enabled ? merge(hcPrev, { path: f.hc_path, interval_ms: optNum(f.hc_interval_ms), expect_status: /^\d+$/.test(f.hc_status.trim()) ? Number(f.hc_status) : f.hc_status.trim() || undefined, expect_body: f.hc_body || undefined }) : undefined,
  });
}

export function certificateToForm(i: Item | null): CertificateForm {
  return { name: str(i ?? {}, 'name'), hosts: strs(i ?? {}, 'hosts'), cert_path: str(i ?? {}, 'cert_path'), key_path: str(i ?? {}, 'key_path'), default: i?.default === true };
}

export function formToCertificate(original: Item | null, f: CertificateForm): Item {
  return merge(original, { name: f.name, hosts: [...f.hosts], cert_path: f.cert_path.trim(), key_path: f.key_path.trim(), default: f.default ? true : original?.default === undefined ? undefined : false });
}

export function listenerToForm(i: Item | null): ListenerForm {
  return { name: str(i ?? {}, 'name'), address: str(i ?? {}, 'address'), protocol: str(i ?? {}, 'protocol') || 'http' };
}

export function formToListener(original: Item | null, f: ListenerForm): Item {
  return merge(original, { name: f.name, address: f.address.trim(), protocol: f.protocol });
}

/**
 * The `redirect` middleware of a route that sends every request on; its action then never runs.
 * One that looks for something in the path is only for the paths that have it: null, for the
 * action answers the others.
 */
export function routeRedirect(route: Item): Item | null {
  const m = isObject(route.middlewares) ? route.middlewares : {};
  if (!isObject(m.redirect) || !str(m.redirect, 'to') || strs(m, 'disabled').includes('redirect')) return null;
  return isObject(m.redirect.path) && m.redirect.path.type === 'replace_regex' ? null : m.redirect;
}

/** One line on what a route does with a request, for tables. */
export function describeRoute(route: Item): string {
  const to = routeRedirect(route);
  return to ? `redirect to ${str(to, 'to')} (${redirectStatus(to)})` : describeAction(route.action);
}

/** One line describing a route's action. */
export function describeAction(a: unknown): string {
  if (!isObject(a)) return '—';
  const t = str(a, 'type');
  if (t === 'forward') return `forward to ${str(a, 'upstream') || '—'}`;
  if (t === 'redirect_https') return `redirect to HTTPS (${numStr(a.status) || '308'})`;
  if (t === 'redirect') return `redirect to ${str(a, 'to') || '—'} (${numStr(a.status) || '302'}${a.keep_query === true ? ', keeps the query' : ''})`;
  if (t === 'respond') return `answer ${numStr(a.status)}`;
  if (t === 'static') return `static files ${str(a, 'root')}`;
  if (t === 'php') return `PHP ${str(a, 'root')}`;
  if (t === 'ai') {
    const ms = strs(a, 'models');
    return ms.length ? `AI Gateway: ${ms.join(', ')}` : 'AI Gateway: every model of the tenant';
  }
  return t || '—';
}
