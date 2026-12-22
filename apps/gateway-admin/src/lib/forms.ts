// Conversions between document items and the strings the forms edit. Fields a form does not
// show stay on the item (`merge` keeps them), so editing a route never drops its middlewares.
import { isObject, merge, str, strs, type Item } from './gwconfig';
import type { CertificateForm, ListenerForm, RouteForm, UpstreamForm } from './validation';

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
  { value: 'round_robin', label: 'Round robin' },
  { value: 'least_connections', label: 'Least connections' },
  { value: 'consistent_hash', label: 'Consistent hash (by client)' },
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
  return {
    id: str(i ?? {}, 'id'),
    tenant: i ? str(i, 'tenant') : d.tenant,
    targets: targets.length || i ? targets.map((t) => ({ address: str(t, 'address'), weight: numStr(t.weight) })) : [{ address: '', weight: '' }],
    balancing: str(i ?? {}, 'balancing') || 'round_robin',
    sticky_on: sticky !== null,
    sticky_cookie: str(sticky ?? {}, 'cookie'),
    sticky_age: numStr(sticky?.max_age_seconds),
    hc_enabled: hc !== null,
    hc_path: hc ? str(hc, 'path') || '/' : '/',
    hc_interval_ms: hc ? numStr(hc.interval_ms) : '',
  };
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
    sticky: f.sticky_on ? merge(isObject(original?.sticky) ? original.sticky : null, { cookie: f.sticky_cookie.trim() || undefined, max_age_seconds: optNum(f.sticky_age) }) : undefined,
    health_check: f.hc_enabled ? merge(hcPrev, { path: f.hc_path, interval_ms: optNum(f.hc_interval_ms) }) : undefined,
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

/** One line describing a route's action for tables. */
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
