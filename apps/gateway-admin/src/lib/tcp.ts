// TCP routes (raw TCP and TLS passthrough on `tcp` listeners): conversions and the gateway's
// own checks (crates/config, `tcp_routes`).
import { isObject, merge, str, strs, type Item } from './gwconfig';
import { hostsProblem, uniqueIdProblem, type Errors } from './validation';

export const PROXY_PROTOCOLS = [
  { value: '', label: 'Off' },
  { value: 'v1', label: 'PROXY protocol v1 (text)' },
  { value: 'v2', label: 'PROXY protocol v2 (binary)' },
] as const;

export const TCP_IDLE_DEFAULT = 3_600;
export const TCP_IDLE_MAX = 86_400;
export const MAX_SNI = 256;

export interface TcpRouteForm {
  id: string;
  tenant: string;
  listeners: string[];
  sni: string[];
  upstream: string;
  proxy: string;
  /** Seconds; empty: 3600. */
  idle: string;
}
export type TcpRouteErrors = Errors<'id' | 'tenant' | 'listeners' | 'sni' | 'upstream' | 'idle'>;

const num = (v: unknown) => (typeof v === 'number' ? String(v) : '');

export function tcpRouteToForm(i: Item | null, d: { tenant: string; listeners: string[] }): TcpRouteForm {
  return {
    id: str(i ?? {}, 'id'),
    tenant: i ? str(i, 'tenant') : d.tenant,
    listeners: i ? strs(i, 'listeners') : d.listeners,
    sni: strs(i ?? {}, 'sni'),
    upstream: str(i ?? {}, 'upstream'),
    proxy: str(i ?? {}, 'send_proxy_protocol'),
    idle: num(i?.idle_timeout_seconds),
  };
}

export function formToTcpRoute(original: Item | null, f: TcpRouteForm): Item {
  const idle = f.idle.trim() === '' ? undefined : Number(f.idle);
  return merge(original, {
    id: f.id,
    tenant: f.tenant.trim(),
    listeners: [...f.listeners],
    sni: f.sni.length ? [...f.sni] : undefined,
    upstream: f.upstream,
    send_proxy_protocol: f.proxy === '' ? undefined : f.proxy,
    // The default is only written when the document already had it.
    idle_timeout_seconds: idle === TCP_IDLE_DEFAULT && original?.idle_timeout_seconds === undefined ? undefined : idle,
  });
}

/** Targets of an upstream that a TCP relay cannot dial (`unix:` sockets). */
export function unixTargets(up: Item | undefined): string[] {
  const targets = Array.isArray(up?.targets) ? (up.targets as unknown[]).filter(isObject) : [];
  return targets.map((t) => str(t, 'address')).filter((a) => a.startsWith('unix:'));
}

export interface TcpContext {
  /** The other TCP routes (the one being edited excluded). */
  others: Item[];
  /** Name to protocol of every listener. */
  listeners: Map<string, string>;
  upstreams: Item[];
}

export function validateTcpRoute(f: TcpRouteForm, ctx: TcpContext): TcpRouteErrors {
  const e: TcpRouteErrors = {};
  const tenant = f.tenant.trim();
  const otherIds = ctx.others.map((o) => str(o, 'id'));
  const id = uniqueIdProblem(f.id, otherIds, 'TCP route');
  if (id) e.id = id;
  if (!tenant) e.tenant = 'Required.';

  if (f.listeners.length === 0) e.listeners = 'Pick at least one TCP listener.';
  else {
    for (const l of f.listeners) {
      const proto = ctx.listeners.get(l);
      if (proto === undefined) e.listeners = `There is no listener named '${l}'.`;
      else if (proto !== 'tcp') e.listeners = `Listener '${l}' is not a TCP listener.`;
      if (e.listeners) break;
    }
  }

  if (f.sni.length > MAX_SNI) e.sni = `At most ${MAX_SNI} names.`;
  else {
    const p = hostsProblem(f.sni, { required: false });
    if (p) e.sni = p.replace(/^Empty host\.$/, 'Empty name.');
  }
  // One catch-all, and one route per name, on each listener.
  if (!e.listeners && !e.sni) {
    for (const l of f.listeners) {
      for (const o of ctx.others) {
        if (!strs(o, 'listeners').includes(l)) continue;
        const theirs = strs(o, 'sni');
        if (f.sni.length === 0 && theirs.length === 0) e.sni = `Listener '${l}' already has a catch-all route (${str(o, 'id')}). Give this route server names.`;
        else {
          const clash = f.sni.find((n) => theirs.includes(n));
          if (clash) e.sni = `Listener '${l}' already has a route for '${clash}' (${str(o, 'id')}).`;
        }
        if (e.sni) break;
      }
      if (e.sni) break;
    }
  }

  const up = ctx.upstreams.find((u) => str(u, 'id') === f.upstream);
  if (!f.upstream) e.upstream = 'Pick an upstream.';
  else if (!up) e.upstream = `There is no upstream '${f.upstream}'.`;
  else if (tenant && str(up, 'tenant') !== tenant) e.upstream = `Upstream '${f.upstream}' belongs to another tenant.`;
  else {
    const unix = unixTargets(up);
    if (unix.length) e.upstream = `Upstream '${f.upstream}' has a unix socket target (${unix[0]}); TCP routes can only use ip or host targets.`;
  }

  if (f.idle.trim() !== '') {
    const n = Number(f.idle);
    if (!/^\d+$/.test(f.idle.trim()) || n < 1 || n > TCP_IDLE_MAX) e.idle = `A whole number of seconds from 1 to ${TCP_IDLE_MAX}.`;
  }
  return e;
}

/** One line for the table: the names a route answers for. */
export const sniSummary = (i: Item): string => strs(i, 'sni').join(', ') || 'any (catch-all)';
