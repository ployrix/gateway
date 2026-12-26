// TCP routes (raw TCP, TLS passthrough and TLS that ends at the gateway, on `tcp` listeners): conversions and the gateway's
// own checks (crates/config, `tcp_routes`).
import { isObject, merge, str, strs, type Item } from './gwconfig';
import { hostsProblem, splitList, uniqueIdProblem, type Errors } from './validation';

export const PROXY_PROTOCOLS = [
  { value: '', label: 'Off' },
  { value: 'v1', label: 'PROXY protocol v1 (text)' },
  { value: 'v2', label: 'PROXY protocol v2 (binary)' },
] as const;

export const TCP_IDLE_DEFAULT = 3_600;
export const TCP_IDLE_MAX = 86_400;
export const MAX_SNI = 256;
export const MAX_ALPN = 16;

export interface TcpRouteForm {
  id: string;
  tenant: string;
  listeners: string[];
  sni: string[];
  upstream: string;
  proxy: string;
  /** Seconds; empty: 3600. */
  idle: string;
  /** TLS ends at the gateway, with the certificate of the name asked for. */
  tls: boolean;
  /** Protocol names agreed on in that TLS, separated by commas or spaces. */
  alpn: string;
}
export type TcpRouteErrors = Errors<'id' | 'tenant' | 'listeners' | 'sni' | 'upstream' | 'idle' | 'alpn'>;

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
    tls: isObject(i?.tls),
    alpn: isObject(i?.tls) ? strs(i.tls, 'alpn').join(', ') : '',
  };
}

export function formToTcpRoute(original: Item | null, f: TcpRouteForm): Item {
  const idle = f.idle.trim() === '' ? undefined : Number(f.idle);
  const alpn = splitList(f.alpn);
  return merge(original, {
    id: f.id,
    tenant: f.tenant.trim(),
    listeners: [...f.listeners],
    sni: f.sni.length ? [...f.sni] : undefined,
    upstream: f.upstream,
    tls: f.tls ? merge(isObject(original?.tls) ? original.tls : null, { alpn: alpn.length ? alpn : undefined }) : undefined,
    send_proxy_protocol: f.proxy === '' ? undefined : f.proxy,
    // The default is only written when the document already had it.
    idle_timeout_seconds: idle === TCP_IDLE_DEFAULT && original?.idle_timeout_seconds === undefined ? undefined : idle,
  });
}

function targetsWith(up: Item | undefined, start: string): string[] {
  const targets = Array.isArray(up?.targets) ? (up.targets as unknown[]).filter(isObject) : [];
  return targets.map((t) => str(t, 'address')).filter((a) => a.startsWith(start));
}
/** Targets of an upstream that a relay cannot dial (`unix:` sockets). */
export const unixTargets = (up: Item | undefined): string[] => targetsWith(up, 'unix:');
/** Targets the gateway adds TLS for. */
export const httpsTargets = (up: Item | undefined): string[] => targetsWith(up, 'https://');

export function idleProblem(idle: string): string | null {
  if (idle.trim() === '') return null;
  const n = Number(idle);
  return !/^\d+$/.test(idle.trim()) || n < 1 || n > TCP_IDLE_MAX ? `A whole number of seconds from 1 to ${TCP_IDLE_MAX}.` : null;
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
    const https = httpsTargets(up);
    if (!f.tls && https.length) e.upstream = `Upstream '${f.upstream}' has an https:// target (${https[0]}): end TLS at the gateway, or write its targets as host:port.`;
    if (unix.length) e.upstream = `Upstream '${f.upstream}' has a unix socket target (${unix[0]}); TCP routes can only use ip or host targets.`;
  }

  const alpn = f.tls ? splitList(f.alpn) : [];
  const odd = alpn.find((n) => n.length > 255 || !/^[!-~]+$/.test(n));
  if (alpn.length > MAX_ALPN) e.alpn = `At most ${MAX_ALPN} names.`;
  else if (odd !== undefined) e.alpn = `'${odd}' is not a protocol name such as postgresql or mqtt.`;
  const idle = idleProblem(f.idle);
  if (idle) e.idle = idle;
  return e;
}

/** Whether TLS ends at the gateway on this route. */
export const endsTls = (i: Item): boolean => isObject(i.tls);

/** One line for the table: the names a route answers for. */
export const sniSummary = (i: Item): string => strs(i, 'sni').join(', ') || 'any (catch-all)';
