// UDP routes (datagrams of `udp` listeners): conversions and the gateway's own checks
// (crates/config, `udp_routes`).
import { merge, str, strs, type Item } from './gwconfig';
import { httpsTargets, idleProblem, TCP_IDLE_MAX, unixTargets, type TcpContext } from './tcp';
import { uniqueIdProblem, type Errors } from './validation';

export const UDP_IDLE_DEFAULT = 60;
export const UDP_IDLE_MAX = TCP_IDLE_MAX;

export interface UdpRouteForm {
  id: string;
  tenant: string;
  listeners: string[];
  upstream: string;
  /** Seconds; empty: 60. */
  idle: string;
}
export type UdpRouteErrors = Errors<'id' | 'tenant' | 'listeners' | 'upstream' | 'idle'>;

export function udpRouteToForm(i: Item | null, d: { tenant: string; listeners: string[] }): UdpRouteForm {
  const idle = i?.idle_timeout_seconds;
  return {
    id: str(i ?? {}, 'id'),
    tenant: i ? str(i, 'tenant') : d.tenant,
    listeners: i ? strs(i, 'listeners') : d.listeners,
    upstream: str(i ?? {}, 'upstream'),
    idle: typeof idle === 'number' ? String(idle) : '',
  };
}

export function formToUdpRoute(original: Item | null, f: UdpRouteForm): Item {
  const idle = f.idle.trim() === '' ? undefined : Number(f.idle);
  return merge(original, {
    id: f.id,
    tenant: f.tenant.trim(),
    listeners: [...f.listeners],
    upstream: f.upstream,
    // The default is only written when the document already had it.
    idle_timeout_seconds: idle === UDP_IDLE_DEFAULT && original?.idle_timeout_seconds === undefined ? undefined : idle,
  });
}

/** `ctx.others`: the other UDP routes (the one being edited excluded). */
export function validateUdpRoute(f: UdpRouteForm, ctx: TcpContext): UdpRouteErrors {
  const e: UdpRouteErrors = {};
  const tenant = f.tenant.trim();
  const id = uniqueIdProblem(f.id, ctx.others.map((o) => str(o, 'id')), 'UDP route');
  if (id) e.id = id;
  if (!tenant) e.tenant = 'Required.';

  if (f.listeners.length === 0) e.listeners = 'Pick at least one UDP listener.';
  for (const l of f.listeners) {
    const proto = ctx.listeners.get(l);
    // A datagram says nothing to choose by: one route takes them all.
    const other = ctx.others.find((o) => strs(o, 'listeners').includes(l));
    if (proto === undefined) e.listeners = `There is no listener named '${l}'.`;
    else if (proto !== 'udp') e.listeners = `Listener '${l}' is not a UDP listener.`;
    else if (other) e.listeners = `Listener '${l}' already has a route (${str(other, 'id')}).`;
    if (e.listeners) break;
  }

  const up = ctx.upstreams.find((u) => str(u, 'id') === f.upstream);
  const [unix] = unixTargets(up);
  const [https] = httpsTargets(up);
  if (!f.upstream) e.upstream = 'Pick an upstream.';
  else if (!up) e.upstream = `There is no upstream '${f.upstream}'.`;
  else if (tenant && str(up, 'tenant') !== tenant) e.upstream = `Upstream '${f.upstream}' belongs to another tenant.`;
  else if (unix) e.upstream = `Upstream '${f.upstream}' has a unix socket target (${unix}); UDP routes can only use ip or host targets.`;
  else if (https) e.upstream = `Upstream '${f.upstream}' has an https:// target (${https}); write its targets as host:port.`;

  const idle = idleProblem(f.idle);
  if (idle) e.idle = idle;
  return e;
}
