import { countHealth, healthSummary, healthTone, type HealthTone } from './health';
import { targetHealth } from './health';
import { routeRedirect } from './forms';
import type { GatewayStatus } from './types';

/** What the route table shows beside a route: its TLS and the health of its upstream. */
export interface RouteFacts {
  tls: { tone: HealthTone; text: string; title: string };
  health: { tone: HealthTone; text: string; title: string } | null;
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);
const strs = (o: Obj, k: string) => (Array.isArray(o[k]) ? (o[k] as unknown[]).filter((x): x is string => typeof x === 'string') : []);
const str = (o: Obj, k: string) => (typeof o[k] === 'string' ? (o[k] as string) : '');

/** Whether certificate host `pattern` (which may start with `*.`) covers `host`. */
export function hostCovered(pattern: string, host: string): boolean {
  const p = pattern.toLowerCase();
  const h = host.toLowerCase();
  if (p === h) return true;
  if (p.startsWith('*.')) {
    const rest = p.slice(1); // ".example.com"
    return h.endsWith(rest) && !h.slice(0, -rest.length).includes('.') && h.length > rest.length;
  }
  return false;
}

/** Every host name a certificate in the document (files or ACME) is for. */
function certificateHosts(doc: Obj): string[] {
  const out: string[] = [];
  for (const c of Array.isArray(doc.certificates) ? doc.certificates : []) if (isObj(c)) out.push(...strs(c, 'hosts'));
  const acme = isObj(doc.acme) ? doc.acme : {};
  for (const c of Array.isArray(acme.certificates) ? acme.certificates : []) if (isObj(c)) out.push(...strs(c, 'hosts'));
  return out;
}

/**
 * The route's TLS, from the document alone: which of its listeners speak HTTPS and whether a
 * certificate in the document names each of its hosts. A route with no listeners of its own
 * is on every listener.
 */
export function routeTls(route: Obj, doc: Obj): RouteFacts['tls'] {
  const listeners = (Array.isArray(doc.listeners) ? doc.listeners : []).filter(isObj);
  const named = strs(route, 'listeners');
  const mine = named.length ? listeners.filter((l) => named.includes(str(l, 'name'))) : listeners;
  const https = mine.filter((l) => str(l, 'protocol') === 'https');
  const action = isObj(route.action) ? str(route.action, 'type') : '';
  if (https.length === 0) {
    if (action === 'redirect_https') return { tone: 'neutral', text: 'Redirects to HTTPS', title: 'Plain HTTP that only sends visitors to the HTTPS address' };
    return { tone: 'neutral', text: 'HTTP only', title: 'None of this route’s listeners speaks HTTPS' };
  }
  const hosts = strs(route, 'hosts');
  if (hosts.length === 0) return { tone: 'neutral', text: 'HTTPS', title: 'Any host; the listener’s default certificate answers' };
  const certs = certificateHosts(doc);
  const missing = hosts.filter((h) => !certs.some((p) => hostCovered(p, h)));
  if (missing.length === 0) return { tone: 'ok', text: 'HTTPS', title: `A certificate in the configuration names ${hosts.join(', ')}` };
  return { tone: 'warn', text: 'No certificate', title: `No certificate in the configuration names ${missing.join(', ')}` };
}

/** The health of the upstream a forwarding route sends to, from the gateway's status; null for routes that send nothing there. */
export function routeHealth(route: Obj, status: GatewayStatus | null): RouteFacts['health'] {
  const action = isObj(route.action) ? route.action : null;
  if (!action || str(action, 'type') !== 'forward' || routeRedirect(route)) return null;
  const id = str(action, 'upstream');
  const up = status?.upstreams.find((u) => u.id === id);
  if (!status) return null;
  if (!up) return { tone: 'neutral', text: 'Not running', title: `The running configuration has no upstream “${id}” (it may only be in the draft)` };
  if (up.targets.length === 0) return { tone: 'bad', text: 'No targets', title: `Upstream ${id} has no targets: requests get 502` };
  const c = countHealth(up.targets.map(targetHealth));
  const tone = healthTone(c);
  const down = c.unhealthy + c.failing;
  const text = down === 0 ? (c.healthy ? `${c.healthy}/${up.targets.length} healthy` : 'Unchecked') : `${down}/${up.targets.length} down`;
  return { tone, text, title: `Upstream ${id}: ${healthSummary(c)}` };
}
