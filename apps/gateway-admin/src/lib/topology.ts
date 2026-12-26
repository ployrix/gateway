import { targetHealth } from './health';
import { routeRedirect } from './forms';
import { isObject, str, type Item } from './gwconfig';
import { pathNote } from './middleware';
import type { GatewayDoc, GatewayStatus, TargetHealth } from './types';

type Route = NonNullable<GatewayDoc['routes']>[number];

export interface TopoTarget {
  address: string;
  /** null: the gateway did not report this target (unreachable or not yet probed). */
  health: TargetHealth | null;
}
export interface TopoUpstream {
  id: string;
  targets: TopoTarget[];
  /** Targets known healthy, and targets known down (unhealthy or failing). Unchecked ones are neither. */
  healthy: number;
  down: number;
  /** The upstream that stands in while all targets of this one are down. */
  fallback: string;
}
export interface TopoRoute {
  id: string;
  path: string;
  methods: string[];
  /** Header names the route needs (values are not shown: they can be secrets). */
  headers: string[];
  priority: number;
  /** `forward`, `redirect_https`, `static`, … */
  action: string;
  /** What it sends to: an upstream, a folder, a status. */
  target: string;
  upstream: TopoUpstream | null;
  /** The upstream that is asked about each request first (`forward_auth`). */
  asks: string;
  /** Where a share of the requests goes as well: `10% to shadow`. */
  mirror: string;
}
export interface TopoHost {
  host: string;
  /** HTTPS listener with no certificate naming this host (served with the default, if any). */
  noCertificate: boolean;
  routes: TopoRoute[];
}
export interface TopoListener {
  name: string;
  address: string;
  protocol: string;
  hosts: TopoHost[];
  /** `tls`: TLS ends at the gateway; `noCertificate`: with no certificate for one of its names. */
  tcp: { id: string; sni: string; tls: boolean; noCertificate: boolean; upstream: TopoUpstream | null }[];
  udp: { id: string; upstream: TopoUpstream | null }[];
}
export interface Topology {
  listeners: TopoListener[];
  /** Upstreams no route of any kind uses. */
  unused: TopoUpstream[];
}

/** Whether a certificate name pattern covers a host (exact or one-label wildcard). */
export function covers(pattern: string, host: string): boolean {
  if (pattern === host) return true;
  if (!pattern.startsWith('*.')) return false;
  const dot = host.indexOf('.');
  return dot > 0 && host.slice(dot + 1) === pattern.slice(2);
}

function describe(r: Route): string {
  const a = r.action;
  if (a.type === 'forward') return a.upstream ?? '';
  if (a.type === 'redirect') return typeof a.to === 'string' ? a.to : '';
  if (a.type === 'respond' || a.type === 'redirect_https') return a.status != null ? String(a.status) : '';
  if (a.type === 'static' || a.type === 'php') return a.root ?? '';
  return '';
}

/** Listener → host → route → upstream → targets, with live health where the gateway reports it. */
export function topology(doc: GatewayDoc, status: GatewayStatus | null): Topology {
  const live = new Map((status?.upstreams ?? []).map((u) => [u.id, new Map(u.targets.map((t) => [t.address, targetHealth(t)]))]));
  const upstreams = new Map<string, TopoUpstream>();
  for (const u of doc.upstreams ?? []) {
    const health = live.get(u.id);
    const targets = u.targets.map((t) => ({ address: t.address, health: health?.get(t.address) ?? null }));
    upstreams.set(u.id, {
      id: u.id,
      targets,
      healthy: targets.filter((t) => t.health === 'healthy').length,
      down: targets.filter((t) => t.health === 'unhealthy' || t.health === 'failing').length,
      fallback: isObject(u) ? str(u, 'fallback') : '',
    });
  }
  const used = new Set<string>();
  const certNames = [...(doc.certificates ?? []).flatMap((c) => c.hosts), ...(doc.acme?.certificates ?? []).flatMap((c) => c.hosts)];
  const listeners = (doc.listeners ?? []).map((l): TopoListener => {
    const byHost = new Map<string, TopoRoute[]>();
    for (const r of doc.routes ?? []) {
      if (!r.listeners.includes(l.name)) continue;
      const up = r.action.type === 'forward' && r.action.upstream ? upstreams.get(r.action.upstream) ?? null : null;
      if (up) used.add(up.id);
      const item: Item = isObject(r) ? r : {};
      // The alias of a domain: every request is sent on, none reaches the upstream.
      const away = routeRedirect(item);
      const mw = isObject(item.middlewares) ? item.middlewares : {};
      const asks = isObject(mw.forward_auth) ? str(mw.forward_auth, 'upstream') : '';
      const mirror = isObject(item.mirror) ? item.mirror : null;
      for (const id of [asks, mirror ? str(mirror, 'upstream') : '']) if (id) used.add(id);
      const route: TopoRoute = {
        id: r.id,
        path: `${r.path_prefix ?? '/'}${pathNote(r)}${r.query?.length ? ` ?${r.query.map((q) => q.name).join('&')}` : ''}`,
        methods: r.methods ?? [],
        headers: (r.headers ?? []).map((h) => h.name),
        priority: r.priority ?? 0,
        action: away ? 'redirect' : r.action.type,
        target: away ? str(away, 'to') : describe(r),
        upstream: away ? null : up,
        asks,
        mirror: mirror ? `${Number(mirror.percent ?? 0)}% to ${str(mirror, 'upstream')}` : '',
      };
      for (const h of r.hosts) byHost.set(h, [...(byHost.get(h) ?? []), route]);
    }
    const hosts = [...byHost.entries()]
      .map(([host, routes]) => ({
        host,
        noCertificate: l.protocol === 'https' && host !== '*' && !certNames.some((n) => covers(n, host)),
        // Longest prefix first: the order a reader expects the router to try them.
        routes: routes.sort((a, b) => b.path.length - a.path.length || a.id.localeCompare(b.id)),
      }))
      .sort((a, b) => (a.host === '*' ? 1 : b.host === '*' ? -1 : a.host.localeCompare(b.host)));
    const tcp = (doc.tcp_routes ?? [])
      .filter((t) => t.listeners.includes(l.name))
      .map((t) => {
        const up = upstreams.get(t.upstream) ?? null;
        if (up) used.add(up.id);
        const tls = !!t.tls;
        const bare = (t.sni ?? []).some((h) => !certNames.some((n) => covers(n, h)));
        return { id: t.id, sni: t.sni?.length ? t.sni.join(', ') : 'catch-all', tls, noCertificate: tls && bare, upstream: up };
      });
    const udp = (doc.udp_routes ?? [])
      .filter((r) => r.listeners.includes(l.name))
      .map((r) => {
        const up = upstreams.get(r.upstream) ?? null;
        if (up) used.add(up.id);
        return { id: r.id, upstream: up };
      });
    return { name: l.name, address: l.address, protocol: l.protocol, hosts, tcp, udp };
  });
  // What stands in for one that is used is used as well. It has none itself.
  for (const id of [...used]) {
    const spare = upstreams.get(id)?.fallback;
    if (spare) used.add(spare);
  }
  return { listeners, unused: [...upstreams.values()].filter((u) => !used.has(u.id)) };
}
