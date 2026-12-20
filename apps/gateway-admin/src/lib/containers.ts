// Docker discovery (`GET /containers`: the gateway's provider report, filtered by the server) and
// the label builder (`POST /containers/labels`, text only). Nothing here reaches Docker.

export interface SeenContainer {
  name: string;
  id: string;
  compose_project?: string;
  compose_service?: string;
  networks: Record<string, string | null>;
  ports: number[];
  opted_in: boolean;
  state?: 'routed' | 'refused';
}

export interface Discovery {
  enabled: boolean;
  mode?: string;
  connected?: boolean;
  last_sync_unix?: number | null;
  last_error?: string | null;
  containers: SeenContainer[];
}

export type LabelTls = 'auto' | 'acme' | 'file' | 'off';
export type LabelCache = 'none' | 'static' | 'wordpress';

export interface LabelRequest {
  hosts: string[];
  port?: number;
  path?: string;
  strip_path?: boolean;
  tls?: LabelTls;
  network?: string;
  compress?: boolean;
  cache?: LabelCache;
}

export interface BuiltLabels {
  labels: Record<string, string>;
  compose: string;
  docker_run: string;
}

/** What the table shows in the state column. */
export function routing(c: SeenContainer): { text: string; tone: 'ok' | 'bad' | 'neutral' } {
  if (!c.opted_in) return { text: 'not exposed', tone: 'neutral' };
  if (c.state === 'refused') return { text: 'labels refused', tone: 'bad' };
  if (c.state === 'routed') return { text: 'routed by labels', tone: 'ok' };
  return { text: 'opted in', tone: 'neutral' };
}

/**
 * Targets the gateway can use for the container, best first: `address:port` on each network
 * with an address (the container's own name is also offered; it resolves only when the gateway
 * shares a user-defined network with it).
 */
export function targets(c: SeenContainer): string[] {
  const ports = c.ports.length ? c.ports : [80];
  const out: string[] = [];
  for (const p of ports) out.push(`${c.name}:${p}`);
  for (const ip of Object.values(c.networks)) {
    if (!ip) continue;
    for (const p of ports) out.push(ip.includes(':') ? `[${ip}]:${p}` : `${ip}:${p}`);
  }
  return [...new Set(out)];
}
