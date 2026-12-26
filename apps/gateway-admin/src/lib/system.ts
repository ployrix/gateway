// Pure logic of the System screen: the route-sources form (mirrors the server's checks) and the
// progress of host operations.
import type { HostStatus, RouteSources, SystemInfo, SystemManaged } from './types';

export type SourceKind = 'none' | 'docker' | 'consul' | 'nomad';

export interface SourcesForm {
  kind: SourceKind;
  endpoint: string;
  swarm: boolean;
  network: string;
  /** One `label=value` per line. */
  constraints: string;
  /** One host per line (or comma separated). */
  allowHosts: string;
  tlsCa: string;
  tlsCert: string;
  tlsKey: string;
  url: string;
  tokenFile: string;
  catalogCa: string;
}

export const DOCKER_SOCKET = 'unix:///var/run/docker.sock';

export function blankSources(kind: SourceKind = 'none'): SourcesForm {
  return { kind, endpoint: DOCKER_SOCKET, swarm: false, network: '', constraints: '', allowHosts: '', tlsCa: '', tlsCert: '', tlsKey: '', url: '', tokenFile: '', catalogCa: '' };
}

const lines = (s: string) => s.split(/[\n,]/).map((l) => l.trim()).filter(Boolean);

export function sourcesToForm(s: RouteSources): SourcesForm {
  const f = blankSources(s.kind);
  if (s.kind === 'docker') {
    f.endpoint = s.endpoint;
    f.swarm = !!s.swarm;
    f.network = s.network ?? '';
    f.constraints = (s.constraints ?? []).join('\n');
    f.allowHosts = (s.allow_hosts ?? []).join('\n');
    f.tlsCa = s.tls_ca ?? '';
    f.tlsCert = s.tls_cert ?? '';
    f.tlsKey = s.tls_key ?? '';
  } else if (s.kind === 'consul' || s.kind === 'nomad') {
    f.url = s.url;
    f.tokenFile = s.token_file ?? '';
    f.catalogCa = s.tls_ca ?? '';
  }
  return f;
}

export function formToSources(f: SourcesForm): RouteSources {
  const opt = (v: string) => (v.trim() === '' ? undefined : v.trim());
  if (f.kind === 'docker') {
    const out: RouteSources = { kind: 'docker', endpoint: f.endpoint.trim() };
    if (f.swarm) out.swarm = true;
    const n = opt(f.network);
    if (n) out.network = n;
    const c = lines(f.constraints);
    if (c.length) out.constraints = c;
    const h = lines(f.allowHosts);
    if (h.length) out.allow_hosts = h;
    for (const [k, v] of [['tls_ca', f.tlsCa], ['tls_cert', f.tlsCert], ['tls_key', f.tlsKey]] as const) {
      const x = opt(v);
      if (x) out[k] = x;
    }
    return out;
  }
  if (f.kind === 'consul' || f.kind === 'nomad') {
    const out: RouteSources = { kind: f.kind, url: f.url.trim() };
    const t = opt(f.tokenFile);
    if (t) out.token_file = t;
    const c = opt(f.catalogCa);
    if (c) out.tls_ca = c;
    return out;
  }
  return { kind: 'none' };
}

/** Same rule as the server's `unit_word`: it ends up in a systemd unit. */
export const unitWord = (s: string) => s.length > 0 && s.length <= 1024 && ![...s].some((c) => c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127 || /[\s"'\\%$;`]/.test(c));

/** An absolute path without spaces, quotes, %, $ or `..`; returns an error message or ''. */
export function absPathError(what: string, p: string): string {
  if (!p.startsWith('/') || !unitWord(p) || p.split('/').includes('..')) return `${what}: an absolute path without spaces, quotes, %, $ or ..`;
  return '';
}

export const hostPattern = (h: string) => {
  const name = h.startsWith('*.') ? h.slice(2) : h;
  return name.length > 0 && name.length <= 253 && /^[A-Za-z0-9.-]+$/.test(name);
};

export type SourcesErrors = Partial<Record<keyof SourcesForm, string>>;

export function validateSources(f: SourcesForm): SourcesErrors {
  const e: SourcesErrors = {};
  if (f.kind === 'docker') {
    const ep = f.endpoint.trim();
    const unix = ep.startsWith('unix://') ? ep.slice(7) : null;
    const tcp = ep.startsWith('tcp://') ? ep.slice(6) : null;
    if (unix !== null) {
      const m = absPathError('Docker endpoint', unix);
      if (m) e.endpoint = m;
    } else if (tcp !== null) {
      if (!unitWord(tcp) || !tcp.includes(':') || tcp.includes('/')) e.endpoint = 'Docker endpoint: tcp://host:port';
    } else e.endpoint = 'Docker endpoint: unix:///var/run/docker.sock or tcp://host:port';
    const tls = [['tlsCa', 'TLS CA', f.tlsCa], ['tlsCert', 'TLS certificate', f.tlsCert], ['tlsKey', 'TLS key', f.tlsKey]] as const;
    for (const [k, what, v] of tls) {
      const p = v.trim();
      if (!p) continue;
      if (unix !== null) e[k] = 'TLS files go with a tcp:// endpoint';
      else {
        const m = absPathError(what, p);
        if (m) e[k] = m;
      }
    }
    const net = f.network.trim();
    if (net && (!unitWord(net) || net.length > 255)) e.network = 'Docker network: a network name without spaces or quotes';
    const cs = lines(f.constraints);
    if (cs.length > 16) e.constraints = 'At most 16 constraints';
    else {
      const bad = cs.find((c) => {
        const i = c.indexOf('=');
        return i < 1 || !unitWord(c);
      });
      if (bad) e.constraints = `"${bad}": use label=value`;
    }
    const hs = lines(f.allowHosts);
    if (hs.length > 64) e.allowHosts = 'At most 64 allowed hosts';
    else {
      const bad = hs.find((h) => !hostPattern(h));
      if (bad) e.allowHosts = `"${bad}": a host name or *.domain`;
    }
  } else if (f.kind === 'consul' || f.kind === 'nomad') {
    const u = f.url.trim();
    const rest = u.startsWith('https://') ? u.slice(8) : u.startsWith('http://') ? u.slice(7) : null;
    if (rest === null || !unitWord(rest) || rest.includes('/') || rest.includes('@')) e.url = 'http://host:port or https://host:port, without a path or credentials';
    const tf = f.tokenFile.trim();
    if (tf) {
      const m = absPathError('Token file', tf);
      if (m) e.tokenFile = m;
    }
    const ca = f.catalogCa.trim();
    if (ca) {
      if (!u.startsWith('https://')) e.catalogCa = 'A CA goes with an https:// address';
      else {
        const m = absPathError('CA bundle', ca);
        if (m) e.catalogCa = m;
      }
    } else if (u.startsWith('https://')) e.catalogCa = 'An https:// address needs the CA it is checked against';
  }
  return e;
}

/** Docker's local socket gives the gateway root-equivalent access to the server. */
export const usesLocalSocket = (f: SourcesForm) => f.kind === 'docker' && f.endpoint.trim().startsWith('unix://');

export const sourcesEqual = (a: RouteSources, b: RouteSources) => JSON.stringify(a) === JSON.stringify(b);

export function sourcesLabel(s: RouteSources): string {
  switch (s.kind) {
    case 'none': return 'None';
    case 'docker': return `Docker (${s.endpoint})`;
    case 'consul': return `Consul (${s.url})`;
    case 'nomad': return `Nomad (${s.url})`;
  }
}

// ----- progress -----

export const ACTION_LABEL: Record<string, string> = { upgrade: 'Update', sources: 'Route sources change', 'restart-gateway': 'Gateway restart' };
export const actionLabel = (a: string) => ACTION_LABEL[a] ?? a;

export type Phase = 'idle' | 'downloading' | 'pending' | 'running';

export function phaseOf(i: SystemManaged): Phase {
  if (i.local?.state === 'downloading') return 'downloading';
  if (i.status?.state === 'running') return 'running';
  if (i.pending) return 'pending';
  return 'idle';
}

/** Whether the screen should poll `GET /system`. */
export const isBusy = (i: SystemInfo | null) => !!i && i.managed && phaseOf(i) !== 'idle';

export function progressText(i: SystemManaged): string {
  switch (phaseOf(i)) {
    case 'downloading': return `Downloading and verifying ${i.local?.version ?? 'the release'}…`;
    case 'pending': return 'Waiting for the host service to pick up the request…';
    case 'running': {
      const s = i.status;
      return s?.state === 'running' ? `${actionLabel(s.action)}: ${s.step || 'working'}…` : '';
    }
    default: return '';
  }
}

export interface LastResult {
  ok: boolean;
  title: string;
  message: string;
  at: number;
}

/** The last finished operation: a host status that is done, or a failed local download. */
export function lastResult(i: SystemManaged): LastResult | null {
  const done = i.status?.state === 'done' ? i.status : null;
  const fail = i.local?.state === 'failed' ? i.local : null;
  if (fail && (!done || fail.at >= done.finished_at)) return { ok: false, title: `Update to ${fail.version} failed`, message: fail.message, at: fail.at };
  if (done) return { ok: done.ok, title: `${actionLabel(done.action)} ${done.ok ? 'succeeded' : 'failed'}`, message: done.message, at: done.finished_at };
  return null;
}

export const WATCH_CAP_MS = 10 * 60 * 1000;
export const POLL_MS = 2000;

export type Watch = 'ok' | 'reconnecting' | 'gave-up';

/** What to show while following an operation: a failing request is not an error, the panel restarts. */
export function watchState(requestFailed: boolean, startedAt: number, now: number): Watch {
  if (now - startedAt > WATCH_CAP_MS) return 'gave-up';
  return requestFailed ? 'reconnecting' : 'ok';
}

/** After an upgrade the new bundle must be loaded once the versions differ from before. */
export function versionChanged(before: { installed: string; panel: string } | null, i: SystemInfo): boolean {
  if (!before || !i.managed) return false;
  return i.installed_version !== before.installed || i.panel_version !== before.panel;
}

export const statusTone = (s: HostStatus | null): 'ok' | 'bad' | 'busy' | 'neutral' => (!s ? 'neutral' : s.state === 'running' ? 'busy' : s.ok ? 'ok' : 'bad');
