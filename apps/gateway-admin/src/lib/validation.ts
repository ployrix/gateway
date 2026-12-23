// Client-side checks of what the forms know. They mirror the gateway's own rules
// (crates/config) so a mistake shows next to its field; the server stays the authority.

export const MAX_ID_LEN = 128;

/** Splits a free-text list (one entry per line, or separated by commas or spaces). */
export function splitList(text: string): string[] {
  return text
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/** `null` when the id is fine; the message otherwise. */
export function idProblem(id: string): string | null {
  if (!id) return 'Required.';
  if (id.length > MAX_ID_LEN) return `At most ${MAX_ID_LEN} characters.`;
  if (!/^[a-z0-9][a-z0-9._-]*$/.test(id)) return "Use a-z, 0-9, '.', '_' or '-', starting with a letter or digit.";
  return null;
}

/** Id rules plus uniqueness among `taken` (the item being edited excluded by the caller). */
export function uniqueIdProblem(id: string, taken: readonly string[], what: string): string | null {
  return idProblem(id) ?? (taken.includes(id) ? `Another ${what} already uses '${id}'.` : null);
}

export function isDnsName(name: string): boolean {
  if (!name || name.length > 253) return false;
  return name.split('.').every((l) => l.length >= 1 && l.length <= 63 && /^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?$/.test(l));
}

const IPV4 = /^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const IPV6 = /^[0-9a-fA-F:.]+$/;
const isIpv6 = (s: string) => s.includes(':') && IPV6.test(s) && (s.match(/::/g)?.length ?? 0) <= 1 && s.split(':').length >= 3 && s.split(':').length <= 8;

/** A host pattern a route or certificate may serve: a lower-case name, `*.name`, an IP, or `*` (routes only). */
export function hostProblem(h: string, allowCatchAll = false): string | null {
  if (!h) return 'Empty host.';
  if (h === '*') return allowCatchAll ? null : "'*' alone is only for routes.";
  if (IPV4.test(h)) return null;
  const v6 = h.startsWith('[') && h.endsWith(']') ? h.slice(1, -1) : null;
  if (v6 !== null && isIpv6(v6)) return null;
  const wildcard = h.startsWith('*.');
  const name = wildcard ? h.slice(2) : h;
  if (wildcard && !name.includes('.')) return `Wildcard '${h}' must cover a name with at least two labels.`;
  if (h !== h.toLowerCase()) return `'${h}' must be lower case.`;
  return isDnsName(name) ? null : `'${h}' is not a valid host name.`;
}

export function hostsProblem(hosts: readonly string[], opts: { allowCatchAll?: boolean; required?: boolean } = {}): string | null {
  if (hosts.length === 0) return opts.required === false ? null : 'Add at least one host.';
  for (const h of hosts) {
    const p = hostProblem(h, opts.allowCatchAll);
    if (p) return p;
  }
  const dup = hosts.find((h, i) => hosts.indexOf(h) !== i);
  return dup ? `'${dup}' is listed twice.` : null;
}

/** `host:port`, `a.b.c.d:port` or `[v6]:port`. */
export function addressProblem(a: string): string | null {
  if (!a) return 'Required.';
  const m = /^(.*):(\d{1,5})$/.exec(a);
  if (!m) return 'Use host:port, for example 10.0.0.5:8080.';
  const host = m[1] as string;
  const port = Number(m[2]);
  if (port < 1 || port > 65535 || String(port) !== m[2]) return 'The port must be 1 to 65535.';
  if (host.startsWith('[')) return host.endsWith(']') && isIpv6(host.slice(1, -1)) ? null : 'Not a valid IPv6 address.';
  if (host.includes(':')) return 'Write an IPv6 address in brackets: [::1]:8080.';
  if (IPV4.test(host)) return null;
  return isDnsName(host) && host === host.toLowerCase() ? null : `'${host}' is not a valid lower-case host name or IP address.`;
}

/** Whether a target is reached over TLS. */
export const isHttpsTarget = (a: string): boolean => a.trim().toLowerCase().startsWith('https://');

/** An upstream target: `host:port`, `https://host[:port]` (443 when left out) or `unix:/path`. */
export function targetProblem(a: string): string | null {
  if (a.startsWith('unix:')) return a.startsWith('unix:/') ? null : 'Use unix: and an absolute path, for example unix:/run/app.sock.';
  if (a.startsWith('http://')) return 'Leave out http://: write host:port.';
  if (!a.startsWith('https://')) return addressProblem(a);
  const rest = a.slice('https://'.length).replace(/\/$/, '');
  if (!rest) return 'Use https://host or https://host:port.';
  if (/[/?#@]/.test(rest)) return 'Only a host and a port after https://, without a path or a user name.';
  return addressProblem(/:\d+$/.test(rest) && !/^\[[^\]]*$/.test(rest) ? rest : `${rest}:443`);
}

/** Listener address: an IP socket address (no names). */
export function socketProblem(a: string): string | null {
  const p = addressProblem(a);
  if (p) return p;
  const host = (/^(.*):\d+$/.exec(a) as RegExpExecArray)[1] as string;
  return IPV4.test(host) || host.startsWith('[') ? null : 'Use an IP address such as 0.0.0.0:80 or [::]:443.';
}

export function pathPrefixProblem(p: string): string | null {
  if (!p.startsWith('/')) return "Must start with '/'.";
  if (p.length > 1 && p.endsWith('/')) return "Must not end with '/'.";
  if (/[^\x21-\x7e]|[?#%\\]/.test(p)) return "Printable ASCII without '?', '#', '%' or '\\'.";
  if (p.split('/').some((s) => s === '.' || s === '..')) return "No '.' or '..' segments.";
  return null;
}

/** The statuses whose answer sends the client to `Location` (a `respond` route has none). */
export const REDIRECT_STATUSES = [301, 302, 303, 307, 308] as const;
/** What the `redirect` and `redirect_https` actions may send. */
export const URL_REDIRECT_STATUSES = [301, 302, 307, 308] as const;
export const MAX_REDIRECT_URL_LEN = 2048;

/** An origin as the gateway reads it: http(s)://, a lower-case host or IP, an optional port. */
export function originProblem(o: string): string | null {
  const rest = o.startsWith('https://') ? o.slice(8) : o.startsWith('http://') ? o.slice(7) : null;
  if (rest === null) return 'Must start with https:// or http://.';
  let host: string | null;
  let port: string | null = null;
  if (rest.startsWith('[')) {
    const end = rest.indexOf(']');
    if (end < 0 || !isIpv6(rest.slice(1, end))) return 'Not a valid IPv6 address.';
    host = null;
    const after = rest.slice(end + 1);
    if (after.startsWith(':')) port = after.slice(1);
    else if (after !== '') return 'Not a valid IPv6 address.';
  } else {
    const c = rest.indexOf(':');
    host = c < 0 ? rest : rest.slice(0, c);
    if (c >= 0) port = rest.slice(c + 1);
  }
  if (host !== null && !IPV4.test(host) && !(isDnsName(host) && !host.includes('_'))) return 'The host must be a lower-case name or an IP address, such as example.com.';
  if (port !== null && !(/^[1-9]\d{0,4}$/.test(port) && Number(port) <= 65535)) return 'The port must be 1 to 65535.';
  return null;
}

/** A `redirect` action's target: the gateway's rules (crates/config `check_redirect_url`). */
export function redirectUrlProblem(to: string): string | null {
  if (!to) return 'Required: the address to send visitors to, such as https://example.com/new.';
  if (new TextEncoder().encode(to).length > MAX_REDIRECT_URL_LEN) return `At most ${MAX_REDIRECT_URL_LEN} bytes.`;
  if ([...to].some((c) => c.charCodeAt(0) <= 0x20 || c.charCodeAt(0) === 0x7f)) return 'No spaces or control characters.';
  if (/[^\x21-\x7e]/.test(to)) return 'ASCII only: percent-encode other characters.';
  if (to.includes('\\')) return 'No backslashes.';
  const rest = to.startsWith('https://') ? to.slice(8) : to.startsWith('http://') ? to.slice(7) : null;
  if (rest === null) return 'An absolute address starting with https:// or http://.';
  const end = rest.search(/[/?#]/);
  const authority = end < 0 ? rest : rest.slice(0, end);
  if (authority.includes('@')) return 'No user name or password in the address.';
  return originProblem(to.slice(0, to.length - rest.length + authority.length));
}

export function absolutePathProblem(p: string): string | null {
  if (!p) return 'Required.';
  return p.startsWith('/') ? null : 'Must be an absolute path.';
}

export type Errors<K extends string> = Partial<Record<K, string>>;
export const hasErrors = (e: Record<string, unknown>) => Object.values(e).some(Boolean);

function set<K extends string>(e: Errors<K>, k: K, v: string | null) {
  if (v) e[k] = v;
}

// ---- forms -------------------------------------------------------------------------------

export interface RouteForm {
  id: string;
  tenant: string;
  hosts: string[];
  path_prefix: string;
  listeners: string[];
  action: 'forward' | 'redirect_https' | 'redirect' | 'respond' | 'static' | 'php' | string;
  upstream: string;
  status: string;
  /** The `redirect` action's target and whether the request's query goes along. */
  to?: string;
  keep_query?: boolean;
  root: string;
  fpm: string;
  /** The `ai` action's `models` (every model the route's tenant may use when empty). */
  ai_models?: string[];
}
export type RouteErrors = Errors<'id' | 'tenant' | 'hosts' | 'path_prefix' | 'listeners' | 'upstream' | 'status' | 'to' | 'keep_query' | 'root' | 'fpm'>;

export function validateRoute(f: RouteForm, ctx: { otherIds: string[]; listeners: string[]; upstreams: string[] }): RouteErrors {
  const e: RouteErrors = {};
  set(e, 'id', uniqueIdProblem(f.id, ctx.otherIds, 'route'));
  set(e, 'tenant', f.tenant.trim() ? null : 'Required.');
  set(e, 'hosts', hostsProblem(f.hosts, { allowCatchAll: true }));
  set(e, 'path_prefix', pathPrefixProblem(f.path_prefix));
  if (f.listeners.length === 0) e.listeners = 'Pick at least one listener.';
  else {
    const missing = f.listeners.find((l) => !ctx.listeners.includes(l));
    if (missing) e.listeners = `There is no listener named '${missing}'.`;
  }
  if (f.action === 'forward') {
    if (!f.upstream) e.upstream = 'Pick an upstream.';
    else if (!ctx.upstreams.includes(f.upstream)) e.upstream = `There is no upstream '${f.upstream}'.`;
  }
  const n = Number(f.status);
  const given = f.status.trim() !== '';
  if (f.action === 'respond') {
    if (!given) e.status = 'Required.';
    else if (!(Number.isInteger(n) && n >= 200 && n <= 599)) e.status = 'A status between 200 and 599.';
    else if ((REDIRECT_STATUSES as readonly number[]).includes(n)) e.status = `${n} is a redirect, and an answer sends no address to go to. Choose “Redirect to a URL” as the action.`;
  }
  if ((f.action === 'redirect_https' || f.action === 'redirect') && given && !(URL_REDIRECT_STATUSES as readonly number[]).includes(n)) e.status = 'A redirect status: 301, 302, 307 or 308.';
  if (f.action === 'redirect') {
    const to = (f.to ?? '').trim();
    set(e, 'to', redirectUrlProblem(to));
    if (!e.to && f.keep_query && to.includes('#')) e.keep_query = 'The query would land after the “#” part of the address. Remove the fragment or this option.';
  }
  if (f.action === 'static' || f.action === 'php') set(e, 'root', absolutePathProblem(f.root));
  if (f.action === 'php') set(e, 'fpm', f.fpm.trim() ? null : 'Required: unix:/run/php/fpm.sock or host:port.');
  return e;
}

/** The filled-in lines of a text field. */
export const lines = (text: string): string[] =>
  text
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l !== '');

/** The keys of consistent hash that need a name. */
export const HASH_NAMED: ReadonlySet<string> = new Set(['header', 'cookie', 'query']);

export interface UpstreamForm {
  id: string;
  tenant: string;
  targets: { address: string; weight: string }[];
  balancing: string;
  /** What consistent hash goes by, and the name of the header, cookie or parameter. */
  hash_by: string;
  hash_name: string;
  /** Visitors stay on a target by cookie (`sticky`). */
  sticky_on: boolean;
  sticky_cookie: string;
  /** Seconds; empty: until the browser is closed. */
  sticky_age: string;
  /** How `https://` targets are recognized (`tls`); used only when there are some. */
  tls_name: string;
  tls_ca: string;
  /** `sha256:` fingerprints, one per line. */
  tls_pins: string;
  tls_cert: string;
  tls_key: string;
  hc_enabled: boolean;
  hc_path: string;
  hc_interval_ms: string;
  /** Statuses of a healthy answer (`200`, `2xx, 401`); empty: 200 to 399. */
  hc_status: string;
  /** Text a healthy answer contains; empty: any. */
  hc_body: string;
}
export type UpstreamErrors = Errors<'id' | 'tenant' | 'targets' | 'tls_name' | 'tls_ca' | 'tls_pins' | 'tls_cert' | 'tls_key' | 'sticky_cookie' | 'sticky_age' | 'hash_name' | 'hc_path' | 'hc_interval_ms' | 'hc_status' | 'hc_body'> & { target?: Record<number, string> };

/** A list of statuses, classes and ranges as the gateway reads it. */
function statusesProblem(text: string): string | null {
  const parts = text.split(',').map((p) => p.trim());
  if (parts.length > 16) return 'At most 16.';
  const ok = (p: string): boolean => {
    if (/^[2-5]xx$/.test(p)) return true;
    const m = /^(\d{3})(?:\s*-\s*(\d{3}))?$/.exec(p);
    if (!m) return false;
    const lo = Number(m[1]);
    const hi = Number(m[2] ?? m[1]);
    return lo >= 200 && lo <= hi && hi <= 599;
  };
  return parts.every(ok) ? null : 'Statuses such as 200, 2xx or 200-299, separated by commas.';
}

export function validateUpstream(f: UpstreamForm, ctx: { otherIds: string[] }): UpstreamErrors {
  const e: UpstreamErrors = {};
  set(e, 'id', uniqueIdProblem(f.id, ctx.otherIds, 'upstream'));
  set(e, 'tenant', f.tenant.trim() ? null : 'Required.');
  if (f.targets.length === 0) e.targets = 'Add at least one target.';
  const per: Record<number, string> = {};
  const https = f.targets.some((t) => isHttpsTarget(t.address));
  f.targets.forEach((t, i) => {
    const p = targetProblem(t.address.trim()) ?? (https && !isHttpsTarget(t.address) ? 'Other targets are https://: all of them must be, or none.' : null);
    const w = t.weight.trim() === '' ? null : Number.isInteger(Number(t.weight)) && Number(t.weight) >= 1 && Number(t.weight) <= 1000 ? null : 'Weight is a whole number from 1 to 1000.';
    const dup = f.targets.findIndex((o) => o.address.trim() === t.address.trim()) !== i ? 'Listed twice.' : null;
    const msg = p ?? w ?? dup;
    if (msg) per[i] = msg;
  });
  if (Object.keys(per).length) e.target = per;
  if (https) {
    const name = f.tls_name.trim();
    if (name !== '' && !isDnsName(name) && !IPV4.test(name) && !isIpv6(name)) e.tls_name = 'A host name or an IP address, without a port.';
    const ca = f.tls_ca;
    if (ca.includes('PRIVATE KEY-----')) e.tls_ca = "This holds a private key. Paste only the authority's certificate.";
    else if (ca.trim() !== '' && !ca.includes('-----BEGIN CERTIFICATE-----')) e.tls_ca = 'Paste a PEM certificate (-----BEGIN CERTIFICATE-----).';
    const pins = lines(f.tls_pins);
    if (pins.length > 16) e.tls_pins = 'At most 16.';
    else if (pins.some((p) => !/^sha256:[0-9a-fA-F]{64}$/.test(p))) e.tls_pins = 'Each line is sha256: and 64 hex digits, without colons between them.';
    else if (pins.length && ca.trim() !== '') e.tls_pins = 'Fingerprints decide alone: clear these or the authority.';
    const cert = f.tls_cert.trim();
    const key = f.tls_key.trim();
    if (cert || key) {
      set(e, 'tls_cert', absolutePathProblem(cert));
      set(e, 'tls_key', absolutePathProblem(key));
    }
  }
  if (f.balancing === 'consistent_hash' && HASH_NAMED.has(f.hash_by)) {
    const n = f.hash_name.trim();
    if (f.hash_by === 'query' ? n === '' || n.length > 64 : !/^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$/.test(n)) e.hash_name = "1 to 64 letters, digits, '-', '_' or '.'.";
  }
  if (f.sticky_on) {
    const c = f.sticky_cookie.trim();
    if (c !== '' && !/^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$/.test(c)) e.sticky_cookie = "1 to 64 letters, digits, '-', '_' or '.'.";
    const a = Number(f.sticky_age);
    if (f.sticky_age.trim() !== '' && !(Number.isInteger(a) && a >= 1 && a <= 31_536_000)) e.sticky_age = '1 to 31536000 seconds (a year).';
  }
  if (f.hc_enabled) {
    set(e, 'hc_path', pathPrefixProblem(f.hc_path));
    const n = Number(f.hc_interval_ms);
    if (f.hc_interval_ms.trim() !== '' && !(Number.isInteger(n) && n >= 100)) e.hc_interval_ms = 'Milliseconds, at least 100.';
    if (f.hc_status.trim() !== '') set(e, 'hc_status', statusesProblem(f.hc_status));
    if (new TextEncoder().encode(f.hc_body).length > 256) e.hc_body = 'At most 256 bytes.';
  }
  return e;
}

export interface CertificateForm {
  name: string;
  hosts: string[];
  cert_path: string;
  key_path: string;
  default: boolean;
}
export type CertificateErrors = Errors<'name' | 'hosts' | 'cert_path' | 'key_path'>;

export function validateCertificate(f: CertificateForm, ctx: { otherNames: string[]; otherHosts: string[] }): CertificateErrors {
  const e: CertificateErrors = {};
  set(e, 'name', uniqueIdProblem(f.name, ctx.otherNames, 'certificate'));
  const hp = hostsProblem(f.hosts, { required: !f.default });
  set(e, 'hosts', hp);
  if (!hp) {
    const clash = f.hosts.find((h) => ctx.otherHosts.includes(h));
    if (clash) e.hosts = `'${clash}' is served by another certificate.`;
  }
  set(e, 'cert_path', absolutePathProblem(f.cert_path));
  set(e, 'key_path', absolutePathProblem(f.key_path));
  return e;
}

export interface ListenerForm {
  name: string;
  address: string;
  protocol: string;
}
export type ListenerErrors = Errors<'name' | 'address' | 'protocol'>;

export function validateListener(f: ListenerForm, ctx: { otherNames: string[]; otherAddresses: string[] }): ListenerErrors {
  const e: ListenerErrors = {};
  set(e, 'name', uniqueIdProblem(f.name, ctx.otherNames, 'listener'));
  set(e, 'address', socketProblem(f.address.trim()) ?? (ctx.otherAddresses.includes(f.address.trim()) ? 'Another listener already uses this address.' : null));
  if (!['http', 'https', 'tcp'].includes(f.protocol)) e.protocol = 'Pick a protocol.';
  return e;
}

export interface SiteForm {
  domains: string[];
  targets: string[];
  listeners: string[];
  tenant: string;
}
export type SiteErrors = Errors<'domains' | 'targets' | 'listeners' | 'tenant'>;

export function validateSite(f: SiteForm, ctx: { listeners: string[]; usedHosts: string[] }): SiteErrors {
  const e: SiteErrors = {};
  const hp = hostsProblem(f.domains);
  set(e, 'domains', hp);
  if (!hp && f.domains.some((d) => d === '*')) e.domains = "'*' is not a domain.";
  if (!e.domains) {
    const taken = f.domains.find((d) => ctx.usedHosts.includes(d));
    if (taken) e.domains = `'${taken}' already has a route. Edit that route instead.`;
  }
  if (f.targets.length === 0) e.targets = 'Add at least one target address.';
  else {
    for (const t of f.targets) {
      const p = targetProblem(t);
      if (p) {
        e.targets = `${t}: ${p}`;
        break;
      }
    }
    const dup = f.targets.find((t, i) => f.targets.indexOf(t) !== i);
    if (!e.targets && dup) e.targets = `'${dup}' is listed twice.`;
  }
  if (f.listeners.length === 0) e.listeners = 'Pick at least one listener.';
  else if (f.listeners.some((l) => !ctx.listeners.includes(l))) e.listeners = 'Unknown listener.';
  set(e, 'tenant', f.tenant.trim() ? null : 'Required.');
  return e;
}
