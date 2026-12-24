// Limits, the response cache and the cluster: conversions between the document and the forms,
// and the gateway's own checks (crates/config, `limits`, `cache`, `cluster`). A field left
// empty means "the gateway's default" and is not written, so a document only carries what
// was chosen. Fields the forms do not know stay on the object (`merge` keeps them).
import { isObject, merge, strs, type Item } from './gwconfig';
import { absolutePathProblem, socketProblem, splitList, type Errors } from './validation';

// ---- numbers and units ---------------------------------------------------------------------

export const SIZE_UNITS = ['B', 'KiB', 'MiB', 'GiB', 'TiB'] as const;
export type SizeUnit = (typeof SIZE_UNITS)[number];
const UNIT_BYTES: Record<SizeUnit, number> = { B: 1, KiB: 1024, MiB: 1024 ** 2, GiB: 1024 ** 3, TiB: 1024 ** 4 };

/** A size as typed: a number (possibly fractional) and its unit. Empty `value`: the default. */
export interface SizeField {
  value: string;
  unit: SizeUnit;
}

/** The largest unit that divides `bytes` evenly, so a stored value reads back exactly. */
export function sizeToField(bytes: unknown, fallback: SizeUnit): SizeField {
  if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes < 0) return { value: '', unit: fallback };
  if (bytes === 0) return { value: '0', unit: fallback };
  for (const u of [...SIZE_UNITS].reverse()) if (bytes % UNIT_BYTES[u] === 0) return { value: String(bytes / UNIT_BYTES[u]), unit: u };
  return { value: String(bytes), unit: 'B' };
}

/** Bytes for a size field: `undefined` when empty, `NaN` when not a whole number of bytes. */
export function fieldToBytes(s: SizeField): number | undefined {
  const t = s.value.trim();
  if (t === '') return undefined;
  if (!/^\d+(\.\d+)?$/.test(t)) return Number.NaN;
  const bytes = Number(t) * UNIT_BYTES[s.unit];
  return Number.isInteger(bytes) ? bytes : Number.NaN;
}

export function formatBytes(n: number): string {
  const f = sizeToField(n, 'MiB');
  return `${f.value} ${f.unit}`;
}


/** Milliseconds as seconds ("10", "0.5"); empty when absent. */
export const msToSeconds = (ms: unknown): string => (typeof ms === 'number' && Number.isFinite(ms) ? String(ms / 1000) : '');

/** Seconds as typed to milliseconds: `undefined` when empty, `NaN` when not a whole number of ms. */
export function secondsToMs(s: string): number | undefined {
  const t = s.trim();
  if (t === '') return undefined;
  if (!/^\d+(\.\d+)?$/.test(t)) return Number.NaN;
  const ms = Math.round(Number(t) * 1000 * 1e6) / 1e6;
  return Number.isInteger(ms) ? ms : Number.NaN;
}

const count = (v: unknown): string => (typeof v === 'number' ? String(v) : '');
/** `undefined` when empty, `NaN` when not a non-negative whole number. */
function wholeNumber(s: string): number | undefined {
  const t = s.trim();
  if (t === '') return undefined;
  return /^\d+$/.test(t) ? Number(t) : Number.NaN;
}

function check(e: Record<string, string>, key: string, n: number | undefined, min: number, max: number, unit: (x: number) => string, what: string) {
  if (n === undefined) return;
  if (Number.isNaN(n)) e[key] = `${what} must be a whole number.`;
  else if (n < min || n > max) e[key] = `Between ${unit(min)} and ${unit(max)}.`;
}

// ---- limits --------------------------------------------------------------------------------

/** Protection profiles (`limits.protection`, a route's or upstream's `limits.protection`). */
export const PROTECTIONS = ['off', 'standard', 'adaptive'] as const;
export type Protection = (typeof PROTECTIONS)[number];
/** What each profile fills in (crates/config `Protection`), for hints. */
export const PROFILE_VALUES = {
  route: { max_in_flight: 2048, max_queue: 256 },
  upstream: { max_connections: 1024, max_queue: 512 },
  tenant_in_flight: 4096,
  total_connections: 50_000,
  requests_per_client: 256,
} as const;
/** `''`: not set (the next level decides). */
export const protectionOf = (v: unknown): Protection | '' => (PROTECTIONS as readonly unknown[]).includes(v) ? (v as Protection) : '';

/** Memory shedding as chosen: `profile` leaves `memory_shedding` out (on only with `adaptive`). */
export type MemoryChoice = 'profile' | 'on' | 'off';

export interface LimitsForm {
  protection: Protection | '';
  max_connections: string;
  max_in_flight_per_tenant: string;
  memory: MemoryChoice;
  memory_high_percent: string;
  memory_low_percent: string;
  max_connections_per_listener: string;
  max_connections_per_client: string;
  max_requests_per_client: string;
  max_request_headers: string;
  max_request_body_bytes: SizeField;
  request_header_timeout_ms: string;
  tls_handshake_timeout_ms: string;
  request_body_idle_timeout_ms: string;
  request_body_timeout_ms: string;
  min_request_body_rate: string;
  idle_connection_timeout_ms: string;
  client_write_timeout_ms: string;
}
export type LimitsErrors = Errors<keyof LimitsForm>;

/** The gateway's defaults (crates/config), shown as placeholders and used to avoid writing them. */
export const LIMIT_DEFAULTS = {
  max_connections_per_listener: 10_000,
  max_connections_per_client: 256,
  max_request_headers: 100,
  max_request_body_bytes: 100 * 1024 * 1024,
  request_header_timeout_ms: 10_000,
  tls_handshake_timeout_ms: 10_000,
  request_body_idle_timeout_ms: 30_000,
  request_body_timeout_ms: 600_000,
  min_request_body_rate: 1_024,
  idle_connection_timeout_ms: 75_000,
  client_write_timeout_ms: 60_000,
} as const;

/** Allowed ranges, inclusive (`validate` in crates/config). */
export const LIMIT_RANGES = {
  max_connections: [0, 10_000_000],
  max_in_flight_per_tenant: [0, 1_000_000],
  memory_high_percent: [2, 99],
  memory_low_percent: [1, 98],
  max_connections_per_listener: [1, 1_000_000],
  max_connections_per_client: [0, 1_000_000],
  max_requests_per_client: [0, 1_000_000],
  max_request_headers: [8, 1_000],
  max_request_body_bytes: [0, 2 ** 40],
  request_header_timeout_ms: [100, 600_000],
  tls_handshake_timeout_ms: [100, 600_000],
  request_body_idle_timeout_ms: [100, 3_600_000],
  request_body_timeout_ms: [1_000, 86_400_000],
  min_request_body_rate: [0, 1 << 30],
  // 0 (off) is allowed besides the range.
  idle_connection_timeout_ms: [100, 86_400_000],
  client_write_timeout_ms: [100, 86_400_000],
} as const;

export function limitsToForm(l: Item | null): LimitsForm {
  const o = l ?? {};
  const m = isObject(o.memory_shedding) ? o.memory_shedding : null;
  return {
    protection: protectionOf(o.protection),
    max_connections: count(o.max_connections),
    max_in_flight_per_tenant: count(o.max_in_flight_per_tenant),
    memory: m === null ? 'profile' : m.enabled === false ? 'off' : 'on',
    memory_high_percent: count(m?.high_percent),
    memory_low_percent: count(m?.low_percent),
    max_connections_per_listener: count(o.max_connections_per_listener),
    max_connections_per_client: count(o.max_connections_per_client),
    max_requests_per_client: count(o.max_requests_per_client),
    max_request_headers: count(o.max_request_headers),
    max_request_body_bytes: sizeToField(o.max_request_body_bytes, 'MiB'),
    request_header_timeout_ms: msToSeconds(o.request_header_timeout_ms),
    tls_handshake_timeout_ms: msToSeconds(o.tls_handshake_timeout_ms),
    request_body_idle_timeout_ms: msToSeconds(o.request_body_idle_timeout_ms),
    request_body_timeout_ms: msToSeconds(o.request_body_timeout_ms),
    min_request_body_rate: count(o.min_request_body_rate),
    idle_connection_timeout_ms: msToSeconds(o.idle_connection_timeout_ms),
    client_write_timeout_ms: msToSeconds(o.client_write_timeout_ms),
  };
}

const plain = (n: number) => n.toLocaleString('en-US').replaceAll(',', '');
const secs = (ms: number) => `${ms / 1000} s`;

export function validateLimits(f: LimitsForm): LimitsErrors {
  const e: Record<string, string> = {};
  const R = LIMIT_RANGES;
  for (const k of ['max_connections', 'max_in_flight_per_tenant', 'max_connections_per_listener', 'max_connections_per_client', 'max_requests_per_client', 'max_request_headers', 'min_request_body_rate'] as const) {
    check(e, k, wholeNumber(f[k]), R[k][0], R[k][1], plain, 'It');
  }
  for (const k of ['request_header_timeout_ms', 'tls_handshake_timeout_ms', 'request_body_idle_timeout_ms', 'request_body_timeout_ms'] as const) {
    check(e, k, secondsToMs(f[k]), R[k][0], R[k][1], secs, 'It');
  }
  // Timeouts where 0 turns the check off.
  for (const k of ['idle_connection_timeout_ms', 'client_write_timeout_ms'] as const) {
    const n = secondsToMs(f[k]);
    if (n !== 0) check(e, k, n, R[k][0], R[k][1], secs, 'It');
  }
  if (f.memory === 'on') {
    const high = wholeNumber(f.memory_high_percent);
    const low = wholeNumber(f.memory_low_percent);
    check(e, 'memory_high_percent', high, R.memory_high_percent[0], R.memory_high_percent[1], (n) => `${n} %`, 'It');
    check(e, 'memory_low_percent', low, R.memory_low_percent[0], R.memory_low_percent[1], (n) => `${n} %`, 'It');
    if (!e.memory_low_percent && !e.memory_high_percent && (low ?? 80) >= (high ?? 90)) e.memory_low_percent = 'Must be below the high mark.';
  }
  const body = fieldToBytes(f.max_request_body_bytes);
  check(e, 'max_request_body_bytes', body, R.max_request_body_bytes[0], R.max_request_body_bytes[1], (n) => (n === 0 ? '0' : formatBytes(n)), 'It');
  return e;
}

/** Writes a number unless it is empty, or it is the default and the document did not have it. */
function keep(original: Item | null, key: string, n: number | undefined, def: number): number | undefined {
  if (n === undefined) return undefined;
  if (n === def && original?.[key] === undefined) return undefined;
  return n;
}

/** The `limits` object, or `undefined` when nothing is set (and the document had none). */
export function formToLimits(original: Item | null, f: LimitsForm): Item | undefined {
  const D = LIMIT_DEFAULTS;
  const m = isObject(original?.memory_shedding) ? original.memory_shedding : null;
  const memory =
    f.memory === 'profile'
      ? undefined
      : f.memory === 'off'
        ? merge(m, { enabled: false })
        : merge(m, { enabled: undefined, high_percent: wholeNumber(f.memory_high_percent), low_percent: wholeNumber(f.memory_low_percent) });
  const out = merge(original, {
    protection: f.protection === '' || (f.protection === 'off' && original?.protection === undefined) ? undefined : f.protection,
    max_connections: wholeNumber(f.max_connections),
    max_in_flight_per_tenant: wholeNumber(f.max_in_flight_per_tenant),
    memory_shedding: memory,
    max_connections_per_listener: keep(original, 'max_connections_per_listener', wholeNumber(f.max_connections_per_listener), D.max_connections_per_listener),
    max_connections_per_client: keep(original, 'max_connections_per_client', wholeNumber(f.max_connections_per_client), D.max_connections_per_client),
    // Empty: left to the profile (256 under one, else off), like `max_connections`.
    max_requests_per_client: wholeNumber(f.max_requests_per_client),
    max_request_headers: keep(original, 'max_request_headers', wholeNumber(f.max_request_headers), D.max_request_headers),
    max_request_body_bytes: keep(original, 'max_request_body_bytes', fieldToBytes(f.max_request_body_bytes), D.max_request_body_bytes),
    request_header_timeout_ms: keep(original, 'request_header_timeout_ms', secondsToMs(f.request_header_timeout_ms), D.request_header_timeout_ms),
    tls_handshake_timeout_ms: keep(original, 'tls_handshake_timeout_ms', secondsToMs(f.tls_handshake_timeout_ms), D.tls_handshake_timeout_ms),
    request_body_idle_timeout_ms: keep(original, 'request_body_idle_timeout_ms', secondsToMs(f.request_body_idle_timeout_ms), D.request_body_idle_timeout_ms),
    request_body_timeout_ms: keep(original, 'request_body_timeout_ms', secondsToMs(f.request_body_timeout_ms), D.request_body_timeout_ms),
    min_request_body_rate: keep(original, 'min_request_body_rate', wholeNumber(f.min_request_body_rate), D.min_request_body_rate),
    idle_connection_timeout_ms: keep(original, 'idle_connection_timeout_ms', secondsToMs(f.idle_connection_timeout_ms), D.idle_connection_timeout_ms),
    client_write_timeout_ms: keep(original, 'client_write_timeout_ms', secondsToMs(f.client_write_timeout_ms), D.client_write_timeout_ms),
  });
  return Object.keys(out).length === 0 && original === null ? undefined : out;
}

// ---- cache ---------------------------------------------------------------------------------

export const CACHE_DEFAULTS = { memory_bytes: 64 * 1024 ** 2, max_object_bytes: 8 * 1024 ** 2, disk_max_bytes: 1024 ** 3 } as const;
const MIB = 1024 ** 2;
const TIB = 1024 ** 4;

export interface CacheForm {
  enabled: boolean;
  memory: SizeField;
  max_object: SizeField;
  disk_enabled: boolean;
  disk_path: string;
  disk_max: SizeField;
}
export type CacheErrors = Errors<'memory' | 'max_object' | 'disk_path' | 'disk_max' | 'enabled'>;

export function cacheToForm(c: Item | null): CacheForm {
  const disk = isObject(c?.disk) ? c.disk : null;
  return {
    enabled: c !== null,
    memory: sizeToField(c?.memory_bytes, 'MiB'),
    max_object: sizeToField(c?.max_object_bytes, 'MiB'),
    disk_enabled: disk !== null,
    disk_path: typeof disk?.path === 'string' ? disk.path : '',
    disk_max: sizeToField(disk?.max_bytes, 'GiB'),
  };
}

/** `routesUsingCache`: routes that opt in with `middlewares.cache`; the gateway rejects them without a cache. */
export function validateCache(f: CacheForm, ctx: { routesUsingCache: string[] }): CacheErrors {
  const e: CacheErrors = {};
  if (!f.enabled) {
    if (ctx.routesUsingCache.length) e.enabled = `Routes still use the cache middleware: ${ctx.routesUsingCache.join(', ')}. Remove it from them first.`;
    return e;
  }
  const mem = fieldToBytes(f.memory);
  const memory = mem ?? CACHE_DEFAULTS.memory_bytes;
  if (Number.isNaN(memory)) e.memory = 'Enter a number.';
  else if (memory < MIB || memory > TIB) e.memory = 'Between 1 MiB and 1 TiB.';
  const obj = fieldToBytes(f.max_object);
  const object = obj ?? CACHE_DEFAULTS.max_object_bytes;
  if (Number.isNaN(object)) e.max_object = 'Enter a number.';
  else if (object < 1) e.max_object = 'At least 1 byte.';
  else if (!e.memory && object > memory / 4) e.max_object = `At most a quarter of the memory (${formatBytes(Math.floor(memory / 4))}).`;
  if (f.disk_enabled) {
    const path = f.disk_path.trim();
    if (absolutePathProblem(path)) e.disk_path = absolutePathProblem(path) ?? '';
    else if (new TextEncoder().encode(path).length > 1_024) e.disk_path = 'At most 1024 bytes.';
    const d = fieldToBytes(f.disk_max);
    const disk = d ?? CACHE_DEFAULTS.disk_max_bytes;
    if (Number.isNaN(disk)) e.disk_max = 'Enter a number.';
    else if (disk < 16 * MIB || disk > 16 * TIB) e.disk_max = 'Between 16 MiB and 16 TiB.';
  }
  return e;
}

/** The `cache` object, or `undefined` when the cache is off. */
export function formToCache(original: Item | null, f: CacheForm): Item | undefined {
  if (!f.enabled) return undefined;
  const diskPrev = isObject(original?.disk) ? original.disk : null;
  const disk = f.disk_enabled ? merge(diskPrev, { path: f.disk_path.trim(), max_bytes: keep(diskPrev, 'max_bytes', fieldToBytes(f.disk_max), CACHE_DEFAULTS.disk_max_bytes) }) : undefined;
  return merge(original, {
    memory_bytes: keep(original, 'memory_bytes', fieldToBytes(f.memory), CACHE_DEFAULTS.memory_bytes),
    max_object_bytes: keep(original, 'max_object_bytes', fieldToBytes(f.max_object), CACHE_DEFAULTS.max_object_bytes),
    disk,
  });
}

/** Ids of the routes that use the cache middleware. */
export function routesUsingCache(routes: readonly Item[]): string[] {
  return routes.filter((r) => isObject(r.middlewares) && r.middlewares.cache !== undefined && r.middlewares.cache !== null).map((r) => (typeof r.id === 'string' ? r.id : '?'));
}

// ---- cluster -------------------------------------------------------------------------------

export const MAX_CHALLENGE_PEERS = 16;

export interface ClusterForm {
  /** One address per line. */
  peers: string;
}
export type ClusterErrors = Errors<'peers'>;

export const clusterToForm = (c: Item | null): ClusterForm => ({ peers: strs(c ?? {}, 'challenge_peers').join('\n') });

/** True for 0.0.0.0, `[::]` and multicast addresses (the gateway wants a unicast peer). */
function unusableIp(addr: string): boolean {
  const host = (/^(.*):\d+$/.exec(addr)?.[1] ?? '').replace(/^\[|\]$/g, '').toLowerCase();
  if (host.includes(':')) return /^(0*:)+0*$/.test(host) || /^ff/.test(host);
  const first = Number(host.split('.')[0]);
  return host === '0.0.0.0' || (first >= 224 && first <= 239);
}

export function validateCluster(f: ClusterForm): ClusterErrors {
  const peers = splitList(f.peers);
  if (peers.length > MAX_CHALLENGE_PEERS) return { peers: `At most ${MAX_CHALLENGE_PEERS} peers.` };
  for (const [i, p] of peers.entries()) {
    const why = socketProblem(p) ?? (unusableIp(p) ? 'Must be a unicast address.' : null);
    if (why) return { peers: `${p}: ${why}` };
    if (peers.indexOf(p) !== i) return { peers: `${p} is listed twice.` };
  }
  return {};
}

/** The `cluster` object, or `undefined` when there are no peers. */
export function formToCluster(original: Item | null, f: ClusterForm): Item | undefined {
  const peers = splitList(f.peers);
  if (peers.length === 0) return undefined;
  return merge(original, { challenge_peers: peers });
}

// ---- country and network databases ----------------------------------------------------------

export interface GeoIpForm {
  /** Absolute path of the `.mmdb` file; empty: no country database. */
  database: string;
  /** The same for the file with AS numbers. */
  asn_database: string;
}
export type GeoIpErrors = Errors<'database' | 'asn_database'>;

export const geoipToForm = (g: Item | null): GeoIpForm => ({
  database: typeof g?.database === 'string' ? g.database : '',
  asn_database: typeof g?.asn_database === 'string' ? g.asn_database : '',
});

/** `countries` and `asns`: what filters by them; the gateway rejects those without a database. */
export function validateGeoIp(f: GeoIpForm, ctx: { countries: string[]; asns: string[] }): GeoIpErrors {
  const e: GeoIpErrors = {};
  for (const [k, users, what] of [['database', ctx.countries, 'country'], ['asn_database', ctx.asns, 'network']] as const) {
    const path = f[k].trim();
    if (path === '') {
      if (users.length) e[k] = `Still filtering by ${what}: ${users.join(', ')}. Remove the filter there first.`;
      continue;
    }
    const why = absolutePathProblem(path);
    if (why) e[k] = why;
    else if (new TextEncoder().encode(path).length > 1_024) e[k] = 'At most 1024 bytes.';
  }
  return e;
}

/** The `geoip` object, or `undefined` when no path is set. */
export function formToGeoIp(original: Item | null, f: GeoIpForm): Item | undefined {
  const [database, asn_database] = [f.database.trim(), f.asn_database.trim()];
  return database === '' && asn_database === '' ? undefined : merge(original, { database: database || undefined, asn_database: asn_database || undefined });
}

const routesWith = (routes: readonly Item[], k: string): string[] => routes.filter((r) => isObject(r.middlewares) && isObject(r.middlewares[k])).map((r) => (typeof r.id === 'string' ? r.id : '?'));

/** Ids of the routes that filter by country. */
export const routesUsingCountries = (routes: readonly Item[]): string[] => routesWith(routes, 'countries');

/** What names AS numbers: ids of routes, and the blocked visitors. */
export function usingAsns(doc: Item): string[] {
  const b = isObject(doc.blocklist) && Array.isArray(doc.blocklist.asns) && doc.blocklist.asns.length ? ['Blocked visitors'] : [];
  return [...routesWith(Array.isArray(doc.routes) ? doc.routes.filter(isObject) : [], 'asn'), ...b];
}
