// A route's retry policy and traffic mirror (`routes[].retry`, `routes[].mirror`, crates/config
// `RetryPolicy`, `MirrorPolicy`). Only forward routes have them. Empty fields are not written,
// so the gateway's defaults apply; unknown fields of the stored objects stay.
import { merge, type Item } from './gwconfig';
import { msToSeconds, secondsToMs } from './settings';
import type { Errors } from './validation';

export const RETRY_METHODS = ['GET', 'HEAD', 'OPTIONS', 'PUT', 'DELETE'] as const;
export const MIRROR_METHODS = ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'] as const;
const READS = ['GET', 'HEAD', 'OPTIONS'];
/** Never copied to a mirror, whatever the policy says (crates/config `MIRROR_ALWAYS_EXCLUDED`). */
export const MIRROR_NEVER_COPIED = ['authorization', 'cookie', 'proxy-authorization', 'x-api-key', 'x-auth-token'] as const;

export interface TrafficForm {
  retry: boolean;
  attempts: string;
  retryMethods: string[];
  onConnect: boolean;
  onTimeout: boolean;
  /** Comma- or space-separated status codes. */
  statuses: string;
  /** Seconds. */
  perTry: string;
  /** Seconds. */
  deadline: string;
  budget: string;
  minPerSecond: string;
  mirror: boolean;
  upstream: string;
  percent: string;
  mirrorMethods: string[];
  allowWrites: boolean;
  body: boolean;
  maxBody: string;
  includeQuery: boolean;
  /** Further headers not copied, comma- or space-separated. */
  exclude: string;
  /** Seconds. */
  timeout: string;
  maxInFlight: string;
}
export type TrafficErrors = Errors<keyof TrafficForm>;

const obj = (v: unknown): Item => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Item) : {});
const num = (v: unknown): string => (typeof v === 'number' ? String(v) : '');
const strings = (v: unknown, fallback: readonly string[]): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [...fallback]);
const words = (s: string): string[] => s.split(/[\s,]+/).map((w) => w.trim()).filter(Boolean);
function whole(s: string): number | undefined {
  const t = s.trim();
  if (t === '') return undefined;
  return /^\d+$/.test(t) ? Number(t) : Number.NaN;
}
const outside = (n: number | undefined, lo: number, hi: number) => n !== undefined && (Number.isNaN(n) || n < lo || n > hi);

export function trafficToForm(route: Item | null): TrafficForm {
  const r = obj(route?.retry);
  const m = obj(route?.mirror);
  return {
    retry: !!route && route.retry !== undefined && route.retry !== null,
    attempts: num(r.attempts),
    retryMethods: strings(r.methods, READS),
    onConnect: r.on_connect_failure !== false,
    onTimeout: r.on_timeout === true,
    statuses: Array.isArray(r.statuses) ? r.statuses.join(', ') : '',
    perTry: msToSeconds(r.per_try_timeout_ms),
    deadline: msToSeconds(r.deadline_ms),
    budget: num(r.budget_percent),
    minPerSecond: num(r.min_retries_per_second),
    mirror: !!route && route.mirror !== undefined && route.mirror !== null,
    upstream: typeof m.upstream === 'string' ? m.upstream : '',
    // A new mirror starts at 10 %: a value the operator sees, not a placeholder.
    percent: m.percent === undefined ? '10' : num(m.percent),
    mirrorMethods: strings(m.methods, ['GET', 'HEAD']),
    allowWrites: m.allow_writes === true,
    body: m.body === true,
    maxBody: num(m.max_body_bytes),
    includeQuery: m.include_query === true,
    exclude: Array.isArray(m.exclude_headers) ? m.exclude_headers.join(', ') : '',
    timeout: msToSeconds(m.timeout_ms),
    maxInFlight: num(m.max_in_flight),
  };
}

/** The same limits the gateway checks (crates/config `retry_and_mirror`). */
export function validateTraffic(f: TrafficForm, ctx: { upstream: string; upstreams: { id: string; tenant: string }[]; tenant: string }): TrafficErrors {
  const e: Record<string, string> = {};
  if (f.retry) {
    if (outside(whole(f.attempts), 2, 5)) e.attempts = 'Between 2 and 5 attempts in all.';
    if (f.retryMethods.length === 0) e.retryMethods = 'Pick at least one method.';
    const codes = words(f.statuses);
    const bad = codes.find((c) => !/^\d{3}$/.test(c) || !(c === '429' || (Number(c) >= 500 && Number(c) <= 599)));
    if (bad) e.statuses = `${bad}: only 429 and 500-599 can be retried.`;
    else if (codes.length > 16) e.statuses = 'At most 16 statuses.';
    const perTry = secondsToMs(f.perTry);
    if (outside(perTry, 100, 60_000)) e.perTry = 'Between 0.1 and 60 s.';
    else if (f.onTimeout && perTry === undefined) e.perTry = 'Needed to retry slow attempts.';
    if (outside(secondsToMs(f.deadline), 100, 300_000)) e.deadline = 'Between 0.1 and 300 s.';
    if (outside(whole(f.budget), 1, 100)) e.budget = 'A share from 1 to 100 %.';
    if (outside(whole(f.minPerSecond), 0, 1000)) e.minPerSecond = 'From 0 to 1000.';
    if (!f.onConnect && !f.onTimeout && codes.length === 0 && !e.statuses) e.statuses = 'Retries nothing: list statuses or turn on a reason above.';
  }
  if (f.mirror) {
    const up = ctx.upstreams.find((u) => u.id === f.upstream);
    if (f.upstream === '') e.upstream = 'Pick the upstream that gets the copies.';
    else if (f.upstream === ctx.upstream) e.upstream = "Must differ from the route's own upstream.";
    else if (!up) e.upstream = `No upstream ${f.upstream}.`;
    else if (ctx.tenant !== '' && up.tenant !== ctx.tenant) e.upstream = `Belongs to tenant ${up.tenant}, not ${ctx.tenant}.`;
    const p = whole(f.percent);
    if (p === undefined || outside(p, 1, 100)) e.percent = 'A share from 1 to 100 %.';
    if (f.mirrorMethods.length === 0) e.mirrorMethods = 'Pick at least one method.';
    else if (!f.allowWrites && f.mirrorMethods.some((m) => !READS.includes(m))) e.mirrorMethods = 'Writes go to the mirror only with "Allow writes".';
    if (outside(whole(f.maxBody), 1, 1_048_576)) e.maxBody = 'From 1 to 1048576 bytes.';
    if (outside(secondsToMs(f.timeout), 100, 30_000)) e.timeout = 'Between 0.1 and 30 s.';
    if (outside(whole(f.maxInFlight), 1, 1024)) e.maxInFlight = 'From 1 to 1024.';
    const ex = words(f.exclude);
    if (ex.some((h) => !/^[a-z0-9_-]+$/.test(h))) e.exclude = 'Lower-case header names.';
    else if (ex.length > 64) e.exclude = 'At most 64 headers.';
  }
  return e;
}

/** The route's `retry` and `mirror` fields: `undefined` removes them. */
export function formToTraffic(route: Item | null, f: TrafficForm): { retry: Item | undefined; mirror: Item | undefined } {
  const retry = f.retry
    ? merge(obj(route?.retry), {
        attempts: whole(f.attempts),
        methods: f.retryMethods,
        on_connect_failure: f.onConnect,
        on_timeout: f.onTimeout,
        statuses: words(f.statuses).map(Number),
        per_try_timeout_ms: secondsToMs(f.perTry),
        deadline_ms: secondsToMs(f.deadline),
        budget_percent: whole(f.budget),
        min_retries_per_second: whole(f.minPerSecond),
      })
    : undefined;
  const mirror = f.mirror
    ? merge(obj(route?.mirror), {
        upstream: f.upstream,
        percent: whole(f.percent),
        methods: f.mirrorMethods,
        allow_writes: f.allowWrites || undefined,
        body: f.body || undefined,
        max_body_bytes: f.body ? whole(f.maxBody) : undefined,
        include_query: f.includeQuery || undefined,
        exclude_headers: words(f.exclude).length ? words(f.exclude) : undefined,
        timeout_ms: secondsToMs(f.timeout),
        max_in_flight: whole(f.maxInFlight),
      })
    : undefined;
  return { retry, mirror };
}

/** One line for the routes table: what the route retries and copies. */
export function trafficSummary(route: Item): string {
  const parts: string[] = [];
  const r = obj(route.retry);
  if (route.retry) parts.push(`retry ×${typeof r.attempts === 'number' ? r.attempts : 2}`);
  const m = obj(route.mirror);
  if (route.mirror && typeof m.upstream === 'string') parts.push(`mirror ${typeof m.percent === 'number' ? m.percent : '?'} % → ${m.upstream}`);
  return parts.join(', ');
}
