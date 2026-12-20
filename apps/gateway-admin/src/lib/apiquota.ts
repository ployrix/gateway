// API Gateway quotas and rate limits (docs/CONFIGURATION.md §6 `rate_limit`, §11b Quota):
// form state for a consumer's or key's quota and a consumer's own rate limit, the PATCH value
// the panel API expects (absent = unchanged, null = removed, an object = replaced), and the
// live usage of `GET /api-gateway/quotas` shaped for meters.

/** Requests per calendar window (UTC). At least one window when set on a consumer or key. */
export interface Quota {
  per_minute?: number;
  per_hour?: number;
  per_day?: number;
  per_month?: number;
}
/** A token bucket: `average` requests per `period_seconds`, bursts up to `burst`. */
export interface RateLimit {
  average: number;
  burst: number;
  period_seconds: number;
  key?: RateLimitKey;
}
export type RateLimitKey = 'ip' | 'consumer' | 'api_key' | 'subject';

export const WINDOWS = ['minute', 'hour', 'day', 'month'] as const;
export type QuotaWindow = (typeof WINDOWS)[number];
const FIELD: Record<QuotaWindow, keyof Quota> = { minute: 'per_minute', hour: 'per_hour', day: 'per_day', month: 'per_month' };
export const WINDOW_LABEL: Record<QuotaWindow, string> = { minute: 'Per minute', hour: 'Per hour', day: 'Per day', month: 'Per month' };
export const MAX_QUOTA = 1_000_000_000_000;
export const MAX_RATE = 1_000_000;

// ---- quota form ----------------------------------------------------------------------------

/** One text box per window; empty means "no limit in this window". */
export type QuotaForm = Record<QuotaWindow, string>;

export const emptyQuotaForm = (): QuotaForm => ({ minute: '', hour: '', day: '', month: '' });

export function quotaToForm(q: Quota | null | undefined): QuotaForm {
  const f = emptyQuotaForm();
  for (const w of WINDOWS) {
    const v = q?.[FIELD[w]];
    if (typeof v === 'number') f[w] = String(v);
  }
  return f;
}

/** The quota the form describes, or null when every window is empty. Call after validating. */
export function formToQuota(f: QuotaForm): Quota | null {
  const q: Quota = {};
  for (const w of WINDOWS) if (f[w].trim() !== '') q[FIELD[w]] = Number(f[w].trim());
  return Object.keys(q).length ? q : null;
}

const wholeIn = (s: string, lo: number, hi: number) => /^\d+$/.test(s) && Number(s) >= lo && Number(s) <= hi;

/** Errors by window (`minute`, ...), as the gateway checks them. */
export function validateQuota(f: QuotaForm): Record<string, string> {
  const e: Record<string, string> = {};
  for (const w of WINDOWS) {
    const v = f[w].trim();
    if (v !== '' && !wholeIn(v, 1, MAX_QUOTA)) e[w] = 'A whole number from 1 to 10^12.';
  }
  return e;
}

/** A longer window that allows fewer requests than a shorter one (allowed, but likely a slip). */
export function quotaNotice(f: QuotaForm): string {
  const set = WINDOWS.filter((w) => wholeIn(f[w].trim(), 1, MAX_QUOTA));
  for (let i = 1; i < set.length; i++) {
    const a = set[i - 1] as QuotaWindow;
    const b = set[i] as QuotaWindow;
    if (Number(f[b]) < Number(f[a])) return `The ${b} limit is lower than the ${a} limit, so the ${a} limit is never reached.`;
  }
  return '';
}

const sameQuota = (a: Quota | null | undefined, b: Quota | null) => JSON.stringify(normalize(a ?? null)) === JSON.stringify(normalize(b));
function normalize(q: Quota | null): Quota | null {
  if (!q) return null;
  const out: Quota = {};
  for (const w of WINDOWS) if (typeof q[FIELD[w]] === 'number') out[FIELD[w]] = q[FIELD[w]];
  return Object.keys(out).length ? out : null;
}

/**
 * The `quota` of a PATCH: `undefined` when nothing changed (left out of the body), `null` to
 * remove the quota, or the new quota.
 */
export function quotaPatch(before: Quota | null | undefined, f: QuotaForm): Quota | null | undefined {
  const next = formToQuota(f);
  if (sameQuota(before, next)) return undefined;
  return next;
}

/** "100/min · 10,000/day" for lists; '' when there is no quota. */
export function quotaSummary(q: Quota | null | undefined): string {
  if (!q) return '';
  const short: Record<QuotaWindow, string> = { minute: 'min', hour: 'h', day: 'day', month: 'month' };
  return WINDOWS.filter((w) => typeof q[FIELD[w]] === 'number')
    .map((w) => `${(q[FIELD[w]] as number).toLocaleString('en-US')}/${short[w]}`)
    .join(' · ');
}

// ---- consumer rate limit -------------------------------------------------------------------

export interface RateForm {
  on: boolean;
  average: string;
  burst: string;
  period: string;
}

export function rateToForm(r: RateLimit | null | undefined): RateForm {
  return r ? { on: true, average: String(r.average), burst: String(r.burst), period: r.period_seconds === 1 ? '' : String(r.period_seconds) } : { on: false, average: '', burst: '', period: '' };
}

export function validateRate(f: RateForm): Record<string, string> {
  const e: Record<string, string> = {};
  if (!f.on) return e;
  if (!wholeIn(f.average.trim(), 1, MAX_RATE)) e.average = '1 to 1,000,000 requests.';
  if (!wholeIn(f.burst.trim(), 1, MAX_RATE)) e.burst = '1 to 1,000,000 requests.';
  if (f.period.trim() !== '' && !wholeIn(f.period.trim(), 1, 3_600)) e.period = '1 to 3600 seconds.';
  return e;
}

export function formToRate(f: RateForm): RateLimit | null {
  if (!f.on) return null;
  return { average: Number(f.average.trim()), burst: Number(f.burst.trim()), period_seconds: f.period.trim() === '' ? 1 : Number(f.period.trim()) };
}

/** The `rate_limit` of a consumer PATCH, with the same absent / null / object meaning as `quotaPatch`. */
export function ratePatch(before: RateLimit | null | undefined, f: RateForm): RateLimit | null | undefined {
  const next = formToRate(f);
  const b = before ? { average: before.average, burst: before.burst, period_seconds: before.period_seconds ?? 1 } : null;
  if (JSON.stringify(b) === JSON.stringify(next)) return undefined;
  return next;
}

export const rateSummary = (r: RateLimit | null | undefined) => (r ? `${r.average.toLocaleString('en-US')} per ${r.period_seconds === 1 ? 'second' : `${r.period_seconds} s`}, burst ${r.burst.toLocaleString('en-US')}` : '');

// ---- usage (GET /api-gateway/quotas) -------------------------------------------------------

export interface QuotaWindowUsage {
  window: QuotaWindow;
  limit: number;
  used: number;
  remaining: number;
  /** Unix seconds the window ends and the counter starts again. */
  resets_at: number;
}
export interface QuotaUsageRow {
  kind: 'consumer' | 'key' | 'route';
  /** Consumer id, `consumer/key id` or `route/consumer`. */
  subject: string;
  windows: QuotaWindowUsage[];
}
export interface QuotaReport {
  now_unix: number;
  counters: number;
  quotas: QuotaUsageRow[];
}

export interface ConsumerUsage {
  consumer: QuotaWindowUsage[];
  /** Key id → windows. */
  keys: Record<string, QuotaWindowUsage[]>;
  /** Route id → this consumer's windows on that route's own quota. */
  routes: { route: string; windows: QuotaWindowUsage[] }[];
}

/** The rows of one consumer, by what they limit. */
export function usageFor(report: QuotaReport | null | undefined, consumer: string): ConsumerUsage {
  const out: ConsumerUsage = { consumer: [], keys: {}, routes: [] };
  for (const r of report?.quotas ?? []) {
    if (r.kind === 'consumer' && r.subject === consumer) out.consumer = r.windows;
    else if (r.kind === 'key' && r.subject.startsWith(`${consumer}/`)) out.keys[r.subject.slice(consumer.length + 1)] = r.windows;
    else if (r.kind === 'route' && r.subject.endsWith(`/${consumer}`)) out.routes.push({ route: r.subject.slice(0, -consumer.length - 1), windows: r.windows });
  }
  return out;
}

export type MeterTone = 'ok' | 'warn' | 'bad';

/** Share used (0..1, capped), its tone and the words a screen reader hears. */
export function meter(u: QuotaWindowUsage, now: number): { ratio: number; tone: MeterTone; text: string; resets: string } {
  const ratio = u.limit > 0 ? Math.min(1, u.used / u.limit) : 0;
  const tone: MeterTone = u.remaining <= 0 ? 'bad' : ratio >= 0.8 ? 'warn' : 'ok';
  const n = (x: number) => x.toLocaleString('en-US');
  return { ratio, tone, text: `${n(u.used)} of ${n(u.limit)} used, ${n(u.remaining)} left`, resets: resetsIn(u.resets_at - now) };
}

/** "in 42 s", "in 3 min", "in 5 h", "in 2 days". */
export function resetsIn(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `in ${s} s`;
  if (s < 3_600) return `in ${Math.round(s / 60)} min`;
  if (s < 86_400) return `in ${Math.round(s / 3_600)} h`;
  const d = Math.round(s / 86_400);
  return `in ${d} day${d === 1 ? '' : 's'}`;
}
