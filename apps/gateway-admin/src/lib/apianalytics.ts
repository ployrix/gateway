// API Gateway analytics (`GET /api/v1/api-gateway/analytics`, docs/CONFIGURATION.md §11b
// Analytics and §15): the report's shape and how the screen shapes it: the query, a timeline
// for a dependency-free SVG chart, the series table and the bounds notice. Only real counts:
// nothing here invents or interpolates a value.

export type AnalyticsWindow = '1h' | '24h';
export type ClassName = '1xx' | '2xx' | '3xx' | '4xx' | '5xx';
export type Classes = Record<ClassName, number>;

export interface ErrorCount {
  /** 0 stands for "other statuses" beyond the kept ones. */
  status: number;
  count: number;
}
export interface TimelinePoint {
  start_unix: number;
  requests: number;
  errors: number;
  by_class: number[];
  latency_avg_ms: number | null;
}
export interface SeriesRow {
  route: string;
  /** `-` for unauthenticated requests, `_other` past the tracking bounds. */
  consumer: string;
  key_id: string | null;
  requests: number;
  errors: number;
  by_class: Classes;
  latency_avg_ms: number | null;
  latency_ms: { p50: number | null; p95: number | null; p99: number | null };
  lifetime: Classes;
  top_errors: ErrorCount[];
}
export interface AnalyticsReport {
  window: AnalyticsWindow;
  bucket_seconds: number;
  now_unix: number;
  totals: { requests: number; errors: number; by_class: Classes; latency_avg_ms: number | null };
  timeline: TimelinePoint[];
  matched: number;
  series: SeriesRow[];
  top_errors: ErrorCount[];
  tracked_series: number;
  max_series: number;
  tracked_consumers: number;
  max_consumers: number;
  overflowed_requests: number;
}

export interface AnalyticsFilter {
  window: AnalyticsWindow;
  route: string;
  consumer: string;
  limit: number;
}
export const DEFAULT_FILTER: AnalyticsFilter = { window: '1h', route: '', consumer: '', limit: 100 };

/** The filter kept in the address (`?window=24h&route=orders`). */
export function filterFromQuery(q: URLSearchParams): AnalyticsFilter {
  const w = q.get('window');
  return { ...DEFAULT_FILTER, window: w === '24h' ? '24h' : '1h', route: q.get('route') ?? '', consumer: q.get('consumer') ?? '' };
}
export function filterToQuery(f: AnalyticsFilter): string {
  const p = new URLSearchParams();
  if (f.window !== '1h') p.set('window', f.window);
  if (f.route) p.set('route', f.route);
  if (f.consumer) p.set('consumer', f.consumer);
  const s = p.toString();
  return s ? `?${s}` : '';
}
/** The query string of the API call (every parameter once, percent-encoded). */
export function analyticsQuery(f: AnalyticsFilter): string {
  const p = new URLSearchParams({ window: f.window, limit: String(Math.min(500, Math.max(1, Math.trunc(f.limit)))) });
  if (f.route) p.set('route', f.route);
  if (f.consumer) p.set('consumer', f.consumer);
  return p.toString();
}

/** Non-empty values once each, in order (filter choices). */
export const uniq = (list: readonly string[]) => list.filter((v, i) => v !== '' && list.indexOf(v) === i);

/** Nothing counted in this window. */
export function isEmpty(r: AnalyticsReport): boolean {
  return r.totals.requests === 0 && r.series.every((s) => s.requests === 0);
}

const pct = (n: number, d: number) => (d > 0 ? (n / d) * 100 : 0);
export function errorRate(errors: number, requests: number): string {
  if (requests === 0) return '—';
  const p = pct(errors, requests);
  return p === 0 ? '0%' : p < 0.1 ? '<0.1%' : `${p < 10 ? p.toFixed(1) : Math.round(p)}%`;
}

export const ms = (v: number | null | undefined) => (v === null || v === undefined ? '—' : `${v < 10 && !Number.isInteger(v) ? v.toFixed(1) : Math.round(v)} ms`);
export const count = (n: number) => n.toLocaleString('en-US');

export function consumerLabel(c: string): string {
  if (c === '-') return 'Unauthenticated';
  if (c === '_other') return 'Others (over the tracking limit)';
  return c;
}

/** "401 ×12 · 429 ×3"; status 0 is "other". */
export function topErrorsText(list: readonly ErrorCount[], max = 3): string {
  return list
    .slice(0, max)
    .map((e) => `${e.status === 0 ? 'other' : e.status} ×${count(e.count)}`)
    .join(' · ');
}

/** Why some requests are counted together, or '' when none were. */
export function overflowNotice(r: AnalyticsReport): string {
  if (r.overflowed_requests <= 0) return '';
  return `${count(r.overflowed_requests)} requests were counted under "_other" because the gateway already tracks ${count(r.tracked_series)} of at most ${count(r.max_series)} series and ${count(r.tracked_consumers)} of at most ${count(r.max_consumers)} consumers. Raise api_gateway.analytics.max_series or max_consumers to see them one by one.`;
}

// ---- chart ---------------------------------------------------------------------------------

export interface ChartGeometry {
  width: number;
  height: number;
  /** Rounded-up scale maximum (at least 1). */
  max: number;
  /** One bar per bucket: requests (`h`) and the error part of it (`e`), from the bottom. */
  bars: { x: number; w: number; h: number; e: number; start: number; requests: number; errors: number }[];
  /** Horizontal guide values. */
  ticks: number[];
}

/** A "nice" axis maximum: 1, 2, 2.5 or 5 times a power of ten, at least `v`. */
export function niceMax(v: number): number {
  if (v <= 1) return 1;
  const p = 10 ** Math.floor(Math.log10(v));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}

/** Bars for the timeline (oldest first), scaled into `width` × `height`. */
export function chartGeometry(points: readonly TimelinePoint[], width: number, height: number): ChartGeometry {
  const max = niceMax(Math.max(0, ...points.map((p) => p.requests)));
  const n = Math.max(1, points.length);
  const slot = width / n;
  const gap = slot > 6 ? Math.min(2, slot * 0.2) : 0;
  const bars = points.map((p, i) => ({
    x: i * slot + gap / 2,
    w: Math.max(0.5, slot - gap),
    h: (p.requests / max) * height,
    e: (Math.min(p.errors, p.requests) / max) * height,
    start: p.start_unix,
    requests: p.requests,
    errors: p.errors,
  }));
  return { width, height, max, bars, ticks: [max / 2, max] };
}

/** "14:05" for minute buckets, "14:00" for hours (local time). */
export function bucketLabel(start: number, bucketSeconds: number): string {
  const d = new Date(start * 1000);
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = bucketSeconds >= 3600 ? '00' : String(d.getMinutes()).padStart(2, '0');
  return `${hh}:${mm}`;
}

/** The bucket with the most requests, for the chart's summary text. */
export function peak(points: readonly TimelinePoint[]): TimelinePoint | null {
  let best: TimelinePoint | null = null;
  for (const p of points) if (p.requests > 0 && (!best || p.requests > best.requests)) best = p;
  return best;
}
