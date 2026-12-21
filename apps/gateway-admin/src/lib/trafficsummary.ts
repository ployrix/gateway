import type { RouteRate } from './traffic';

/** The whole gateway in one line, from the per-route rates of one interval. */
export interface TrafficSummary {
  /** Requests per second over all routes; null until two readings exist. */
  rps: number | null;
  /** Share of 5xx answers over all routes in the interval (0–1); null without requests. */
  errorShare: number | null;
  /** The route with the highest p95 in the interval, if any route has one. */
  slowest: { route: string; ms: number } | null;
  /** Requests per second that no route matched; null until two readings exist. */
  unmatchedRps: number | null;
}

export function summarize(rows: readonly RouteRate[]): TrafficSummary {
  const rated = rows.filter((r) => r.rps !== null);
  const rps = rated.length ? rated.reduce((a, r) => a + (r.rps ?? 0), 0) : null;
  // The 5xx share is weighted by each route's request rate.
  let req = 0;
  let bad = 0;
  for (const r of rated) {
    if (r.errorShare === null || !r.rps) continue;
    req += r.rps;
    bad += r.rps * r.errorShare;
  }
  let slowest: TrafficSummary['slowest'] = null;
  for (const r of rows) {
    if (r.unmatched || r.p95Ms === null) continue;
    if (!slowest || r.p95Ms > slowest.ms) slowest = { route: r.route, ms: r.p95Ms };
  }
  const um = rows.find((r) => r.unmatched);
  return { rps, errorShare: req > 0 ? bad / req : null, slowest, unmatchedRps: um ? um.rps : rated.length ? 0 : null };
}

/** A fixed number of the latest values (oldest first), for a sparkline. */
export function pushBounded(values: readonly number[], v: number, max = 60): number[] {
  const out = [...values, v];
  return out.length > max ? out.slice(out.length - max) : out;
}

/**
 * SVG polyline points for `values` in a `w`×`h` box (zero at the bottom, the highest value at
 * four fifths of the height); '' with fewer than two values.
 */
export function sparkPoints(values: readonly number[], w: number, h: number): string {
  if (values.length < 2) return '';
  const top = (Math.max(...values, 0) || 1) * 1.25;
  const step = w / (values.length - 1);
  return values.map((v, i) => `${(i * step).toFixed(1)},${(h - 1 - (Math.max(v, 0) / top) * (h - 2)).toFixed(1)}`).join(' ');
}
