/** How requests that matched no route are shown: brackets and a space, which no route id has. */
export const NO_ROUTE = '(no route)';

/** The name to show for a traffic row: the gateway counts unmatched requests under the label `none`. */
export function shownRoute(r: { route: string; unmatched?: boolean }): string {
  return r.unmatched ? NO_ROUTE : r.route;
}

/** Per-route counters since the gateway started (`GET /traffic/routes`). */
export interface RouteTraffic {
  route: string;
  /** These are the requests no route matched (`route` is the gateway's label for them). */
  unmatched?: boolean;
  requests: Partial<Record<'1xx' | '2xx' | '3xx' | '4xx' | '5xx', number>>;
  total: number;
  seconds_sum: number;
  seconds_count: number;
  p50_ms?: number;
  p95_ms?: number;
}

export interface TrafficSample {
  at_ms: number;
  routes: RouteTraffic[];
}

/** One route's rates between two samples. */
export interface RouteRate {
  route: string;
  unmatched?: boolean;
  /** Requests per second; null on the first sample or after a restart. */
  rps: number | null;
  /** Share of 5xx answers in the interval (0–1); null without requests. */
  errorShare: number | null;
  /** Mean duration in the interval (ms); null without requests. */
  meanMs: number | null;
  total: number;
  fiveXx: number;
  p50Ms: number | null;
  p95Ms: number | null;
}

/**
 * Rates from two samples. Counters only grow while the gateway runs, so a
 * counter that went down means it restarted: that route has no rate for
 * this interval rather than a negative one.
 */
export function rates(prev: TrafficSample | null, cur: TrafficSample): RouteRate[] {
  const before = new Map((prev?.routes ?? []).map((r) => [r.route, r]));
  const seconds = prev ? (cur.at_ms - prev.at_ms) / 1000 : 0;
  return cur.routes.map((r) => {
    const p = before.get(r.route);
    const fiveXx = r.requests['5xx'] ?? 0;
    const base = {
      route: r.route,
      ...(r.unmatched ? { unmatched: true } : {}),
      total: r.total,
      fiveXx,
      p50Ms: r.p50_ms ?? null,
      p95Ms: r.p95_ms ?? null,
    };
    const dTotal = p ? r.total - p.total : -1;
    const dCount = p ? r.seconds_count - p.seconds_count : -1;
    if (!p || seconds <= 0 || dTotal < 0 || dCount < 0) {
      return { ...base, rps: null, errorShare: null, meanMs: null };
    }
    const d5 = fiveXx - (p.requests['5xx'] ?? 0);
    return {
      ...base,
      rps: dTotal / seconds,
      errorShare: dTotal > 0 && d5 >= 0 ? d5 / dTotal : null,
      meanMs: dCount > 0 ? ((r.seconds_sum - p.seconds_sum) / dCount) * 1000 : null,
    };
  });
}

/** `12.3/s`, `0.40/s`, `—`. */
export function perSecond(x: number | null): string {
  if (x === null) return '—';
  if (x === 0) return '0/s';
  return x >= 10 ? `${x.toFixed(0)}/s` : x >= 1 ? `${x.toFixed(1)}/s` : `${x.toFixed(2)}/s`;
}

/** `<0.1 ms`, `1.2 ms`, `340 ms`, `2.1 s`, `—`. */
export function ms(x: number | null): string {
  if (x === null) return '—';
  if (x >= 1000) return `${(x / 1000).toFixed(1)} s`;
  if (x > 0 && x < 0.1) return '<0.1 ms';
  return x >= 10 ? `${x.toFixed(0)} ms` : `${x.toFixed(1)} ms`;
}

/** Where the live stream is served (same origin, with the session cookie). */
export const TRAFFIC_STREAM_URL = '/api/v1/traffic/stream';
/** Polling interval when the stream is not available. */
export const POLL_MS = 5000;
/** Connection failures in a row before falling back to polling. */
export const MAX_FAILURES = 3;
/** While polling, how often the stream is tried again. */
export const RETRY_LIVE_MS = 60_000;

/** Delay before reconnect attempt `n` (1-based): 1 s, 2 s, 4 s … at most 10 s. */
export function backoff(n: number): number {
  return Math.min(1000 * 2 ** Math.max(0, n - 1), 10_000);
}

/** One `event: traffic` from the stream, as the server sends it. */
export interface LiveEvent {
  at_ms: number;
  /** Time since the previous reading; null on the first one. */
  interval_ms: number | null;
  routes: RouteRate[];
}

const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null);

/**
 * Parses an `event: traffic` payload. Anything malformed is dropped whole
 * (null) rather than shown in part: a number that was not received is never
 * displayed.
 */
export function parseLiveEvent(data: string): LiveEvent | null {
  let v: unknown;
  try {
    v = JSON.parse(data);
  } catch {
    return null;
  }
  if (!v || typeof v !== 'object') return null;
  const o = v as Record<string, unknown>;
  const at = num(o.at_ms);
  if (at === null || !Array.isArray(o.routes)) return null;
  const routes: RouteRate[] = [];
  for (const r of o.routes as unknown[]) {
    if (!r || typeof r !== 'object') return null;
    const x = r as Record<string, unknown>;
    const total = num(x.total);
    if (typeof x.route !== 'string' || total === null) return null;
    routes.push({
      route: x.route,
      ...(x.unmatched === true ? { unmatched: true } : {}),
      rps: num(x.rps),
      errorShare: num(x.error_share),
      meanMs: num(x.mean_ms),
      total,
      fiveXx: num(x.five_xx) ?? 0,
      p50Ms: num(x.p50_ms),
      p95Ms: num(x.p95_ms),
    });
  }
  return { at_ms: at, interval_ms: num(o.interval_ms), routes };
}

/** Server-side `event: error` payload: the gateway could not be read. */
export function parseLiveError(data: unknown): string {
  if (typeof data !== 'string') return 'the gateway could not be read';
  try {
    const v = JSON.parse(data) as { error?: unknown };
    if (typeof v.error === 'string' && v.error) return v.error;
  } catch {
    /* fall through */
  }
  return 'the gateway could not be read';
}

/** The part of `EventSource` the live view uses (a fake in tests). */
export interface EventSourceLike {
  addEventListener(type: string, listener: (e: Event) => void): void;
  close(): void;
}

export type LiveMode = 'connecting' | 'live' | 'polling' | 'paused' | 'stopped';

export interface LiveSnapshot {
  mode: LiveMode;
  /** Rows as received (stream) or computed from two received samples (polling); null before any. */
  rows: RouteRate[] | null;
  /** When `rows` were read (ms since the epoch). */
  atMs: number | null;
  /** Whether p50/p95 cover the last interval (stream) or everything since the gateway started (polling). */
  quantiles: 'interval' | 'since start';
  /** The latest problem (gateway unreadable, polling failed); rows stay the last good ones. */
  problem: string | null;
}

export interface LiveDeps {
  open: (url: string) => EventSourceLike;
  poll: () => Promise<TrafficSample>;
  onChange: (s: LiveSnapshot) => void;
}

/**
 * Live per-route traffic: the server's event stream while it works; after
 * {@link MAX_FAILURES} failed connections, polling every {@link POLL_MS}
 * (the stream is tried again every {@link RETRY_LIVE_MS}). Paused (nothing
 * open, no timers) while the page is hidden.
 */
export class LiveTraffic {
  private snap: LiveSnapshot = { mode: 'stopped', rows: null, atMs: null, quantiles: 'interval', problem: null };
  private es: EventSourceLike | null = null;
  private failures = 0;
  private reconnect: ReturnType<typeof setTimeout> | null = null;
  private pollTimer: ReturnType<typeof setInterval> | null = null;
  private retryTimer: ReturnType<typeof setInterval> | null = null;
  private prev: TrafficSample | null = null;
  private last: TrafficSample | null = null;
  /** Bumped on every stop/pause: late answers of an earlier run are ignored. */
  private gen = 0;

  constructor(private deps: LiveDeps) {}

  get snapshot(): LiveSnapshot {
    return this.snap;
  }

  /** Starts (or resumes) watching; `hidden`: the page is not visible. */
  start(hidden = false): void {
    if (hidden) {
      this.pause();
      return;
    }
    this.halt();
    this.failures = 0;
    this.set({ mode: 'connecting' });
    this.connect();
  }

  /** The page was hidden or shown. */
  visibility(hidden: boolean): void {
    if (hidden) this.pause();
    else if (this.snap.mode === 'paused') this.start(false);
  }

  /** Closes everything for good (the view went away). */
  stop(): void {
    this.halt();
    this.set({ mode: 'stopped' });
  }

  private pause(): void {
    this.halt();
    this.set({ mode: 'paused' });
  }

  private halt(): void {
    this.gen++;
    this.es?.close();
    this.es = null;
    if (this.reconnect) clearTimeout(this.reconnect);
    if (this.pollTimer) clearInterval(this.pollTimer);
    if (this.retryTimer) clearInterval(this.retryTimer);
    this.reconnect = this.pollTimer = this.retryTimer = null;
    // Polled rates need two readings of one unbroken run.
    this.prev = this.last = null;
  }

  private set(p: Partial<LiveSnapshot>): void {
    this.snap = { ...this.snap, ...p };
    this.deps.onChange(this.snap);
  }

  private connect(): void {
    const gen = this.gen;
    const es = this.deps.open(TRAFFIC_STREAM_URL);
    this.es = es;
    es.addEventListener('traffic', (e) => {
      if (gen !== this.gen) return;
      const ev = parseLiveEvent(String((e as MessageEvent).data));
      if (!ev) return;
      this.failures = 0;
      if (this.snap.mode === 'polling') this.stopPolling();
      this.set({ mode: 'live', rows: ev.routes, atMs: ev.at_ms, quantiles: 'interval', problem: null });
    });
    es.addEventListener('end', () => {
      if (gen !== this.gen) return;
      // Signed out or permission removed: polling surfaces the real answer
      // (sign-in or denied) through the normal API path.
      this.closeStream();
      this.failures = MAX_FAILURES;
      this.startPolling();
    });
    es.addEventListener('error', (e) => {
      if (gen !== this.gen) return;
      if (typeof (e as MessageEvent).data === 'string') {
        // The server's own `event: error`: the stream is fine, the gateway is not.
        this.set({ problem: parseLiveError((e as MessageEvent).data) });
        return;
      }
      // The connection failed or was refused (401, 403, 429): our own backoff,
      // not the browser's automatic retry.
      this.closeStream();
      this.failures++;
      if (this.snap.mode === 'polling') return;
      if (this.failures >= MAX_FAILURES) {
        this.startPolling();
      } else {
        this.set({ mode: 'connecting' });
        this.reconnect = setTimeout(() => {
          this.reconnect = null;
          if (gen === this.gen) this.connect();
        }, backoff(this.failures));
      }
    });
  }

  private closeStream(): void {
    this.es?.close();
    this.es = null;
  }

  private startPolling(): void {
    if (this.pollTimer) return;
    const gen = this.gen;
    // Rows from the stream measured another thing (interval quantiles):
    // nothing is shown until the first poll answers.
    this.set({ mode: 'polling', quantiles: 'since start', rows: null, atMs: null });
    this.prev = this.last = null;
    const tick = async () => {
      try {
        const s = await this.deps.poll();
        if (gen !== this.gen || this.snap.mode !== 'polling') return;
        this.prev = this.last;
        this.last = s;
        this.set({ rows: rates(this.prev, s), atMs: s.at_ms, quantiles: 'since start', problem: null });
      } catch (e) {
        if (gen !== this.gen || this.snap.mode !== 'polling') return;
        this.set({ problem: e instanceof Error ? e.message : String(e) });
      }
    };
    void tick();
    this.pollTimer = setInterval(() => void tick(), POLL_MS);
    this.retryTimer = setInterval(() => {
      if (gen === this.gen && !this.es) this.connect();
    }, RETRY_LIVE_MS);
  }

  private stopPolling(): void {
    if (this.pollTimer) clearInterval(this.pollTimer);
    if (this.retryTimer) clearInterval(this.retryTimer);
    this.pollTimer = this.retryTimer = null;
    this.prev = this.last = null;
  }
}
