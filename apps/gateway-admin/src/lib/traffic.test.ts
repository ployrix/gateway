import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  backoff,
  LiveTraffic,
  MAX_FAILURES,
  ms,
  NO_ROUTE,
  parseLiveEvent,
  shownRoute,
  perSecond,
  POLL_MS,
  rates,
  RETRY_LIVE_MS,
  type EventSourceLike,
  type LiveSnapshot,
  type RouteRate,
  type TrafficSample,
} from './traffic';

const sample = (at_ms: number, total: number, five: number, sum: number, count: number): TrafficSample => ({
  at_ms,
  routes: [{ route: 'shop', requests: { '2xx': total - five, '5xx': five }, total, seconds_sum: sum, seconds_count: count, p50_ms: 4, p95_ms: 30 }],
});

function one(r: RouteRate[]): RouteRate {
  const [first] = r;
  if (!first) throw new Error('no route');
  return first;
}

describe('rates', () => {
  it('has no rate on the first sample', () => {
    const r = one(rates(null, sample(1000, 10, 0, 1, 10)));
    expect(r.rps).toBeNull();
    expect(r.total).toBe(10);
    expect(r.p95Ms).toBe(30);
  });

  it('takes differences over the interval', () => {
    const r = one(rates(sample(0, 100, 0, 1, 100), sample(5000, 150, 5, 2, 150)));
    expect(r.rps).toBe(10);
    expect(r.errorShare).toBeCloseTo(0.1);
    expect(r.meanMs).toBeCloseTo(20);
  });

  it('shows no rate after a restart instead of a negative one', () => {
    const r = one(rates(sample(0, 100, 0, 1, 100), sample(5000, 3, 0, 0.1, 3)));
    expect(r.rps).toBeNull();
    expect(r.errorShare).toBeNull();
  });

  it('a quiet route has a zero rate and no error share', () => {
    const r = one(rates(sample(0, 7, 0, 1, 7), sample(5000, 7, 0, 1, 7)));
    expect(r.rps).toBe(0);
    expect(r.errorShare).toBeNull();
    expect(r.meanMs).toBeNull();
  });
});

describe('requests no route matched', () => {
  it('are named so that no route id can be taken for them', () => {
    expect(shownRoute({ route: 'none', unmatched: true })).toBe(NO_ROUTE);
    expect(shownRoute({ route: 'none' })).toBe('none');
    expect(NO_ROUTE).toMatch(/[() ]/);
    const r = rates(null, { at_ms: 1, routes: [{ route: 'none', unmatched: true, requests: {}, total: 1, seconds_sum: 0, seconds_count: 1 }] });
    expect(shownRoute(r[0]!)).toBe(NO_ROUTE);
    const e = parseLiveEvent('{"at_ms":1,"routes":[{"route":"none","unmatched":true,"total":3},{"route":"none2","total":1}]}');
    expect(e?.routes.map(shownRoute)).toEqual([NO_ROUTE, 'none2']);
  });
});

describe('formats', () => {
  it('reads well', () => {
    expect(perSecond(null)).toBe('—');
    expect(perSecond(0)).toBe('0/s');
    expect(perSecond(0.4)).toBe('0.40/s');
    expect(perSecond(3.21)).toBe('3.2/s');
    expect(perSecond(42.6)).toBe('43/s');
    expect(ms(0.04)).toBe('<0.1 ms');
    expect(ms(1.234)).toBe('1.2 ms');
    expect(ms(340)).toBe('340 ms');
    expect(ms(2100)).toBe('2.1 s');
  });
});

class FakeSource implements EventSourceLike {
  closed = false;
  private listeners = new Map<string, ((e: Event) => void)[]>();
  constructor(public url: string) {}
  addEventListener(type: string, fn: (e: Event) => void) {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), fn]);
  }
  close() {
    this.closed = true;
  }
  /** A named server event (`data` set) or a connection error (no data). */
  emit(type: string, data?: string) {
    const e = data === undefined ? new Event(type) : new MessageEvent(type, { data });
    for (const fn of this.listeners.get(type) ?? []) fn(e);
  }
}

const liveData = (rps: number | null) =>
  JSON.stringify({
    at_ms: 1000,
    interval_ms: rps === null ? null : 2000,
    routes: [{ route: 'shop', total: 50, five_xx: 1, rps, error_share: rps === null ? null : 0.1, mean_ms: null, p50_ms: 3, p95_ms: 9 }],
  });

function harness(poll: () => Promise<TrafficSample> = () => Promise.resolve(sample(0, 10, 0, 1, 10))) {
  const sources: FakeSource[] = [];
  const seen: LiveSnapshot[] = [];
  const pollFn = vi.fn(poll);
  const live = new LiveTraffic({
    open: (url) => {
      const s = new FakeSource(url);
      sources.push(s);
      return s;
    },
    poll: pollFn,
    onChange: (s) => seen.push(s),
  });
  const current = () => {
    const s = sources.at(-1);
    if (!s) throw new Error('no source');
    return s;
  };
  return { live, sources, seen, poll: pollFn, current };
}

describe('live events', () => {
  it('maps the stream payload and drops malformed ones whole', () => {
    const e = parseLiveEvent(liveData(2.5));
    expect(e?.routes[0]).toEqual({ route: 'shop', rps: 2.5, errorShare: 0.1, meanMs: null, total: 50, fiveXx: 1, p50Ms: 3, p95Ms: 9 });
    expect(parseLiveEvent('not json')).toBeNull();
    expect(parseLiveEvent('{"at_ms":1,"routes":[{"route":"x"}]}')).toBeNull();
    expect(parseLiveEvent('{"routes":[]}')).toBeNull();
  });

  it('backs off up to ten seconds', () => {
    expect([1, 2, 3, 4, 5, 9].map(backoff)).toEqual([1000, 2000, 4000, 8000, 10000, 10000]);
  });
});

describe('LiveTraffic', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it('shows only what the stream sent', () => {
    const h = harness();
    h.live.start();
    expect(h.live.snapshot).toMatchObject({ mode: 'connecting', rows: null });
    expect(h.current().url).toBe('/api/v1/traffic/stream');
    h.current().emit('traffic', liveData(null));
    expect(h.live.snapshot.mode).toBe('live');
    expect(h.live.snapshot.rows?.[0]?.rps).toBeNull();
    h.current().emit('traffic', liveData(4));
    expect(h.live.snapshot.rows?.[0]?.rps).toBe(4);
    expect(h.live.snapshot.quantiles).toBe('interval');
    expect(h.poll).not.toHaveBeenCalled();
  });

  it('keeps the last rows and reports a gateway error without inventing zeros', () => {
    const h = harness();
    h.live.start();
    h.current().emit('traffic', liveData(4));
    h.current().emit('error', JSON.stringify({ at_ms: 2, error: 'the gateway is unreachable: refused' }));
    expect(h.live.snapshot.problem).toBe('the gateway is unreachable: refused');
    expect(h.live.snapshot.rows?.[0]?.rps).toBe(4);
    expect(h.current().closed).toBe(false);
    h.current().emit('traffic', liveData(5));
    expect(h.live.snapshot.problem).toBeNull();
  });

  it('reconnects with backoff, then falls back to polling and back to live', async () => {
    const h = harness();
    h.live.start();
    for (let i = 1; i < MAX_FAILURES; i++) {
      h.current().emit('error');
      expect(h.current().closed).toBe(true);
      expect(h.live.snapshot.mode).toBe('connecting');
      vi.advanceTimersByTime(backoff(i));
      expect(h.sources).toHaveLength(i + 1);
    }
    h.current().emit('error');
    expect(h.live.snapshot).toMatchObject({ mode: 'polling', rows: null, quantiles: 'since start' });
    await vi.advanceTimersByTimeAsync(0);
    expect(h.poll).toHaveBeenCalledTimes(1);
    // First sample: totals, no rate yet.
    expect(h.live.snapshot.rows?.[0]).toMatchObject({ total: 10, rps: null });
    await vi.advanceTimersByTimeAsync(POLL_MS);
    expect(h.poll).toHaveBeenCalledTimes(2);

    // The stream is tried again later; once it answers, polling stops.
    const before = h.sources.length;
    await vi.advanceTimersByTimeAsync(RETRY_LIVE_MS);
    expect(h.sources.length).toBe(before + 1);
    h.current().emit('traffic', liveData(7));
    expect(h.live.snapshot).toMatchObject({ mode: 'live', quantiles: 'interval' });
    const polls = h.poll.mock.calls.length;
    await vi.advanceTimersByTimeAsync(POLL_MS * 3);
    expect(h.poll.mock.calls.length).toBe(polls);
  });

  it('closes everything while hidden and reconnects when shown', async () => {
    const h = harness();
    h.live.start();
    h.current().emit('traffic', liveData(4));
    h.live.visibility(true);
    expect(h.live.snapshot.mode).toBe('paused');
    expect(h.current().closed).toBe(true);
    await vi.advanceTimersByTimeAsync(RETRY_LIVE_MS * 2);
    expect(h.sources).toHaveLength(1);
    expect(h.poll).not.toHaveBeenCalled();
    h.live.visibility(false);
    expect(h.sources).toHaveLength(2);
    expect(h.live.snapshot.mode).toBe('connecting');
  });

  it('starts paused on a hidden page and stops polling when paused', async () => {
    const h = harness();
    h.live.start(true);
    expect(h.sources).toHaveLength(0);
    expect(h.live.snapshot.mode).toBe('paused');
    h.live.visibility(false);
    h.current().emit('end', '{"reason":"signed out"}');
    expect(h.live.snapshot.mode).toBe('polling');
    await vi.advanceTimersByTimeAsync(0);
    h.live.visibility(true);
    const polls = h.poll.mock.calls.length;
    await vi.advanceTimersByTimeAsync(POLL_MS * 4);
    expect(h.poll.mock.calls.length).toBe(polls);
  });

  it('ignores answers that arrive after it stopped', async () => {
    let resolve: (s: TrafficSample) => void = () => {};
    const h = harness(() => new Promise((r) => (resolve = r)));
    h.live.start();
    for (let i = 0; i < MAX_FAILURES; i++) {
      h.current().emit('error');
      vi.advanceTimersByTime(backoff(i + 1));
    }
    expect(h.live.snapshot.mode).toBe('polling');
    h.live.stop();
    resolve(sample(0, 10, 0, 1, 10));
    await vi.advanceTimersByTimeAsync(0);
    expect(h.live.snapshot).toMatchObject({ mode: 'stopped', rows: null });
  });
});
