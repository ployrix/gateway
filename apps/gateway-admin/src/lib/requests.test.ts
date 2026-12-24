import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ASK_MS, clock, emptyForm, RequestWatch, SHOWN, statusTone, toFilter, UNMATCHED, type RequestsAnswer, type RequestsQuestion, type SeenRequest, type WatchState } from './requests';

const seen = (seq: number): SeenRequest => ({
  seq, at_ms: 0, ms: 1, client: '203.0.113.7', method: 'GET', host: 'a.test', path: '/', version: 'HTTP/2', tls: true, listener: 'web', status: 200,
});
const answer = (last: number, requests: SeenRequest[] = [], missed = 0): RequestsAnswer => ({ last, started: false, missed, requests });

describe('the filter', () => {
  it('sends only what was filled in', () => {
    expect(toFilter(emptyForm())).toEqual({});
    expect(toFilter({ ...emptyForm(), route: ' shop ', host: 'a.test', status: '5XX', slower: '250', refused: true })).toEqual({
      route: 'shop', host: 'a.test', status: '5xx', min_ms: 250, refused: true,
    });
    expect(toFilter({ ...emptyForm(), route: UNMATCHED, slower: '0' })).toEqual({ unmatched: true });
  });
  it('says what is wrong', () => {
    for (const status of ['6xx', '40', 'abc']) expect(toFilter({ ...emptyForm(), status })).toMatch(/^Status/);
    for (const slower of ['-1', '1.5', 'x']) expect(toFilter({ ...emptyForm(), slower })).toMatch(/^Slower/);
  });
});

it('colours answers and reads the clock', () => {
  expect([101, 200, 302, 404, 502].map(statusTone)).toEqual(['neutral', 'ok', 'neutral', 'warn', 'bad']);
  expect(clock(new Date(2026, 0, 2, 3, 4, 5, 67).getTime())).toBe('03:04:05.067');
});

describe('watching', () => {
  let asked: RequestsQuestion[];
  let answers: (RequestsAnswer | Error)[];
  let state: WatchState;
  let w: RequestWatch;
  beforeEach(() => {
    vi.useFakeTimers();
    asked = [];
    answers = [];
    w = new RequestWatch({
      ask: (q) => {
        asked.push(q);
        const a = answers.shift() ?? answer(q.after ?? 1);
        return a instanceof Error ? Promise.reject(a) : Promise.resolve(a);
      },
      onChange: (s) => (state = s),
      message: (e) => (e as Error).message,
    });
  });
  afterEach(() => {
    w.stop();
    vi.useRealTimers();
  });
  const settle = () => vi.advanceTimersByTimeAsync(0);
  const tick = () => vi.advanceTimersByTimeAsync(ASK_MS);

  it('goes on from the last answer, newest first', async () => {
    answers = [answer(10), answer(12, [seen(11), seen(12)]), answer(20, [seen(13)], 7)];
    w.watch('', {});
    await settle();
    expect(state).toMatchObject({ mode: 'live', requests: [], missed: 0 });
    await tick();
    await tick();
    expect(asked.map((q) => q.after)).toEqual([undefined, 10, 12]);
    expect(state.requests.map((r) => r.seq)).toEqual([13, 12, 11]);
    expect(state.missed).toBe(7);
  });

  it('begins anew with another filter and drops the old answer', async () => {
    answers = [answer(5, [seen(5)])];
    w.watch('', {});
    // The first answer is still on its way.
    w.watch('eu-2', { host: 'b' });
    await settle();
    expect(asked.at(-1)).toEqual({ node: 'eu-2', filter: { host: 'b' } });
    expect(state.requests).toEqual([]);
  });

  it('asks nothing while paused or hidden, and does not fill the gap afterwards', async () => {
    answers = [answer(5)];
    w.watch('', {});
    await settle();
    w.setPaused(true);
    expect(state.mode).toBe('paused');
    await tick();
    await tick();
    expect(asked).toHaveLength(1);
    w.setPaused(false);
    await settle();
    expect(asked.at(-1)?.after).toBeUndefined();
    w.setHidden(true);
    expect(state.mode).toBe('hidden');
    await tick();
    expect(asked).toHaveLength(2);
  });

  it('shows a problem, keeps the list and tries again', async () => {
    answers = [answer(1), answer(2, [seen(2)]), new Error('unreachable'), answer(3, [seen(3)])];
    w.watch('', {});
    await settle();
    await tick();
    await tick();
    expect(state).toMatchObject({ mode: 'connecting', problem: 'unreachable' });
    expect(state.requests).toHaveLength(1);
    await tick();
    expect(state).toMatchObject({ mode: 'live', problem: null });
    expect(state.requests.map((r) => r.seq)).toEqual([3, 2]);
  });

  it('holds a bounded list', async () => {
    answers = [answer(1), answer(400, Array.from({ length: 400 }, (_, i) => seen(i + 2))), answer(900, Array.from({ length: 400 }, (_, i) => seen(i + 500)))];
    w.watch('', {});
    await settle();
    await tick();
    await tick();
    expect(state.requests).toHaveLength(SHOWN);
    expect(state.requests[0]?.seq).toBe(899);
  });
});
