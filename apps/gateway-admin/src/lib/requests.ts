// Watching requests as one gateway answers them (`POST /requests`). The gateway keeps them only
// while it is asked, so the page asks every two seconds and stops when nobody can see it.

/** Which requests to show; an absent field shows all. Checked by the gateway. */
export interface RequestsFilter {
  route?: string;
  unmatched?: boolean;
  host?: string;
  path?: string;
  method?: string;
  client?: string;
  status?: string;
  min_ms?: number;
  refused?: boolean;
}

export interface RequestsQuestion {
  node?: string;
  after?: number;
  filter: RequestsFilter;
}

export interface SeenRequest {
  seq: number;
  at_ms: number;
  /** From its arrival until its answer began. */
  ms: number;
  client: string;
  method: string;
  host: string;
  path: string;
  version: string;
  tls: boolean;
  listener: string;
  status: number;
  why?: string;
  /** What `why` means. */
  reason?: string;
  route?: string;
  upstream?: string;
  target?: string;
  cache?: string;
  consumer?: string;
  request_id?: string;
}

export interface RequestsAnswer {
  last: number;
  started: boolean;
  /** Requests that matched and are not listed. */
  missed: number;
  requests: SeenRequest[];
}

/** The filter's fields as typed. */
export interface FilterForm {
  route: string;
  host: string;
  path: string;
  method: string;
  client: string;
  status: string;
  slower: string;
  refused: boolean;
}

export const emptyForm = (): FilterForm => ({ route: '', host: '', path: '', method: '', client: '', status: '', slower: '', refused: false });

/** The route field's value for requests no route matched (no route id has brackets). */
export const UNMATCHED = '(no route)';

/** The filter a form asks for, or what is wrong with it. */
export function toFilter(f: FilterForm): RequestsFilter | string {
  const out: RequestsFilter = {};
  for (const k of ['host', 'path', 'method', 'client'] as const) {
    const v = f[k].trim();
    if (v) out[k] = v;
  }
  const route = f.route.trim();
  if (route === UNMATCHED) out.unmatched = true;
  else if (route) out.route = route;
  const status = f.status.trim().toLowerCase();
  if (status) {
    if (!/^[1-5](\d\d|xx)$/.test(status)) return 'Status: a number such as 404, or a class such as 5xx.';
    out.status = status;
  }
  const slower = f.slower.trim();
  if (slower) {
    if (!/^\d{1,7}$/.test(slower)) return 'Slower than: whole milliseconds.';
    if (Number(slower) > 0) out.min_ms = Number(slower);
  }
  if (f.refused) out.refused = true;
  return out;
}

export type AnswerTone = 'ok' | 'warn' | 'bad' | 'neutral';

export function statusTone(status: number): AnswerTone {
  if (status >= 500) return 'bad';
  if (status >= 400) return 'warn';
  return status >= 300 || status < 200 ? 'neutral' : 'ok';
}

/** `14:03:07.120` in the reader's time zone. */
export function clock(ms: number): string {
  const d = new Date(ms);
  const p = (n: number, w = 2) => String(n).padStart(w, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
}

/** How often the gateway is asked; it forgets a watch nobody asks for 15 s. */
export const ASK_MS = 2000;
/** Most requests the page holds. */
export const SHOWN = 500;

export type WatchMode = 'connecting' | 'live' | 'paused' | 'hidden';

export interface WatchState {
  mode: WatchMode;
  /** Newest first. */
  requests: SeenRequest[];
  /** Matching requests since the list began that are not in it because there were too many. */
  missed: number;
  problem: string | null;
}

export interface WatchDeps {
  ask: (q: RequestsQuestion) => Promise<RequestsAnswer>;
  onChange: (s: WatchState) => void;
  message: (e: unknown) => string;
}

/** Asks while somebody looks: not while paused, not while the page is hidden. */
export class RequestWatch {
  private state: WatchState = { mode: 'connecting', requests: [], missed: 0, problem: null };
  private question: RequestsQuestion = { filter: {} };
  private timer: ReturnType<typeof setTimeout> | undefined;
  private paused = false;
  private hidden = false;
  private stopped = false;
  /** Counts what was asked for: an answer to an older question is dropped. */
  private turn = 0;

  constructor(private readonly deps: WatchDeps) {}

  /** Begins anew with this gateway and filter. */
  watch(node: string, filter: RequestsFilter) {
    this.question = { ...(node ? { node } : {}), filter };
    this.set({ requests: [], missed: 0, problem: null });
    this.go();
  }

  setPaused(on: boolean) {
    this.paused = on;
    this.go();
  }

  setHidden(on: boolean) {
    if (this.hidden === on) return;
    this.hidden = on;
    this.go();
  }

  clear() {
    this.set({ requests: [], missed: 0 });
  }

  stop() {
    this.stopped = true;
    this.turn++;
    clearTimeout(this.timer);
  }

  private set(s: Partial<WatchState>) {
    this.state = { ...this.state, ...s };
    this.deps.onChange(this.state);
  }

  private go() {
    if (this.stopped) return;
    this.turn++;
    clearTimeout(this.timer);
    if (this.paused || this.hidden) {
      // What passes meanwhile is not shown later as if it had been watched.
      delete this.question.after;
      this.set({ mode: this.paused ? 'paused' : 'hidden' });
      return;
    }
    this.set({ mode: 'connecting' });
    void this.ask(this.turn);
  }

  private async ask(turn: number) {
    try {
      const first = this.question.after === undefined;
      const a = await this.deps.ask({ ...this.question });
      if (turn !== this.turn) return;
      this.question.after = a.last;
      // What another reader's watch had kept is not this list's beginning after a pause.
      const known = this.state.requests[0]?.seq ?? 0;
      const fresh = a.requests.filter((r) => r.seq > known).reverse();
      this.set({
        mode: 'live',
        problem: null,
        missed: this.state.missed + (first ? 0 : a.missed),
        requests: fresh.length ? [...fresh, ...this.state.requests].slice(0, SHOWN) : this.state.requests,
      });
    } catch (e) {
      if (turn !== this.turn) return;
      this.set({ mode: 'connecting', problem: this.deps.message(e) });
    }
    this.timer = setTimeout(() => void this.ask(turn), ASK_MS);
  }
}
