// Logic of the chip and combobox inputs (PathListInput, ComboInput): splitting what is typed or
// pasted into entries, validating them, filtering suggestions, the keyboard of the listbox and the
// debounced fetch of suggestions. Plain functions, so they are tested without a browser.

/** What separates entries in typed or pasted text. */
const SEPARATORS = /[\s,]+/;

/** The entries of typed or pasted text: split on white space and commas, empty ones dropped. */
export function splitEntries(text: string): string[] {
  return text.split(SEPARATORS).filter((s) => s !== '');
}

/**
 * Typed text split into finished entries and what is still being typed: "/a " finishes "/a"; "/a /b"
 * finishes "/a" and leaves "/b". Text without a separator after an entry is all still being typed.
 */
export function commitTyped(text: string): { entries: string[]; rest: string } {
  if (!/\S[\s,]/.test(text)) return { entries: [], rest: text.trim() === '' ? '' : text };
  const parts = splitEntries(text);
  const endsOpen = !/[\s,]$/.test(text);
  const rest = endsOpen ? (parts.pop() ?? '') : '';
  return { entries: parts, rest };
}

/** `list` with the entries of `text` added at the end; an entry already there is ignored, and so is anything past `max`. */
export function addEntries(list: readonly string[], text: string, max = Number.POSITIVE_INFINITY): string[] {
  const out = [...list];
  for (const e of splitEntries(text)) {
    if (out.length >= max) break;
    if (!out.includes(e)) out.push(e);
  }
  return out;
}

export function removeAt(list: readonly string[], i: number): string[] {
  return list.filter((_, j) => j !== i);
}

/** Backspace on an empty input removes the last entry. */
export function removeLast(list: readonly string[]): string[] {
  return list.slice(0, -1);
}

/** Why each entry is not valid (`null`: it is), in list order. */
export function entryProblems(list: readonly string[], validate?: (v: string) => string | null): (string | null)[] {
  return list.map((v) => (validate ? validate(v) : null));
}

/** Up to `max` lines "<entry> <reason>" for the invalid entries (long entries are cut). */
export function problemLines(list: readonly string[], problems: readonly (string | null)[], max = 3): string[] {
  const out: string[] = [];
  let more = 0;
  list.forEach((v, i) => {
    const why = problems[i];
    if (!why) return;
    if (out.length < max) out.push(`"${v.length > 60 ? `${v.slice(0, 57)}...` : v}" ${why}.`);
    else more++;
  });
  if (more > 0) out.push(`${more} more ${more === 1 ? 'entry is' : 'entries are'} not valid.`);
  return out;
}

/** Suggestions in order, each once. */
export function mergeSuggestions(...lists: readonly (readonly string[])[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const l of lists)
    for (const s of l)
      if (!seen.has(s)) {
        seen.add(s);
        out.push(s);
      }
  return out;
}

/**
 * The suggestions to show for what is typed: entries already chosen are hidden, `query` matches
 * the start (`prefix`, for paths) or any part (`contains`, for hosts), ignoring case, and an entry
 * equal to the query is not offered back.
 */
export function filterSuggestions(
  source: readonly string[],
  chosen: readonly string[],
  query: string,
  mode: 'prefix' | 'contains' = 'prefix',
  limit = 8,
): string[] {
  const q = query.trim().toLowerCase();
  const out: string[] = [];
  for (const s of source) {
    if (chosen.includes(s)) continue;
    const l = s.toLowerCase();
    if (q !== '' && (mode === 'prefix' ? !l.startsWith(q) : !l.includes(q))) continue;
    if (q !== '' && l === q) continue;
    out.push(s);
    if (out.length >= limit) break;
  }
  return out;
}

export interface ComboState {
  open: boolean;
  /** The highlighted option (-1: none). */
  active: number;
}

export interface ComboStep extends ComboState {
  /** Choose the highlighted option. */
  pick: boolean;
  /** The key was used: prevent its default action. */
  handled: boolean;
}

/**
 * What a key does in the listbox of a combobox with `count` options: arrows move (wrapping) and
 * open it, Enter and Tab choose the highlighted option, Escape closes it. Typing leaves the
 * highlight at -1 so that Enter adds what was typed.
 */
export function comboKey(s: ComboState, count: number, key: string): ComboStep {
  const idle: ComboStep = { ...s, pick: false, handled: false };
  switch (key) {
    case 'ArrowDown':
      if (count === 0) return idle;
      return { open: true, active: s.open ? (s.active + 1) % count : 0, pick: false, handled: true };
    case 'ArrowUp':
      if (count === 0) return idle;
      return { open: true, active: s.open ? (s.active <= 0 ? count - 1 : s.active - 1) : count - 1, pick: false, handled: true };
    case 'Enter':
    case 'Tab':
      if (s.open && s.active >= 0 && s.active < count) return { open: false, active: -1, pick: true, handled: true };
      return idle;
    case 'Escape':
      if (s.open) return { open: false, active: -1, pick: false, handled: true };
      return idle;
    default:
      return idle;
  }
}

/**
 * Fetches suggestions for a typed prefix: waits `wait` ms after the last request, ignores answers
 * that a newer request has overtaken, and answers `[]` when the fetch fails (static suggestions
 * still show).
 */
export class SuggestSource {
  private timer: ReturnType<typeof setTimeout> | undefined;
  private seq = 0;

  constructor(
    private readonly fetcher: (query: string) => Promise<string[]>,
    private readonly wait = 200,
  ) {}

  request(query: string, deliver: (items: string[]) => void): void {
    this.cancel();
    const mine = ++this.seq;
    this.timer = setTimeout(() => {
      this.timer = undefined;
      this.fetcher(query).then(
        (items) => {
          if (mine === this.seq) deliver(items);
        },
        () => {
          if (mine === this.seq) deliver([]);
        },
      );
    }, this.wait);
  }

  /** Drops the pending request and the answer of one under way. */
  cancel(): void {
    if (this.timer !== undefined) clearTimeout(this.timer);
    this.timer = undefined;
    this.seq++;
  }
}
