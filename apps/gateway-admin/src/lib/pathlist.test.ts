import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { addEntries, commitTyped, comboKey, entryProblems, filterSuggestions, mergeSuggestions, problemLines, removeAt, removeLast, splitEntries, SuggestSource } from './pathlist';
import { warmPathProblem } from './middleware';

describe('entries', () => {
  it('splits typed or pasted text on spaces, lines and commas', () => {
    expect(splitEntries('/a /b\n/c,/d,  ,\t/e')).toEqual(['/a', '/b', '/c', '/d', '/e']);
    expect(splitEntries('  \n ')).toEqual([]);
  });

  it('adds each entry once and in order', () => {
    expect(addEntries(['/a'], '/b /a\n/c /b')).toEqual(['/a', '/b', '/c']);
    expect(addEntries([], '')).toEqual([]);
  });

  it('stops at the maximum', () => {
    expect(addEntries(['/a'], '/b /c /d', 3)).toEqual(['/a', '/b', '/c']);
  });

  it('removes one entry, or the last', () => {
    expect(removeAt(['/a', '/b', '/c'], 1)).toEqual(['/a', '/c']);
    expect(removeLast(['/a', '/b'])).toEqual(['/a']);
    expect(removeLast([])).toEqual([]);
  });

  it('finishes entries typed before a separator', () => {
    expect(commitTyped('/a')).toEqual({ entries: [], rest: '/a' });
    expect(commitTyped('/a ')).toEqual({ entries: ['/a'], rest: '' });
    expect(commitTyped('/a,')).toEqual({ entries: ['/a'], rest: '' });
    expect(commitTyped('/a /b')).toEqual({ entries: ['/a'], rest: '/b' });
    expect(commitTyped('/a\n/b\n')).toEqual({ entries: ['/a', '/b'], rest: '' });
    expect(commitTyped(' ')).toEqual({ entries: [], rest: '' });
  });
});

describe('validation of entries', () => {
  it('marks each entry with the validator and lists the reasons', () => {
    const list = ['/ok', 'nope', '/a//b', '/c d'.replace(' ', '')];
    const problems = entryProblems(list, warmPathProblem);
    expect(problems.map((p) => p === null)).toEqual([true, false, false, true]);
    expect(problemLines(list, problems)).toEqual(['"nope" must start with "/".', '"/a//b" has "//".']);
    expect(entryProblems(list)).toEqual([null, null, null, null]);
  });

  it('shortens the list of reasons and long entries', () => {
    const list = ['a', 'b', 'c', 'd', 'e'];
    const lines = problemLines(list, entryProblems(list, warmPathProblem), 2);
    expect(lines).toHaveLength(3);
    expect(lines[2]).toBe('3 more entries are not valid.');
    expect(problemLines(['x'.repeat(100)], ['is bad'])[0]).toBe(`"${'x'.repeat(57)}..." is bad.`);
  });
});

describe('suggestions', () => {
  it('merges lists without repeating', () => {
    expect(mergeSuggestions(['/'], ['/a', '/'], ['/b'])).toEqual(['/', '/a', '/b']);
  });

  it('hides chosen entries and matches the start of paths', () => {
    const all = ['/', '/blog/one', '/blog/two', '/shop'];
    expect(filterSuggestions(all, ['/blog/one'], '/bl')).toEqual(['/blog/two']);
    expect(filterSuggestions(all, [], '')).toEqual(all);
    expect(filterSuggestions(all, [], '/BLOG/')).toEqual(['/blog/one', '/blog/two']);
    // What is typed in full is not offered back.
    expect(filterSuggestions(all, [], '/shop')).toEqual([]);
  });

  it('matches any part of hosts, and limits the list', () => {
    const hosts = ['shop.example.test', 'blog.example.test', 'other.test'];
    expect(filterSuggestions(hosts, [], 'example', 'contains')).toEqual(['shop.example.test', 'blog.example.test']);
    expect(filterSuggestions(hosts, [], '', 'contains', 2)).toEqual(['shop.example.test', 'blog.example.test']);
  });
});

describe('combobox keys', () => {
  const closed = { open: false, active: -1 };
  it('opens with the arrows and wraps', () => {
    expect(comboKey(closed, 3, 'ArrowDown')).toEqual({ open: true, active: 0, pick: false, handled: true });
    expect(comboKey(closed, 3, 'ArrowUp')).toEqual({ open: true, active: 2, pick: false, handled: true });
    expect(comboKey({ open: true, active: 2 }, 3, 'ArrowDown').active).toBe(0);
    expect(comboKey({ open: true, active: 0 }, 3, 'ArrowUp').active).toBe(2);
    expect(comboKey({ open: true, active: -1 }, 3, 'ArrowUp').active).toBe(2);
    expect(comboKey({ open: true, active: 0 }, 3, 'ArrowDown').active).toBe(1);
  });

  it('does nothing without options', () => {
    expect(comboKey(closed, 0, 'ArrowDown').handled).toBe(false);
    expect(comboKey({ open: true, active: 0 }, 0, 'Enter').pick).toBe(false);
  });

  it('picks the highlighted option with Enter or Tab, and only then', () => {
    for (const key of ['Enter', 'Tab']) {
      expect(comboKey({ open: true, active: 1 }, 3, key)).toEqual({ open: false, active: -1, pick: true, handled: true });
      // Nothing highlighted: the key keeps its normal job (adding typed text, moving on).
      expect(comboKey({ open: true, active: -1 }, 3, key)).toEqual({ open: true, active: -1, pick: false, handled: false });
      expect(comboKey(closed, 3, key).pick).toBe(false);
    }
  });

  it('closes with Escape only while open, and ignores other keys', () => {
    expect(comboKey({ open: true, active: 1 }, 3, 'Escape')).toEqual({ open: false, active: -1, pick: false, handled: true });
    expect(comboKey(closed, 3, 'Escape').handled).toBe(false);
    expect(comboKey({ open: true, active: 1 }, 3, 'a').handled).toBe(false);
  });
});

describe('debounced suggestions', () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it('asks once, after the wait, for the last query', async () => {
    const fetcher = vi.fn(async (q: string) => [`${q}x`]);
    const src = new SuggestSource(fetcher, 200);
    const got: string[][] = [];
    src.request('/a', (i) => got.push(i));
    vi.advanceTimersByTime(150);
    src.request('/ab', (i) => got.push(i));
    vi.advanceTimersByTime(199);
    expect(fetcher).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1);
    await vi.runAllTimersAsync();
    expect(fetcher).toHaveBeenCalledTimes(1);
    expect(fetcher).toHaveBeenCalledWith('/ab');
    expect(got).toEqual([['/abx']]);
  });

  it('drops an answer that a newer request overtook, and a cancelled one', async () => {
    let release: (v: string[]) => void = () => {};
    const slow = new Promise<string[]>((r) => (release = r));
    const fetcher = vi.fn().mockReturnValueOnce(slow).mockResolvedValueOnce(['/new']);
    const src = new SuggestSource(fetcher, 10);
    const got: string[][] = [];
    src.request('/a', (i) => got.push(i));
    await vi.advanceTimersByTimeAsync(10);
    src.request('/b', (i) => got.push(i));
    await vi.advanceTimersByTimeAsync(10);
    release(['/old']);
    await vi.runAllTimersAsync();
    expect(got).toEqual([['/new']]);
    src.request('/c', (i) => got.push(i));
    src.cancel();
    await vi.runAllTimersAsync();
    expect(got).toEqual([['/new']]);
  });

  it('answers an empty list when the fetch fails', async () => {
    const src = new SuggestSource(() => Promise.reject(new Error('down')), 5);
    const got: string[][] = [];
    src.request('/', (i) => got.push(i));
    await vi.runAllTimersAsync();
    expect(got).toEqual([[]]);
  });
});
