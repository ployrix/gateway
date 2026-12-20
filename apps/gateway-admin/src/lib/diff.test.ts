import { describe, expect, it } from 'vitest';
import { changedLines, collapseDiff, diffLines } from './diff';

const render = (a: string, b: string) => diffLines(a, b).map((o) => (o.op === 'same' ? ' ' : o.op === 'add' ? '+' : '-') + o.text);

describe('diffLines', () => {
  it('is all same for equal text', () => {
    expect(render('a\nb', 'a\nb')).toEqual([' a', ' b']);
  });
  it('finds an inserted, a removed and a changed line', () => {
    expect(render('a\nc', 'a\nb\nc')).toEqual([' a', '+b', ' c']);
    expect(render('a\nb\nc', 'a\nc')).toEqual([' a', '-b', ' c']);
    expect(render('a\nb\nc', 'a\nx\nc')).toEqual([' a', '-b', '+x', ' c']);
  });
  it('handles empty sides', () => {
    expect(render('', 'a')).toEqual(['+a']);
    expect(render('a', '')).toEqual(['-a']);
    expect(render('', '')).toEqual([]);
  });
  it('reorders as removes and adds', () => {
    const c = changedLines(diffLines('a\nb\nc\nd', 'd\nc\nb\na'));
    expect(c.added).toBeGreaterThan(0);
    expect(c.removed).toBe(c.added);
  });
  it('falls back for huge inputs without hanging', () => {
    const a = Array.from({ length: 2500 }, (_, i) => `a${i}`).join('\n');
    const b = Array.from({ length: 2500 }, (_, i) => `b${i}`).join('\n');
    expect(changedLines(diffLines(a, b))).toEqual({ added: 2500, removed: 2500 });
  });
});

describe('collapseDiff', () => {
  it('folds unchanged runs outside the context', () => {
    const a = Array.from({ length: 20 }, (_, i) => `l${i}`);
    const b = [...a];
    b[10] = 'changed';
    const rows = collapseDiff(diffLines(a.join('\n'), b.join('\n')), 2);
    expect(rows[0]).toEqual({ op: 'skip', count: 8 });
    expect(rows.at(-1)).toEqual({ op: 'skip', count: 7 });
    expect(rows.filter((r) => r.op === 'add')).toHaveLength(1);
  });
  it('shows nothing extra for identical text', () => {
    expect(collapseDiff(diffLines('a\nb', 'a\nb'))).toEqual([{ op: 'skip', count: 2 }]);
  });
});
