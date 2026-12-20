import { describe, expect, it } from 'vitest';
import { applyEdit, lineCol, onBackspace, onEnter, onTab, onType } from './editing';

/** `a|b` is a caret, `a«b»c` a selection. */
function parse(src: string): { text: string; from: number; to: number } {
  const sel = /«(.*?)»/s.exec(src);
  if (sel) return { text: src.replace(/[«»]/g, ''), from: sel.index, to: sel.index + (sel[1] as string).length };
  const i = src.indexOf('|');
  return { text: src.replace('|', ''), from: i, to: i };
}
function show(r: { text: string; selStart: number; selEnd: number }): string {
  const { text, selStart, selEnd } = r;
  return selStart === selEnd ? `${text.slice(0, selStart)}|${text.slice(selStart)}` : `${text.slice(0, selStart)}«${text.slice(selStart, selEnd)}»${text.slice(selEnd)}`;
}
const enter = (s: string) => { const p = parse(s); return show(applyEdit(p.text, onEnter(p.text, p.from, p.to))); };
const type = (s: string, ch: string) => { const p = parse(s); const e = onType(p.text, p.from, p.to, ch); return e ? show(applyEdit(p.text, e)) : null; };
const tab = (s: string, out = false) => { const p = parse(s); const e = onTab(p.text, p.from, p.to, out); return e ? show(applyEdit(p.text, e)) : null; };

describe('Enter', () => {
  it('keeps the indent', () => {
    expect(enter('  "a": 1,|')).toBe('  "a": 1,\n  |');
    expect(enter('|')).toBe('\n|');
  });
  it('indents after an opening bracket', () => {
    expect(enter('{|')).toBe('{\n  |');
    expect(enter('  "a": [|')).toBe('  "a": [\n    |');
  });
  it('opens a block between a pair', () => {
    expect(enter('{|}')).toBe('{\n  |\n}');
    expect(enter('  "a": [|]')).toBe('  "a": [\n    |\n  ]');
  });
  it('replaces a selection', () => {
    expect(enter('{«ab»}')).toBe('{\n  |\n}');
  });
});

describe('typing', () => {
  it('closes brackets and quotes', () => {
    expect(type('|', '{')).toBe('{|}');
    expect(type('{"a": |}', '[')).toBe('{"a": [|]}');
    expect(type('{ |}', '"')).toBe('{ "|"}');
  });
  it('steps over a closer', () => {
    expect(type('{|}', '}')).toBe('{}|');
    expect(type('[1|]', ']')).toBe('[1]|');
    expect(type('"a|"', '"')).toBe('"a"|');
  });
  it('does not close before a word or inside a string', () => {
    expect(type('|abc', '{')).toBeNull();
    expect(type('"a|"', '{')).toBeNull();
    expect(type('a|', '"')).toBeNull();
    expect(type('{"a": "x|y"}', '"')).toBeNull();
    expect(type('{ |x}', '"')).toBeNull();
  });
  it('wraps a selection', () => {
    expect(type('«abc»', '"')).toBe('"«abc»"');
    expect(type('«1, 2»', '[')).toBe('[«1, 2»]');
  });
  it('leaves other keys alone', () => {
    expect(type('|', 'a')).toBeNull();
    expect(type('|', '}')).toBeNull();
  });
});

describe('backspace', () => {
  it('removes an empty pair', () => {
    const p = parse('{|}');
    expect(show(applyEdit(p.text, onBackspace(p.text, p.from, p.to)!))).toBe('|');
    expect(onBackspace('[]', 1, 1)).not.toBeNull();
    expect(onBackspace('""', 1, 1)).not.toBeNull();
  });
  it('is the browser default elsewhere', () => {
    expect(onBackspace('{a}', 2, 2)).toBeNull();
    expect(onBackspace('{}', 0, 0)).toBeNull();
    expect(onBackspace('ab', 0, 2)).toBeNull();
  });
});

describe('Tab', () => {
  it('inserts two spaces at the caret', () => {
    expect(tab('a|b')).toBe('a  |b');
  });
  it('indents the selected lines', () => {
    expect(tab('a\n«b\nc»\nd')).toBe('a\n  «b\n  c»\nd');
    expect(tab('«a\n\nb»')).toBe('  «a\n\n  b»');
  });
  it('does not include a line the selection only touches', () => {
    expect(tab('«a\n»b')).toBe('  «a\n»b');
  });
  it('outdents', () => {
    expect(tab('  a|\n    b', true)).toBe('a|\n    b');
    expect(tab('«    a\n  b»', true)).toBe('«  a\nb»');
    expect(tab('a|', true)).toBe('a|');
    expect(tab(' a|', true)).toBe('a|');
  });
});

describe('lineCol', () => {
  it('is 1-based', () => {
    expect(lineCol('ab\ncd', 0)).toEqual({ line: 1, column: 1 });
    expect(lineCol('ab\ncd', 4)).toEqual({ line: 2, column: 2 });
    expect(lineCol('ab\n', 3)).toEqual({ line: 2, column: 1 });
  });
});
