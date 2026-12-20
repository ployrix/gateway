import { describe, expect, it } from 'vitest';
import { highlightHtml, highlightJson } from './highlight';

describe('highlightJson', () => {
  it('splits keys, strings, numbers, literals and punctuation', () => {
    const [line] = highlightJson('  "a": "x", "n": -1.5e3, "b": true, "z": null');
    const flat = (line ?? []).map((t) => `${t.c ?? '-'}:${t.t}`);
    expect(flat).toContain('k:"a"');
    expect(flat).toContain('s:"x"');
    expect(flat).toContain('n:-1.5e3');
    expect(flat).toContain('n:true');
    expect(flat).toContain('n:null');
  });
  it('keeps escapes inside strings and survives unterminated ones', () => {
    expect(highlightJson('"a\\"b"')[0]).toEqual([{ t: '"a\\"b"', c: 's' }]);
    expect(highlightJson('"open')[0]).toEqual([{ t: '"open', c: 's' }]);
  });
  it('has one entry per line, empty for blank lines', () => {
    const l = highlightJson('{\n\n}');
    expect(l).toHaveLength(3);
    expect(l[1]).toEqual([]);
    expect(l[0]).toEqual([{ t: '{', c: 'p' }]);
  });
  it('round-trips the text', () => {
    const src = '{\n  "a": [1, 2, {"b": "c"}],\n  "d": bogus\n}';
    expect(highlightJson(src).map((l) => l.map((t) => t.t).join('')).join('\n')).toBe(src);
  });
});

describe('highlightHtml', () => {
  const flat = (src: string) => highlightHtml(src).map((l) => l.map((t) => `${t.c ?? '-'}:${t.t}`));
  it('marks tags, attributes, values, comments and placeholders', () => {
    const [line = []] = flat('<a href="/x" hidden>Hi {{host}}</a><!-- c -->');
    expect(line).toEqual(['p:<', 'k:a', '-: ', 'n:href', 'p:=', 's:"/x"', '-: ', 'n:hidden', 'p:>', '-:Hi ', 's:{{host}}', 'p:</', 'k:a', 'p:>', 'c:<!-- c -->']);
  });
  it('carries comments and tags across lines', () => {
    const l = flat('<!-- a\nb -->\n<p\n class=x>');
    expect(l[0]).toEqual(['c:<!-- a']);
    expect(l[1]).toEqual(['c:b -->']);
    expect(l[3]).toEqual(['-: ', 'n:class', 'p:=', 's:x', 'p:>']);
  });
  it('round-trips the text and leaves a lone < alone', () => {
    const src = '<!doctype html>\n<style>a { b: c }</style>\n1 < 2 {{ x }}\n<p class="open';
    expect(highlightHtml(src).map((l) => l.map((t) => t.t).join('')).join('\n')).toBe(src);
    expect(highlightHtml('1 < 2')[0]).toEqual([{ t: '1 < 2' }]);
  });
});
