import { describe, expect, it } from 'vitest';
import { lineStart, locatePath, parsePath, scanCursor, syntaxError } from './jsonpath';

/** The text before `|` is scanned with the cursor at `|`. */
function at(src: string) {
  const offset = src.indexOf('|');
  return scanCursor(src.replace('|', ''), offset);
}

describe('scanCursor', () => {
  it('finds key position in an empty object', () => {
    const c = at('{ | }');
    expect(c).toMatchObject({ position: 'key', container: 'object', path: [], prefix: '', siblings: [] });
  });
  it('finds a partially typed quoted key and its replace range', () => {
    const c = at('{"routes": [], "li|"}');
    expect(c.position).toBe('key');
    expect(c.inString).toBe(true);
    expect(c.prefix).toBe('li');
    expect(c.siblings).toEqual(['routes']);
    expect(c.from).toBe(15);
    expect(c.to).toBe(19);
  });
  it('treats an unquoted word as a key being typed', () => {
    const c = at('{ ver| }');
    expect(c).toMatchObject({ position: 'key', prefix: 'ver', inString: false, from: 2, to: 5 });
  });
  it('finds value position after a colon, with the key', () => {
    expect(at('{"version": |}')).toMatchObject({ position: 'value', key: 'version', path: [] });
    expect(at('{"protocol": "ht|"}')).toMatchObject({ position: 'value', key: 'protocol', prefix: 'ht', inString: true });
    expect(at('{"path_exact": tr|}')).toMatchObject({ position: 'value', key: 'path_exact', prefix: 'tr', inString: false });
  });
  it('tracks the path through objects and arrays', () => {
    const c = at('{"routes": [{"id": "a"}, {"id": "b", "action": {"type": |}}]}');
    expect(c.path).toEqual(['routes', 1, 'action']);
    expect(c.key).toBe('type');
    expect(c.siblings).toEqual(['type']);
  });
  it('knows string literals already in the object (the type tag)', () => {
    const c = at('{"action": {"type": "forward", |}}');
    expect(c.position).toBe('key');
    expect(c.literals).toEqual({ type: 'forward' });
    expect(c.siblings).toEqual(['type']);
  });
  it('is in value position inside arrays', () => {
    const c = at('{"listeners": ["web", |]}');
    expect(c).toMatchObject({ position: 'value', container: 'array', path: ['listeners'], key: null });
    expect(at('{"listeners": [|]}').position).toBe('value');
  });
  it('is none after a complete value and before a colon', () => {
    expect(at('{"a": 1 |}').position).toBe('none');
    expect(at('{"a" |}').position).toBe('none');
  });
  it('recovers from broken text before the cursor', () => {
    const c = at('{"a": [1, 2,, "x" "y", {"k": |');
    expect(c.position).toBe('value');
    expect(c.key).toBe('k');
  });
  it('handles escapes and braces inside strings', () => {
    const c = at('{"a": "x\\"{[", "b": |}');
    expect(c).toMatchObject({ position: 'value', key: 'b', siblings: ['a', 'b'], path: [] });
  });
  it('reports a following colon for a key in a string', () => {
    expect(at('{"na|": 1}').keyHasColon).toBe(true);
    expect(at('{"na|"}').keyHasColon).toBe(false);
  });
  it('an unterminated string ends at the cursor', () => {
    const c = at('{"na|');
    expect(c).toMatchObject({ position: 'key', prefix: 'na', from: 1, to: 4 });
  });
  it('root level has no container', () => {
    expect(at('|').container).toBeNull();
    expect(at('|').position).toBe('none');
  });
});

describe('syntaxError', () => {
  it('is null for valid JSON', () => {
    expect(syntaxError('{"a": [1, 2]}')).toBeNull();
  });
  it('gives a line and column', () => {
    const e = syntaxError('{\n  "a": 1,\n  "b": ,\n}');
    expect(e).not.toBeNull();
    expect(e!.line).toBe(3);
    expect(e!.column).toBeGreaterThan(1);
  });
  it('points at the end for truncated input', () => {
    const e = syntaxError('{"a": [1, 2');
    expect(e!.line).toBe(1);
    expect(e!.column).toBeGreaterThan(5);
  });
  it('reports empty text', () => {
    expect(syntaxError('')).not.toBeNull();
  });
});

describe('lineStart', () => {
  it('maps a 1-based line to an offset', () => {
    expect(lineStart('ab\ncd\nef', 1)).toBe(0);
    expect(lineStart('ab\ncd\nef', 3)).toBe(6);
    expect(lineStart('ab', 5)).toBe(2);
  });
});

describe('parsePath and locatePath', () => {
  const doc = '{\n  "routes": [\n    {"id": "a"},\n    {\n      "id": "b",\n      "middlewares": {"compress": true}\n    }\n  ],\n  "x.y": 1\n}';
  it('splits names and indexes', () => {
    expect(parsePath('routes[1].middlewares.compress')).toEqual(['routes', 1, 'middlewares', 'compress']);
    expect(parsePath('a[0][2]')).toEqual(['a', 0, 2]);
    expect(parsePath('')).toEqual([]);
  });
  it('finds the key of a nested value', () => {
    expect(locatePath(doc, parsePath('routes[1].middlewares.compress'))).toEqual({ line: 6, column: 23 });
    expect(locatePath(doc, parsePath('routes[1]'))).toEqual({ line: 4, column: 5 });
  });
  it('stops at the deepest part that exists', () => {
    expect(locatePath(doc, parsePath('routes[1].middlewares.rate_limit'))).toEqual({ line: 6, column: 7 });
    expect(locatePath(doc, parsePath('routes[7]'))).toEqual({ line: 2, column: 3 });
  });
  it('gives up on text that is not JSON', () => {
    expect(locatePath('{"a": ', ['a'])).toBeNull();
  });
});
