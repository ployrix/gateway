import { describe, expect, it } from 'vitest';
import { bytes, intInRange, daysUntil, docText, parseHash, relative } from './format';

describe('format', () => {
  it('relative time', () => {
    expect(relative(1000, 1002)).toBe('now');
    expect(relative(1000, 1090)).toBe('1 min ago');
    expect(relative(1000 + 7200, 1000)).toBe('in 2 h');
    expect(relative(null)).toBe('—');
  });
  it('days until', () => {
    expect(daysUntil(86400 * 3 + 5, 0)).toBe(3);
    expect(daysUntil(0, 86400)).toBe(-1);
  });
  it('bytes', () => {
    expect(bytes(512)).toBe('512 B');
    expect(bytes(1536)).toBe('1.5 KiB');
    expect(bytes(5 * 1024 * 1024)).toBe('5.0 MiB');
  });
  it('docText', () => {
    expect(docText(null)).toBe('');
    expect(docText({ a: 1 })).toBe('{\n  "a": 1\n}');
  });
  it('parseHash reads path and query', () => {
    const h = parseHash('#/reset?token=abc%20d');
    expect(h.path).toEqual(['reset']);
    expect(h.query.get('token')).toBe('abc d');
    expect(parseHash('').path).toEqual([]);
    expect(parseHash('#/security/users').path).toEqual(['security', 'users']);
  });
  it('intInRange', () => {
    expect(intInRange(24, 0, 720)).toBe(24);
    expect(intInRange('0', 0, 720)).toBe(0);
    expect(intInRange(721, 0, 720)).toBeNull();
    expect(intInRange(1.5, 1, 365)).toBeNull();
    expect(intInRange('', 1, 365)).toBeNull();
    expect(intInRange(null, 1, 365)).toBeNull();
  });
});
