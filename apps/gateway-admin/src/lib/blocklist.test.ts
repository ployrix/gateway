import { describe, expect, it } from 'vitest';
import { asnListProblem, asnProblem, asnsOf, normalizeAsn } from './asn';
import { blocklistToForm, formToBlocklist, sourceLine, SPAMHAUS, validateBlocklist } from './blocklist';

const db = { asnDatabase: true };

describe('AS numbers', () => {
  it('are taken with and without AS', () => {
    expect(['AS64496', 'as64496', ' 64496 '].map(normalizeAsn)).toEqual(['64496', '64496', '64496']);
    expect(asnsOf('AS1\n2, as3')).toEqual([1, 2, 3]);
    for (const bad of ['0', 'AS', '4294967296', '-1', '1.5', 'Hetzner', '']) expect(asnProblem(bad), bad).not.toBeNull();
    expect(asnProblem('AS4294967295')).toBeNull();
  });
  it('may not repeat', () => {
    expect(asnListProblem('AS7\n8')).toBeUndefined();
    expect(asnListProblem('AS7\n7')).toMatch(/AS7 is listed twice/);
  });
});

describe('blocklist', () => {
  const stored = { sources: [SPAMHAUS, '/etc/bad.txt'], addresses: ['203.0.113.0/24'], asns: [64496], except: ['203.0.113.7'] };
  it('reads and writes the section, keeping unknown fields', () => {
    const f = blocklistToForm(stored);
    expect(f).toEqual({ spamhaus: true, sources: '/etc/bad.txt', addresses: '203.0.113.0/24', asns: 'AS64496', except: '203.0.113.7' });
    expect(formToBlocklist(stored, f)).toEqual(stored);
    expect(formToBlocklist({ ...stored, future: 1 }, f)).toEqual({ ...stored, future: 1 });
    expect(validateBlocklist(f, db)).toEqual({});
  });
  it('is gone when it blocks nobody', () => {
    const off = blocklistToForm(null);
    expect(formToBlocklist(stored, off)).toBeUndefined();
    expect(formToBlocklist(null, { ...off, spamhaus: true })).toEqual({ sources: [SPAMHAUS] });
    expect(validateBlocklist({ ...off, except: '203.0.113.7' }, db).except).toBeDefined();
  });
  it('is checked like the gateway checks it', () => {
    const f = blocklistToForm(null);
    for (const good of ['https://lists.example.com/bad.txt?x=1', '/etc/bad.txt']) expect(validateBlocklist({ ...f, sources: good }, db), good).toEqual({});
    for (const bad of ['http://lists.example.com/bad.txt', 'bad.txt', 'https://u:p@example.com/', '/a\n/a', SPAMHAUS]) expect(validateBlocklist({ ...f, sources: bad }, db).sources, bad).toBeDefined();
    expect(validateBlocklist({ ...f, addresses: '203.0.113.0/33' }, db).addresses).toBeDefined();
    expect(validateBlocklist({ ...f, asns: 'AS7' }, { asnDatabase: false }).asns).toMatch(/network database/);
    expect(validateBlocklist({ ...f, asns: 'AS7' }, db)).toEqual({});
  });
  it('says how a list is doing', () => {
    const s = { source: SPAMHAUS, entries: 1624, skipped: 0, updated_at: 1_000_000, error: null };
    expect(sourceLine(s, 1_000_600)).toBe('1,624 networks, updated 10 min ago.');
    expect(sourceLine({ ...s, skipped: 2 }, 1_000_600)).toMatch(/2 lines not understood/);
    expect(sourceLine({ ...s, updated_at: null })).toMatch(/first download/);
    expect(sourceLine({ ...s, updated_at: null, error: 'x' })).toMatch(/blocks nobody/);
  });
});
