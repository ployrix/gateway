import { describe, expect, it } from 'vitest';
import { COUNTRIES, COUNTRY_NAMES, countryProblem, normalizeCode, suggestCountries } from './countries';

describe('the country table', () => {
  it('has unique upper-case two-letter codes with names', () => {
    expect(COUNTRIES.length).toBeGreaterThanOrEqual(249);
    const codes = COUNTRIES.map((c) => c.code);
    expect(new Set(codes).size).toBe(codes.length);
    for (const c of COUNTRIES) {
      expect(c.code).toMatch(/^[A-Z]{2}$/);
      expect(c.name.length).toBeGreaterThan(2);
    }
    expect([...codes].sort()).toEqual(codes);
    expect(COUNTRY_NAMES.IT).toBe('Italy');
    expect(COUNTRY_NAMES.TR).toBe('Turkey');
    expect(COUNTRY_NAMES.IN).toBe('India');
  });
});

describe('normalizeCode and countryProblem', () => {
  it('upper-cases codes and turns an exact name into its code', () => {
    expect(normalizeCode('it')).toBe('IT');
    expect(normalizeCode(' tr ')).toBe('TR');
    expect(normalizeCode('Italy')).toBe('IT');
    expect(normalizeCode('india')).toBe('IN');
    expect(normalizeCode('Atlantis')).toBe('ATLANTIS');
  });
  it('checks the shape the gateway checks', () => {
    expect(countryProblem('IT')).toBeNull();
    expect(countryProblem('XK')).toBeNull();
    expect(countryProblem('it')).toMatch(/two-letter/);
    expect(countryProblem('ITA')).toMatch(/two-letter/);
    expect(countryProblem('I1')).toMatch(/two-letter/);
    expect(countryProblem('')).toMatch(/two-letter/);
    expect(countryProblem('Italy')).toMatch(/use the code IT/);
  });
});

describe('suggestCountries', () => {
  it('matches by code or name, best first, without chosen entries', () => {
    expect(suggestCountries('it', [])[0]).toBe('IT');
    expect(suggestCountries('ital', [])).toEqual(['IT']);
    expect(suggestCountries('tur', [])).toContain('TR');
    expect(suggestCountries('tur', [])).not.toContain('IT');
    expect(suggestCountries('ind', []).slice(0, 2).sort()).toEqual(['ID', 'IN']);
    expect(suggestCountries('in', [])[0]).toBe('IN');
    expect(suggestCountries('ital', ['IT'])).toEqual([]);
    expect(suggestCountries('zzzz', [])).toEqual([]);
  });
  it('matches a word inside a name and caps the list', () => {
    expect(suggestCountries('kingdom', [])).toEqual(['GB']);
    expect(suggestCountries('', [])).toHaveLength(8);
    expect(suggestCountries('a', [], 3)).toHaveLength(3);
  });
});
