import { describe, expect, it } from 'vitest';
import { applicableRoutes, nameProblem, parseMiddlewares, pick, present, routeFields, setSummary } from './middlewareSets';

const fields = [
  { field: 'ip_allowlist', label: 'Client address allow-list' },
  { field: 'rate_limit', label: 'Rate limit' },
  { field: 'response_headers', label: 'Response headers' },
  { field: 'compress', label: 'Compression' },
];

describe('middleware sets', () => {
  it('checks names like the gateway', () => {
    expect(nameProblem('strict-headers')).toBeNull();
    expect(nameProblem('')).toMatch(/name/);
    expect(nameProblem('Strict')).toMatch(/Lower-case/);
    expect(nameProblem('-x')).toMatch(/Lower-case/);
  });
  it('offers only the shareable middlewares a route has', () => {
    const route = { id: 'r', middlewares: { compress: true, ip_allowlist: [], basic_auth: [{ username: 'x' }], response_headers: { 'x-a': '1' } } };
    expect(routeFields(route, fields).map((f) => f.field)).toEqual(['response_headers', 'compress']);
    expect(pick(route, ['compress', 'rate_limit'])).toEqual({ compress: true });
    expect(present(false)).toBe(false);
    expect(present(0)).toBe(true);
  });
  it('skips redirect-only routes', () => {
    const doc = { routes: [{ id: 'a', action: { type: 'forward' } }, { id: 'b', action: { type: 'redirect_https' } }] };
    expect(applicableRoutes(doc, true)).toEqual(['a']);
    expect(applicableRoutes(null, true)).toEqual([]);
  });
  it('offers the panel\'s own routes to owners only', () => {
    const doc = { routes: [{ id: 'panel', tenant: 'system', action: { type: 'forward' } }, { id: 'a', tenant: 't', action: { type: 'forward' } }] };
    expect(applicableRoutes(doc, true)).toEqual(['panel', 'a']);
    expect(applicableRoutes(doc, false)).toEqual(['a']);
  });
  it('summarizes in the server order', () => {
    expect(setSummary({ middlewares: { compress: true, rate_limit: {} } }, fields)).toBe('Rate limit, Compression');
    expect(setSummary({ middlewares: {} }, fields)).toBe('(empty)');
  });
  it('parses the editor text', () => {
    expect(parseMiddlewares('{"compress": true}')).toEqual({ compress: true });
    expect(parseMiddlewares('[1]')).toMatch(/object/);
    expect(parseMiddlewares('{}')).toMatch(/at least one/);
    expect(parseMiddlewares('{')).toMatch(/Not valid JSON/);
  });
});
