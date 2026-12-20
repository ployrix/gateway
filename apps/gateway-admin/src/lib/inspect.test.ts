import { describe, expect, it } from 'vitest';
import { conditions, parseHeaderLines, question, splitTarget } from './inspect';

describe('route inspector input', () => {
  it('splits URLs and bare hosts', () => {
    expect(splitTarget('https://Shop.test:8443/a?b=1')).toEqual({ host: 'Shop.test:8443', path: '/a?b=1' });
    expect(splitTarget('shop.test')).toEqual({ host: 'shop.test', path: '/' });
    expect(splitTarget('shop.test?x')).toEqual({ host: 'shop.test', path: '/?x' });
    expect(splitTarget('  ')).toBe('give a URL or a host name');
    expect(splitTarget('https:///x')).toBe('the URL has no host');
  });

  it('reads header lines and refuses bad ones', () => {
    expect(parseHeaderLines('X-Beta: 1\n\nauthorization: Bearer a:b')).toEqual({ 'x-beta': '1', authorization: 'Bearer a:b' });
    expect(parseHeaderLines('nope')).toBe('line 1: write name: value');
    expect(parseHeaderLines('bad name: 1')).toBe('line 1: bad name is not a header name');
  });

  it('builds the question', () => {
    expect(question('a.test/api', 'POST', 'x-k: 1')).toEqual({ host: 'a.test', path: '/api', method: 'POST', headers: { 'x-k': '1' } });
    expect(question('', 'GET', '')).toBe('give a URL or a host name');
  });

  it('describes a route in words', () => {
    const r = { id: 'a', tenant: 't', hosts: [], path_prefix: '/api', path_exact: false, methods: ['POST'], header_names: ['x-k'], priority: 5, action: 'forward', target: 'u', middlewares: [], chosen: false };
    expect(conditions(r)).toBe('prefix /api · methods POST · headers x-k · priority 5');
  });
});
