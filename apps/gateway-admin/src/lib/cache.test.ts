import { describe, expect, it } from 'vitest';
import { hitRatio, purgeRequest, purgeTagProblem, purgeTargets, purgeUrlProblem, tenantForHost, totals, type HostCacheStats, type PurgeForm } from './cache';

const row = (o: Partial<HostCacheStats> = {}): HostCacheStats => ({ tenant: 't', host: 'a.test', hit: 6, private_hit: 0, stale: 1, revalidated: 1, miss: 1, bypass: 1, warmed: 0, ...o });
const form = (o: Partial<PurgeForm> = {}): PurgeForm => ({ tenant: 'shop', host: 'a.test', mode: 'all', items: '', ...o });

describe('hit ratio', () => {
  it('counts hit, stale and revalidated as served from the cache', () => {
    expect(totals(row())).toEqual({ served: 8, total: 10 });
    expect(hitRatio(row())).toBe('80.0%');
    expect(hitRatio(row({ hit: 0, stale: 0, revalidated: 0, miss: 0, bypass: 0 }))).toBe('–');
    expect(hitRatio(row({ miss: 0, bypass: 0, hit: 3, stale: 0, revalidated: 0 }))).toBe('100.0%');
    // Hits on logged-in visitors' pages count too.
    expect(totals(row({ hit: 2, private_hit: 4 }))).toEqual({ served: 8, total: 10 });
  });
});

describe('purge request', () => {
  it('purges everything of a tenant or a host', () => {
    expect(purgeRequest(form())).toEqual({ body: { tenant: 'shop', host: 'a.test', all: true } });
    expect(purgeRequest(form({ host: '' }))).toEqual({ body: { tenant: 'shop', all: true } });
    expect(purgeRequest(form({ host: ' A.Test ' }))).toEqual({ body: { tenant: 'shop', host: 'a.test', all: true } });
  });

  it('purges URLs of one host, once each', () => {
    expect(purgeRequest(form({ mode: 'urls', items: '/a\n/b?x=1\n/a' }))).toEqual({ body: { tenant: 'shop', host: 'a.test', urls: ['/a', '/b?x=1'] } });
    expect(purgeRequest(form({ mode: 'urls', host: '', items: '/a' }))).toHaveProperty('error');
    expect(purgeRequest(form({ mode: 'urls', items: '' }))).toHaveProperty('error');
    for (const bad of ['a', '//x', '/a b', '/a#x', '/é', '/' + 'x'.repeat(2048)]) {
      expect(purgeRequest(form({ mode: 'urls', items: bad })), bad).toHaveProperty('error');
    }
    const many = Array.from({ length: 257 }, (_, i) => `/${i}`).join('\n');
    expect(purgeRequest(form({ mode: 'urls', items: many }))).toHaveProperty('error');
  });

  it('purges tags with or without a host', () => {
    expect(purgeRequest(form({ mode: 'tags', host: '', items: 'post-1\nhome' }))).toEqual({ body: { tenant: 'shop', tags: ['post-1', 'home'] } });
    expect(purgeRequest(form({ mode: 'tags', items: '' }))).toHaveProperty('error');
    expect(purgeRequest(form({ mode: 'tags', items: 'a,b' }))).toHaveProperty('error');
    expect(purgeRequest(form({ mode: 'tags', items: 't'.repeat(129) }))).toHaveProperty('error');
  });

  it('asks for a soft purge of URLs or tags only', () => {
    expect(purgeRequest(form({ mode: 'urls', items: '/a', soft: true }))).toEqual({ body: { tenant: 'shop', host: 'a.test', urls: ['/a'], soft: true } });
    expect(purgeRequest(form({ mode: 'tags', items: 'post-1', soft: true }))).toEqual({ body: { tenant: 'shop', host: 'a.test', tags: ['post-1'], soft: true } });
    expect(purgeRequest(form({ mode: 'tags', items: 'post-1', soft: false }))).toEqual({ body: { tenant: 'shop', host: 'a.test', tags: ['post-1'] } });
    // Everything is always removed.
    expect(purgeRequest(form({ mode: 'all', soft: true }))).toEqual({ body: { tenant: 'shop', host: 'a.test', all: true } });
  });

  it('names a tenant and a plain host', () => {
    for (const tenant of ['', 'Shop', 'a b', 'a&b']) expect(purgeRequest(form({ tenant })), tenant).toHaveProperty('error');
    for (const host of ['a b', 'a/b', 'a&tenant=b', 'a?b']) expect(purgeRequest(form({ host })), host).toHaveProperty('error');
  });
});

describe('purge entries', () => {
  it('checks URLs and tags the way the request does', () => {
    expect(purgeUrlProblem('/blog/?page=2')).toBeNull();
    for (const bad of ['blog', '//evil.test', '/a#b', '/a b', '/\u00e9', `/${'a'.repeat(2048)}`]) expect(purgeUrlProblem(bad), bad).not.toBeNull();
    expect(purgeTagProblem('post-12')).toBeNull();
    for (const bad of ['a,b', 'a b', 't'.repeat(129)]) expect(purgeTagProblem(bad), bad).not.toBeNull();
    // Whatever the chips accept, the request accepts.
    expect('body' in purgeRequest(form({ mode: 'urls', items: '/blog/?page=2\n/a' }))).toBe(true);
  });
});

describe('hosts and tenants of the purge form', () => {
  const stats = [row({ tenant: 'shop', host: 'a.test' }), row({ tenant: 'blog', host: 'b.test' })];
  const doc = {
    routes: [
      { tenant: 'shop', hosts: ['a.test', 'www.a.test', '*.a.test'], middlewares: { cache: { default_ttl_seconds: 60 } } },
      { tenant: 'shop', hosts: ['nocache.test'], middlewares: {} },
      { tenant: 'blog', hosts: ['A.test'], middlewares: { cache: {} } },
      { hosts: ['x.test'], middlewares: { cache: {} } },
    ],
  };

  it('lists counters and cached routes, once each, without wildcards', () => {
    expect(purgeTargets(stats, doc)).toEqual([
      { tenant: 'blog', host: 'a.test' },
      { tenant: 'shop', host: 'a.test' },
      { tenant: 'blog', host: 'b.test' },
      { tenant: 'shop', host: 'www.a.test' },
    ]);
    expect(purgeTargets([], null)).toEqual([]);
    expect(purgeTargets([], { routes: 'x' })).toEqual([]);
  });

  it('fills the tenant of a chosen host', () => {
    const t = purgeTargets(stats, doc);
    expect(tenantForHost(t, 'b.test', '')).toBe('blog');
    expect(tenantForHost(t, 'B.TEST', 'shop')).toBe('blog');
    // Two tenants serve the host: keep the one chosen, else leave it to the user.
    expect(tenantForHost(t, 'a.test', 'shop')).toBe('shop');
    expect(tenantForHost(t, 'a.test', '')).toBeNull();
    expect(tenantForHost(t, 'unknown.test', 'shop')).toBeNull();
  });
});
