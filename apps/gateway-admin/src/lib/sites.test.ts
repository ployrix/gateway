import { describe, expect, it } from 'vitest';
import type { Doc, Item } from './gwconfig';
import { bytes, routesFor, routesOfSite, serveRelease, shortDigest, siteFolder, siteNameProblem, staticRoutes, type SiteRelease } from './sites';

const ids = (routes: Item[]) => routes.map((r) => r.id);
const roots = (d: Doc) => (d.routes as { action: { root?: string } }[]).map((r) => r.action.root);
const rel = (root: string): SiteRelease => ({ id: 'x', created: 0, by: '', files: 1, bytes: 1, sha256: '', skipped: 0, stripped: '', root, served: false });

describe('static sites', () => {
  it('checks names like the server', () => {
    expect(siteNameProblem('blog-2')).toBeUndefined();
    for (const n of ['', '-a', 'Blog', 'a/b', 'a.b', 'a'.repeat(64)]) expect(siteNameProblem(n)).toBeDefined();
  });

  it('finds and switches the routes serving a site', () => {
    const folder = siteFolder(rel('/srv/sites/blog/releases/20261216-010101-0001'));
    expect(folder).toBe('/srv/sites/blog');
    const doc = {
      routes: [
        { id: 'a', action: { type: 'static', root: '/srv/sites/blog/releases/20261216-010101-0001', fallback: '/index.html' } },
        { id: 'b', action: { type: 'static', root: '/srv/sites/blogger/releases/x' } },
        { id: 'c', action: { type: 'forward', upstream: 'u' } },
      ],
    };
    expect(routesOfSite(doc, folder).map((r) => r.id)).toEqual(['a']);
    expect(staticRoutes(doc).map((r) => r.id)).toEqual(['a', 'b']);
    const next = serveRelease(doc, 'a', '/srv/sites/blog/releases/20261216-020202-0002');
    expect(next.routes).toEqual([
      { id: 'a', action: { type: 'static', root: '/srv/sites/blog/releases/20261216-020202-0002', fallback: '/index.html' } },
      doc.routes[1],
      doc.routes[2],
    ]);
  });

  it('offers no route whose redirect answers first', () => {
    const root = '/srv/sites/docs/releases/20261216-010101-0001';
    const www = (redirect: object) => ({ id: 'www', hosts: ['www.docs.example'], action: { type: 'static', root }, middlewares: { redirect: { to: 'https://docs.example', ...redirect } } });
    const doc = (redirect: object) => ({ routes: [{ id: 'docs', hosts: ['docs.example'], action: { type: 'static', root } }, www(redirect)] });
    const other = doc({ permanent: true, status: 308 });
    expect(staticRoutes(other).map((r) => r.id)).toEqual(['docs']);
    expect(routesOfSite(other, '/srv/sites/docs').map((r) => r.id)).toEqual(['docs']);
    // It goes along with the other, or its old release could never be deleted.
    const next = '/srv/sites/docs/releases/20261216-020202-0002';
    expect(roots(serveRelease(other, 'docs', next))).toEqual([next, next]);
    // One that redirects only some paths serves files to the others.
    const some = doc({ path: { type: 'replace_regex', regex: '^/old', with: '/new' } });
    expect(staticRoutes(some).map((r) => r.id)).toEqual(['docs', 'www']);
    expect(roots(serveRelease(some, 'docs', next))).toEqual([next, root]);
    // The files of one tenant do not go to a name of another.
    const [docs, name] = other.routes;
    expect(roots(serveRelease({ routes: [{ ...docs, tenant: 'a' }, { ...name, tenant: 'b' }] }, 'docs', next))).toEqual([next, root]);
  });

  it('frees the release that only a redirecting name still has', () => {
    const release = (n: number) => `/srv/sites/docs/releases/${n}`;
    const files = (id: string, host: string, root: string) => ({ id, hosts: [host], action: { type: 'static', root } });
    const www = (root: string, to = 'https://docs.example') => ({ ...files('docs-www', 'www.docs.example', root), middlewares: { redirect: { to, status: 308 } } });
    // The domain's own route was given another folder since, and nobody sees the other name's.
    const doc = { routes: [files('blog', 'blog.example', '/srv/www/blog'), files('docs', 'docs.example', '/srv/www/new'), www(release(1))] };
    // It goes along when its domain gets a release again,
    expect(roots(serveRelease(doc, 'docs', release(2)))).toEqual(['/srv/www/blog', release(2), release(2)]);
    expect(roots(serveRelease({ routes: [...doc.routes.slice(0, 2), www(release(1), 'https://docs.example:8443')] }, 'docs', release(2)))).toEqual(['/srv/www/blog', release(2), release(2)]);
    // and can be switched by itself, so that the site that visitors see stays as it is.
    expect(ids(routesFor(doc, '/srv/sites/docs'))).toEqual(['blog', 'docs', 'docs-www']);
    expect(ids(routesOfSite(doc, '/srv/sites/docs'))).toEqual(['docs-www']);
    expect(roots(serveRelease(doc, 'docs-www', release(2)))).toEqual(['/srv/www/blog', '/srv/www/new', release(2)]);
    // It is no place for the releases of another site, nor for one that its domain serves as well.
    expect(ids(routesFor(doc, '/srv/sites/blog'))).toEqual(['blog', 'docs']);
    expect(ids(routesFor({ routes: [files('docs', 'docs.example', release(1)), www(release(1))] }, '/srv/sites/docs'))).toEqual(['docs']);
    // Another domain's stays where it is.
    expect(roots(serveRelease(doc, 'blog', release(2)))).toEqual([release(2), '/srv/www/new', release(1)]);
  });

  it('leaves the redirecting name of another site as it is', () => {
    const files = (site: string) => ({ type: 'static', root: `/srv/sites/${site}/releases/1` });
    const doc = {
      routes: [
        { id: 'docs', action: files('docs') },
        { id: 'blog-www', action: files('blog'), middlewares: { redirect: { to: 'https://blog.example' } } },
        { id: 'new', action: { type: 'static', root: '' } },
        { id: 'empty-www', action: { type: 'forward', upstream: 'u' }, middlewares: { redirect: { to: 'https://u.example' } } },
      ],
    };
    expect((serveRelease(doc, 'docs', '/srv/sites/docs/releases/2').routes as Item[]).slice(1)).toEqual(doc.routes.slice(1));
    // A route without a folder so far has no other name to take along.
    expect((serveRelease(doc, 'new', '/srv/sites/docs/releases/2').routes as Item[])[3]).toEqual(doc.routes[3]);
  });

  it('formats sizes', () => {
    expect([bytes(10), bytes(2048), bytes(5 * 1024 * 1024)]).toEqual(['10 B', '2.0 KiB', '5.0 MiB']);
  });

  it('shortens content digests', () => {
    expect(shortDigest(`sha256:${'ab12'.repeat(16)}`)).toBe('sha256:ab12ab12ab12');
    expect(shortDigest('')).toBe('');
    expect(shortDigest(undefined)).toBe('');
    expect(shortDigest('sha256:xyz')).toBe('');
  });
});
