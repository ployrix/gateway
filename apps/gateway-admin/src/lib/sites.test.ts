import { describe, expect, it } from 'vitest';
import { bytes, routesOfSite, serveRelease, shortDigest, siteFolder, siteNameProblem, staticRoutes, type SiteRelease } from './sites';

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
