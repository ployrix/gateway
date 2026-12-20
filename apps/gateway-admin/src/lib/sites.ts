// Static sites uploaded in the panel (`GET /sites`, crates/admin `sites`). A release is a folder
// of files; a `static` route serves it by naming its `root`. Serving another release, or rolling
// back, is an ordinary configuration change.
import { isObject, list, str, type Doc, type Item } from './gwconfig';

export interface SiteRelease {
  id: string;
  /** Unix seconds. */
  created: number;
  by: string;
  files: number;
  bytes: number;
  sha256: string;
  skipped: number;
  /** The single top-level folder the archive was unpacked from (`dist/`), or ''. */
  stripped: string;
  /** The document root to give a static route. */
  root: string;
  /** `sha256:<hex>` of the release's content manifest; '' until made (older releases). */
  content_digest?: string;
  /** A route of the running configuration serves it. */
  served: boolean;
}
export interface SiteEntry {
  name: string;
  releases: SiteRelease[];
}
export interface SiteList {
  enabled: boolean;
  limits?: { archive_bytes: number; unpacked_bytes: number; entries: number; releases: number };
  sites: SiteEntry[];
}

/** `sha256:0123456789ab`: a digest short enough for a table; '' when there is none. */
export function shortDigest(d: string | undefined): string {
  const m = /^sha256:([0-9a-f]{12})[0-9a-f]{52}$/.exec(d ?? '');
  return m ? `sha256:${m[1]}` : '';
}

/** The same rule as the server: 1-63 lower-case letters, digits and '-', not starting with '-'. */
export function siteNameProblem(name: string): string | undefined {
  if (name === '') return 'Name the site.';
  if (!/^[a-z0-9][a-z0-9-]{0,62}$/.test(name)) return "1-63 lower-case letters, digits and '-'.";
  return undefined;
}

export const ARCHIVE_TYPES = '.tar.gz,.tgz,.tar,.zip,application/gzip,application/zip,application/x-tar';

/** The folder holding a site's releases, from any of its release roots. */
export function siteFolder(release: SiteRelease): string {
  return release.root.replace(/\/releases\/[^/]+$/, '');
}

/** Static routes of `doc` serving a release of the site whose folder is `folder`. */
export function routesOfSite(doc: Doc | null, folder: string): Item[] {
  return list(doc ?? {}, 'routes').filter((r) => {
    const a = isObject(r.action) ? r.action : {};
    return str(a, 'type') === 'static' && str(a, 'root').startsWith(`${folder}/releases/`);
  });
}

/** Static routes of `doc` (any root): the ones a release can be served on. */
export const staticRoutes = (doc: Doc | null): Item[] => list(doc ?? {}, 'routes').filter((r) => isObject(r.action) && str(r.action, 'type') === 'static');

/** `doc` with route `routeId` serving `root` (other action fields kept). */
export function serveRelease(doc: Doc, routeId: string, root: string): Doc {
  const routes = list(doc, 'routes').map((r) => (str(r, 'id') === routeId ? { ...r, action: { ...(isObject(r.action) ? r.action : {}), type: 'static', root } } : r));
  return { ...doc, routes };
}

export function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(1)} MiB`;
  return `${(n / 1024 ** 3).toFixed(2)} GiB`;
}
