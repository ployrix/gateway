// Static sites uploaded in the panel (`GET /sites`, crates/admin `sites`). A release is a folder
// of files; a `static` route serves it by naming its `root`. Serving another release, or rolling
// back, is an ordinary configuration change.
import { routeRedirect } from './forms';
import { isObject, list, str, strs, type Doc, type Item } from './gwconfig';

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

const rootOf = (r: Item): string => (isObject(r.action) && str(r.action, 'type') === 'static' ? str(r.action, 'root') : '');
const inSite = (r: Item, folder: string) => rootOf(r).startsWith(`${folder}/releases/`);

/**
 * Static routes of `doc` (any root) whose files visitors get. A domain's other name may have the
 * files as well, but its redirect answers first.
 */
export const staticRoutes = (doc: Doc | null): Item[] =>
  list(doc ?? {}, 'routes').filter((r) => isObject(r.action) && str(r.action, 'type') === 'static' && !routeRedirect(r));

/**
 * The routes that a release of the site whose folder is `folder` can be served on. A name that
 * only redirects is among them while no other route serves the release that it still has: that one
 * could not be deleted otherwise.
 */
export function routesFor(doc: Doc | null, folder: string): Item[] {
  const all = staticRoutes(doc);
  const left = list(doc ?? {}, 'routes').filter((r) => routeRedirect(r) && inSite(r, folder) && !all.some((s) => rootOf(s) === rootOf(r)));
  return [...all, ...left];
}

/** Those of them that serve a release of the site. */
export const routesOfSite = (doc: Doc | null, folder: string): Item[] => routesFor(doc, folder).filter((r) => inSite(r, folder));

/**
 * `doc` with route `routeId` serving `root` (other action fields kept). The other names that
 * redirect to it, or that have its files, go along if they are of the same tenant: they would keep
 * the old release from being deleted.
 */
export function serveRelease(doc: Doc, routeId: string, root: string): Doc {
  const routes = list(doc, 'routes');
  const main = routes.find((r) => str(r, 'id') === routeId) ?? {};
  const goes = (r: Item) => {
    // An address without a path: http(s)://host[:port].
    const to = str(routeRedirect(r) ?? {}, 'to').replace(/^https?:\/\/|:\d+$/g, '');
    const other = to !== '' && rootOf(r) !== '' && str(r, 'tenant') === str(main, 'tenant');
    return str(r, 'id') === routeId || (other && (rootOf(r) === rootOf(main) || strs(main, 'hosts').includes(to)));
  };
  return { ...doc, routes: routes.map((r) => (goes(r) ? { ...r, action: { ...(isObject(r.action) ? r.action : {}), type: 'static', root } } : r)) };
}

export function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(1)} MiB`;
  return `${(n / 1024 ** 3).toFixed(2)} GiB`;
}
