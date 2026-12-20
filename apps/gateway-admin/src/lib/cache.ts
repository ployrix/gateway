// The gateway's page cache from the panel: the purge request and the hit ratio per host.
// Limits are the gateway's (docs/CONFIGURATION.md, "POST /cache/purge").

export interface HostCacheStats {
  tenant: string;
  host: string;
  hit: number;
  /** Hits on logged-in visitors' own pages. */
  private_hit: number;
  stale: number;
  revalidated: number;
  miss: number;
  bypass: number;
  /** Pages the gateway fetched itself (warm-up). */
  warmed: number;
}

export type PurgeBody = { tenant: string; host?: string } & ({ all: true } | { urls: string[]; soft?: true } | { tags: string[]; soft?: true });

export type PurgeMode = 'all' | 'urls' | 'tags';

export const URLS_MAX = 256;
export const TAGS_MAX = 256;
export const URL_BYTES_MAX = 2048;
export const TAG_BYTES_MAX = 128;

/** Requests answered from the cache, and all of them. */
export function totals(s: HostCacheStats): { served: number; total: number } {
  const served = s.hit + s.private_hit + s.stale + s.revalidated;
  return { served, total: served + s.miss + s.bypass };
}

/** "85.0%", or a dash before the first request. */
export function hitRatio(s: HostCacheStats): string {
  const { served, total } = totals(s);
  return total === 0 ? '–' : `${((served / total) * 100).toFixed(1)}%`;
}

const ID = /^[a-z0-9][a-z0-9._-]{0,127}$/;
const HOST = /^[A-Za-z0-9.-]{1,253}$/;

export interface PurgeForm {
  tenant: string;
  host: string;
  mode: PurgeMode;
  /** One path (with an optional query) per line, or one tag per line. */
  items: string;
  /** Mark the pages stale (refreshed in the background) instead of removing them; URLs and tags only. */
  soft?: boolean;
}

/** The request to send, or what to fix. */
export function purgeRequest(f: PurgeForm): { body: PurgeBody } | { error: string } {
  const tenant = f.tenant.trim();
  const host = f.host.trim().toLowerCase();
  if (!ID.test(tenant)) return { error: "Tenant: 1 to 128 characters of a-z, 0-9, '.', '_' or '-'." };
  if (host !== '' && !HOST.test(host)) return { error: "Host: a DNS name (letters, digits, '.' and '-')." };
  const base = { tenant, ...(host ? { host } : {}) };
  if (f.mode === 'all') return { body: { ...base, all: true } };
  const items = [...new Set(f.items.split('\n').map((l) => l.trim()).filter(Boolean))];
  if (f.mode === 'urls') {
    if (host === '') return { error: 'Purging URLs needs a host.' };
    if (items.length === 0) return { error: 'Enter at least one path, such as /blog/ or /shop?page=2.' };
    if (items.length > URLS_MAX) return { error: `At most ${URLS_MAX} URLs.` };
    const bad = items.find((u) => !u.startsWith('/') || u.startsWith('//') || u.includes('#') || !/^[\x21-\x7e]+$/.test(u) || u.length > URL_BYTES_MAX);
    if (bad) return { error: `"${bad.slice(0, 40)}": a URL is a path starting with "/", with an optional query, no spaces or #, up to ${URL_BYTES_MAX} characters.` };
    return { body: { ...base, urls: items, ...(f.soft ? { soft: true as const } : {}) } };
  }
  if (items.length === 0) return { error: 'Enter at least one tag.' };
  if (items.length > TAGS_MAX) return { error: `At most ${TAGS_MAX} tags.` };
  const bad = items.find((t) => !/^[\x21-\x7e]+$/.test(t) || t.includes(',') || t.length > TAG_BYTES_MAX);
  if (bad) return { error: `"${bad.slice(0, 40)}": a tag is 1 to ${TAG_BYTES_MAX} visible characters without a comma.` };
  return { body: { ...base, tags: items, ...(f.soft ? { soft: true as const } : {}) } };
}

/** Why a purge URL is not valid, or null (same rules as the purge request). */
export function purgeUrlProblem(u: string): string | null {
  if (!u.startsWith('/') || u.startsWith('//')) return 'is not a path starting with "/"';
  if (u.includes('#')) return 'has a "#"';
  if (!/^[\x21-\x7e]+$/.test(u)) return 'has a space, control or non-ASCII character';
  if (u.length > URL_BYTES_MAX) return `is longer than ${URL_BYTES_MAX} characters`;
  return null;
}

/** Why a tag is not valid, or null. */
export function purgeTagProblem(t: string): string | null {
  if (!/^[\x21-\x7e]+$/.test(t)) return 'has a space, control or non-ASCII character';
  if (t.includes(',')) return 'has a comma';
  if (t.length > TAG_BYTES_MAX) return `is longer than ${TAG_BYTES_MAX} characters`;
  return null;
}

/**
 * The tags the WordPress plugin sends: `post-<id>`, `term-<id>` and `user-<id>` too, which are
 * typed with their number. `*` drops everything of the tenant's route, `private` the visitors' pages.
 */
export const WORDPRESS_TAGS = ['home', 'archive', 'feed', 'private', '*'] as const;

/** A host the cache knows (it has counters, or a route with a cache rule) and its tenant. */
export interface PurgeTarget {
  tenant: string;
  host: string;
}

const EXACT_HOST = /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/;

/**
 * Hosts and tenants for the purge form: every (tenant, host) with counters, and the exact hosts of
 * the configuration's routes that have a cache rule (wildcards cannot be purged by name).
 */
export function purgeTargets(stats: readonly HostCacheStats[], doc: unknown): PurgeTarget[] {
  const seen = new Set<string>();
  const out: PurgeTarget[] = [];
  const add = (tenant: unknown, host: unknown) => {
    if (typeof tenant !== 'string' || typeof host !== 'string') return;
    const h = host.trim().toLowerCase();
    if (tenant === '' || !EXACT_HOST.test(h) || h.length > 253) return;
    const k = `${tenant}\0${h}`;
    if (seen.has(k)) return;
    seen.add(k);
    out.push({ tenant, host: h });
  };
  for (const s of stats) add(s.tenant, s.host);
  const routes = doc && typeof doc === 'object' ? (doc as { routes?: unknown }).routes : undefined;
  if (Array.isArray(routes)) {
    for (const r of routes) {
      if (!r || typeof r !== 'object') continue;
      const route = r as { tenant?: unknown; hosts?: unknown; middlewares?: { cache?: unknown } };
      if (!route.middlewares || typeof route.middlewares !== 'object' || !route.middlewares.cache) continue;
      if (Array.isArray(route.hosts)) for (const h of route.hosts) add(route.tenant, h);
    }
  }
  return out.sort((a, b) => (a.host === b.host ? a.tenant.localeCompare(b.tenant) : a.host.localeCompare(b.host)));
}

/**
 * The tenant to fill in when `host` is chosen: the current one if it owns the host, else the
 * host's only tenant, else nothing (the user picks).
 */
export function tenantForHost(targets: readonly PurgeTarget[], host: string, current: string): string | null {
  const h = host.trim().toLowerCase();
  const owners = targets.filter((t) => t.host === h).map((t) => t.tenant);
  if (owners.length === 0) return null;
  if (owners.includes(current.trim())) return current.trim();
  return owners.length === 1 ? (owners[0] ?? null) : null;
}
