// Pure edits of a gateway document. Items keep every field the forms do not know, so a form
// edit never drops settings it cannot show.

export type Item = Record<string, unknown>;
export type Doc = Record<string, unknown>;
export type Section = 'listeners' | 'routes' | 'upstreams' | 'certificates' | 'tcp_routes';

/** The identifying field of each section. */
export const KEY: Record<Section, 'name' | 'id'> = { listeners: 'name', routes: 'id', upstreams: 'id', certificates: 'name', tcp_routes: 'id' };

export const isObject = (v: unknown): v is Item => v !== null && typeof v === 'object' && !Array.isArray(v);

/** Parses editor text into a document; `null` when it is not a JSON object. */
export function parseDoc(text: string): Doc | null {
  try {
    const v: unknown = JSON.parse(text);
    return isObject(v) ? v : null;
  } catch {
    return null;
  }
}

export const pretty = (d: unknown) => JSON.stringify(d, null, 2);

export function list(doc: Doc, section: Section): Item[] {
  const v = doc[section];
  return Array.isArray(v) ? v.filter(isObject) : [];
}

export const str = (i: Item, k: string): string => (typeof i[k] === 'string' ? (i[k] as string) : '');
export const strs = (i: Item, k: string): string[] => (Array.isArray(i[k]) ? (i[k] as unknown[]).filter((x): x is string => typeof x === 'string') : []);
export const keyOf = (section: Section, i: Item) => str(i, KEY[section]);

/** Replaces the item at `index` (or appends it when `index` is null). */
export function upsert(doc: Doc, section: Section, item: Item, index: number | null): Doc {
  const items = [...list(doc, section)];
  if (index === null || index < 0 || index >= items.length) items.push(item);
  else items[index] = item;
  return { ...doc, [section]: items };
}

export function removeAt(doc: Doc, section: Section, index: number): Doc {
  return { ...doc, [section]: list(doc, section).filter((_, i) => i !== index) };
}

/** Item fields with the form's own fields replaced; absent (`undefined`) ones are removed. */
export function merge(original: Item | null, fields: Item): Item {
  const out: Item = { ...(original ?? {}) };
  for (const [k, v] of Object.entries(fields)) {
    if (v === undefined) delete out[k];
    else out[k] = v;
  }
  return out;
}

/** What else refers to this item (shown before a delete). */
export function usedBy(doc: Doc, section: Section, key: string): string[] {
  if (section === 'upstreams') {
    return [
      ...list(doc, 'routes').filter((r) => isObject(r.action) && r.action.upstream === key).map((r) => `route ${str(r, 'id')}`),
      ...list(doc, 'routes').filter((r) => isObject(r.mirror) && r.mirror.upstream === key).map((r) => `route ${str(r, 'id')} (mirror)`),
      ...list(doc, 'routes').filter((r) => isObject(r.middlewares) && isObject(r.middlewares.forward_auth) && r.middlewares.forward_auth.upstream === key).map((r) => `route ${str(r, 'id')} (forward auth)`),
      ...list(doc, 'upstreams').filter((u) => u.fallback === key).map((u) => `upstream ${str(u, 'id')} (fallback)`),
      ...(Array.isArray(doc.tcp_routes) ? doc.tcp_routes.filter(isObject).filter((r) => r.upstream === key).map((r) => `tcp route ${str(r, 'id')}`) : []),
    ];
  }
  if (section === 'listeners') {
    return [
      ...list(doc, 'routes').filter((r) => strs(r, 'listeners').includes(key)).map((r) => `route ${str(r, 'id')}`),
      ...(Array.isArray(doc.tcp_routes) ? doc.tcp_routes.filter(isObject).filter((r) => strs(r, 'listeners').includes(key)).map((r) => `tcp route ${str(r, 'id')}`) : []),
    ];
  }
  return [];
}

/** A short id from a domain: `*.Example.com` -> `wildcard.example.com`. */
export function slug(domain: string): string {
  let s = domain.trim().toLowerCase();
  if (s.startsWith('*.')) s = `wildcard.${s.slice(2)}`;
  s = s.replace(/[^a-z0-9._-]+/g, '-').replace(/^[^a-z0-9]+/, '');
  return s.slice(0, 120) || 'site';
}

export function uniqueId(base: string, taken: readonly string[]): string {
  if (!taken.includes(base)) return base;
  for (let n = 2; ; n++) {
    const id = `${base}-${n}`;
    if (!taken.includes(id)) return id;
  }
}

/** The tenant most items use; the form's starting value. */
export function commonTenant(doc: Doc): string {
  const counts = new Map<string, number>();
  for (const i of [...list(doc, 'routes'), ...list(doc, 'upstreams')]) {
    const t = str(i, 'tenant');
    if (t) counts.set(t, (counts.get(t) ?? 0) + 1);
  }
  let best = '';
  let n = 0;
  for (const [t, c] of counts) if (c > n) [best, n] = [t, c];
  return best;
}

export interface SiteInput {
  domains: string[];
  targets: string[];
  listeners: string[];
  tenant: string;
}

/** An upstream and a forward route for the domains, in one step. */
export function addSite(doc: Doc, site: SiteInput): { doc: Doc; upstreamId: string; routeId: string } {
  const first = site.domains[0] ?? 'site';
  const upstreamId = uniqueId(slug(first), list(doc, 'upstreams').map((u) => str(u, 'id')));
  const routeId = uniqueId(slug(first), list(doc, 'routes').map((r) => str(r, 'id')));
  const upstream: Item = { id: upstreamId, tenant: site.tenant, targets: site.targets.map((address) => ({ address })) };
  const route: Item = { id: routeId, tenant: site.tenant, listeners: [...site.listeners], hosts: [...site.domains], path_prefix: '/', action: { type: 'forward', upstream: upstreamId } };
  return { doc: upsert(upsert(doc, 'upstreams', upstream, null), 'routes', route, null), upstreamId, routeId };
}

// ---- change summary -----------------------------------------------------------------------

export interface Changes {
  added: number;
  removed: number;
  modified: number;
  total: number;
  /** "2 added, 1 changed" */
  text: string;
}

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

/** Counts changed items (by id or name) in the four lists and changed other top-level settings. */
export function summarize(a: Doc | null, b: Doc | null): Changes {
  let added = 0;
  let removed = 0;
  let modified = 0;
  if (a && b) {
    const lists: Section[] = ['listeners', 'routes', 'upstreams', 'certificates', 'tcp_routes'];
    for (const s of lists) {
      const before = new Map(list(a, s).map((i) => [keyOf(s, i), i]));
      const after = new Map(list(b, s).map((i) => [keyOf(s, i), i]));
      for (const [k, v] of after) {
        const o = before.get(k);
        if (!o) added++;
        else if (!same(o, v)) modified++;
      }
      for (const k of before.keys()) if (!after.has(k)) removed++;
    }
    const keys = new Set([...Object.keys(a), ...Object.keys(b)].filter((k) => !(lists as string[]).includes(k)));
    for (const k of keys) if (!same(a[k], b[k])) modified++;
  }
  const parts = [added && `${added} added`, modified && `${modified} changed`, removed && `${removed} removed`].filter(Boolean);
  return { added, removed, modified, total: added + removed + modified, text: parts.join(', ') };
}
