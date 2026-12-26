// What a draft changes, and where a validation error points, in words an operator reads
// before applying (the review dialog and the unsaved-changes bar of Configuration).
import { describeRoute } from './forms';
import { isObject, keyOf, list, str, type Doc, type Section } from './gwconfig';

/** The singular noun of a section's entries. */
const NOUN: Record<Section, string> = { listeners: 'Listener', routes: 'Route', upstreams: 'Upstream', certificates: 'Certificate', tcp_routes: 'TCP route', udp_routes: 'UDP route' };
/** The Configuration tab that edits a section. */
const TAB: Record<string, string> = { listeners: 'listeners', routes: 'routes', upstreams: 'upstreams', certificates: 'certificates', tcp_routes: 'tcp', udp_routes: 'udp', acme: 'acme', middleware_sets: 'sets' };
const SECTIONS: Section[] = ['routes', 'upstreams', 'listeners', 'certificates', 'tcp_routes', 'udp_routes'];

export interface ChangeLine {
  op: 'added' | 'changed' | 'removed';
  /** "Route api", "Upstream web", or a top-level setting ("Setting limits"). */
  what: string;
  /** The tab where it is edited (`#/config/<tab>`). */
  tab: string;
  /** For a route, what it does: "redirect to https://… (302)", or "before → after" when that changed. */
  detail?: string;
}

/** What a route does, in the words of the route list. */
function routeDetail(before: unknown, after: unknown): string | undefined {
  const act = (r: unknown) => (isObject(r) && isObject(r.action) ? describeRoute(r) : '');
  const a = act(before);
  const b = act(after);
  if (!before) return b || undefined;
  if (!after) return a || undefined;
  return a === b ? undefined : `${a} → ${b}`;
}

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

/** One line per entry added, changed or removed, then the other top-level settings that differ. */
export function changeLines(before: Doc | null, after: Doc | null): ChangeLine[] {
  if (!before || !after) return [];
  const out: ChangeLine[] = [];
  for (const s of SECTIONS) {
    const a = new Map(list(before, s).map((i) => [keyOf(s, i), i]));
    const b = new Map(list(after, s).map((i) => [keyOf(s, i), i]));
    for (const [k, v] of b) {
      const o = a.get(k);
      const detail = s === 'routes' ? { detail: routeDetail(o, v) } : {};
      if (!o) out.push({ op: 'added', what: `${NOUN[s]} ${k}`, tab: TAB[s]!, ...detail });
      else if (!same(o, v)) out.push({ op: 'changed', what: `${NOUN[s]} ${k}`, tab: TAB[s]!, ...detail });
    }
    for (const [k, o] of a) if (!b.has(k)) out.push({ op: 'removed', what: `${NOUN[s]} ${k}`, tab: TAB[s]!, ...(s === 'routes' ? { detail: routeDetail(o, null) } : {}) });
  }
  const rest = new Set([...Object.keys(before), ...Object.keys(after)].filter((k) => !(SECTIONS as string[]).includes(k)));
  for (const k of [...rest].sort()) {
    if (same(before[k], after[k])) continue;
    const op = !(k in before) ? 'added' : !(k in after) ? 'removed' : 'changed';
    out.push({ op, what: `Setting ${k}`, tab: TAB[k] ?? (k === 'version' ? 'json' : 'settings') });
  }
  return out;
}

export interface ErrorPlace {
  /** "Route api", "Upstream web", "Setting limits", or "The document". */
  label: string;
  /** The field under it, e.g. `hosts[0]`; empty for the entry or the document. */
  field: string;
  tab: string;
}

/**
 * Where a validation error's path (`routes[1].hosts`, `upstreams[0]`, `limits.max_connections`)
 * points in the draft: the entry by its id or name, and the tab that edits it.
 */
export function errorPlace(path: string, doc: Doc | null): ErrorPlace {
  const m = /^([a-z_]+)(?:\[(\d+)\])?\.?(.*)$/.exec(path.trim());
  if (!m || !m[1]) return { label: 'The document', field: '', tab: 'json' };
  const [, section, index, rest = ''] = m;
  if ((SECTIONS as string[]).includes(section) && index !== undefined) {
    const s = section as Section;
    const item = doc ? list(doc, s)[Number(index)] : undefined;
    const key = item && isObject(item) ? keyOf(s, item) || str(item, 'id') : '';
    return { label: `${NOUN[s]} ${key || `#${Number(index) + 1}`}`, field: rest, tab: TAB[s]! };
  }
  return { label: `Setting ${section}`, field: [index !== undefined ? `[${index}]` : '', rest].filter(Boolean).join('.'), tab: TAB[section] ?? 'settings' };
}
