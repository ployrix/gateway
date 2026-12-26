// Middleware sets: named groups of route middlewares kept by the panel and copied onto routes
// by the server's plan (`/middleware-sets`). Pure helpers; the server checks everything again.

import { isObject, list, mayChange, str, type Item } from './gwconfig';

export interface SetField {
  field: string;
  label: string;
}

export interface MiddlewareSet {
  name: string;
  description: string;
  middlewares: Record<string, unknown>;
  updated_by: string;
  updated_at: number;
  /** Routes of the running configuration that carry the set unchanged; null when the gateway could not be read. */
  used_by: string[] | null;
}

export interface SetList {
  sets: MiddlewareSet[];
  fields: SetField[];
}

/** The gateway's identifier syntax (names of sets and routes). */
export const NAME = /^[a-z0-9][a-z0-9._-]{0,127}$/;

export function nameProblem(n: string): string | null {
  if (n === '') return 'Give the set a name.';
  return NAME.test(n) ? null : "Lower-case letters, digits, '.', '_' and '-', starting with a letter or digit.";
}

/** Whether a middleware value is set (not empty, false or missing). */
export function present(v: unknown): boolean {
  if (v === undefined || v === null || v === false) return false;
  if (Array.isArray(v)) return v.length > 0;
  if (isObject(v)) return Object.keys(v).length > 0;
  return true;
}

/** The shareable middlewares a route has, in the set fields' order. */
export function routeFields(route: Item | undefined, fields: readonly SetField[]): SetField[] {
  const m = route && isObject(route.middlewares) ? route.middlewares : {};
  return fields.filter((f) => present(m[f.field]));
}

/** The chosen fields of a route's middlewares, as a set's middlewares. */
export function pick(route: Item | undefined, chosen: readonly string[]): Record<string, unknown> {
  const m = route && isObject(route.middlewares) ? route.middlewares : {};
  return Object.fromEntries(chosen.filter((f) => f in m).map((f) => [f, m[f]]));
}

/** Routes this account can apply a set to: every route it may change but redirect-only ones. */
export function applicableRoutes(doc: Item | null, owner: boolean): string[] {
  return list(doc ?? {}, 'routes')
    .filter((r) => mayChange(r, owner) && !(isObject(r.action) && r.action.type === 'redirect_https'))
    .map((r) => str(r, 'id'))
    .filter((id) => id !== '');
}

/** Labels of a set's fields, in the server's order. */
export function setSummary(s: Pick<MiddlewareSet, 'middlewares'>, fields: readonly SetField[]): string {
  const keys = Object.keys(s.middlewares);
  const labels = fields.filter((f) => keys.includes(f.field)).map((f) => f.label);
  return labels.length ? labels.join(', ') : '(empty)';
}

/** Parses the JSON editor's text: the middlewares object, or a problem. */
export function parseMiddlewares(text: string): Record<string, unknown> | string {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch (e) {
    return `Not valid JSON: ${e instanceof Error ? e.message : String(e)}`;
  }
  if (!isObject(v)) return 'The middlewares must be a JSON object.';
  if (Object.keys(v).length === 0) return 'Give at least one middleware.';
  return v;
}
