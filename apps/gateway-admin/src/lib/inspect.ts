import type { InspectQuestion, InspectRoute } from './api';

/** Reads `name: value` lines; blank lines are skipped. Returns an error text for a bad line. */
export function parseHeaderLines(text: string): Record<string, string> | string {
  const out: Record<string, string> = {};
  for (const [i, raw] of text.split('\n').entries()) {
    const line = raw.trim();
    if (!line) continue;
    const at = line.indexOf(':');
    if (at <= 0) return `line ${i + 1}: write name: value`;
    const name = line.slice(0, at).trim().toLowerCase();
    if (!/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(name)) return `line ${i + 1}: ${name} is not a header name`;
    out[name] = line.slice(at + 1).trim();
  }
  return out;
}

/**
 * Splits what an operator pastes (a URL, or a host and a path) into a question.
 * `https://Shop.test:8443/a?b` gives host `Shop.test:8443`, path `/a?b`.
 */
export function splitTarget(target: string): { host: string; path: string } | string {
  const t = target.trim();
  if (!t) return 'give a URL or a host name';
  let rest = t.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');
  const slash = rest.search(/[/?#]/);
  const host = slash < 0 ? rest : rest.slice(0, slash);
  rest = slash < 0 ? '/' : rest.slice(slash);
  if (!host) return 'the URL has no host';
  if (!rest.startsWith('/')) rest = `/${rest}`;
  return { host, path: rest };
}

export function question(target: string, method: string, headers: string): InspectQuestion | string {
  const t = splitTarget(target);
  if (typeof t === 'string') return t;
  const h = parseHeaderLines(headers);
  if (typeof h === 'string') return h;
  return { ...t, method: method || 'GET', headers: h };
}

/** What a rival route needs that the request did not give, in words. */
export function conditions(r: InspectRoute): string {
  const parts = [`${r.path_exact ? 'path' : 'prefix'} ${r.path_prefix}`];
  if (r.path_regex) parts.push(`matching ${r.path_regex}`);
  if (r.methods.length) parts.push(`methods ${r.methods.join('/')}`);
  if (r.header_names.length) parts.push(`headers ${r.header_names.join(', ')}`);
  if (r.query_names?.length) parts.push(`query ${r.query_names.join(', ')}`);
  if (r.priority) parts.push(`priority ${r.priority}`);
  return parts.join(' · ');
}
