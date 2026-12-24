// The web application firewall (`/api/v1/waf`, ADR G0009): the shapes of its answers, the
// policy form and its checks (mirroring crates/waf, the server stays the authority), and the
// words the screens use for sync states, health and failures.
import { ApiError, errorMessage } from './api';
import { configProblems, refusedValue, type ConfigProblem } from './apigw';
import type { Tone } from './modules';

// ---- shapes --------------------------------------------------------------------------------

export type WafMode = 'off' | 'detect' | 'block';
export type WafFailMode = 'closed' | 'open';
export type WafProfile = 'none' | 'wordpress';
export type WafCollection = 'args' | 'args_names' | 'request_cookies' | 'request_headers';
export type SyncState = 'not_managed' | 'pending' | 'in_sync' | 'unreachable' | 'refused';

export interface WafTarget {
  collection: WafCollection;
  name: string;
}
export interface WafExclusion {
  rule_id: number;
  path_prefix?: string;
  target?: WafTarget;
  comment?: string;
}
/** A route's `waf` policy as stored: defaults (paranoia 1, threshold 5, profile none) are left out. */
export interface WafPolicy {
  mode: WafMode;
  paranoia?: number;
  detection_paranoia?: number;
  inbound_threshold?: number;
  profile?: WafProfile;
  fail_mode?: WafFailMode;
  exclusions?: WafExclusion[];
}
export interface WafEndpoint {
  address: string;
  health_port?: number;
  fail_mode?: WafFailMode;
  site_header?: string;
  check_interval_ms?: number;
}
export interface SyncStatus {
  state: SyncState;
  last_error?: string;
  /** Unix seconds of the last successful load. */
  loaded_at?: number;
  sites: number;
  /** Per route: exclusions left out because their rule is not in the pinned CRS. */
  skipped_rules?: Record<string, number[]>;
  log_error?: string;
}
export interface WafHealth {
  status: string;
  detail: string;
}
export interface WafStatus {
  version: number | null;
  module_enabled: boolean;
  endpoint: WafEndpoint | null;
  managed: boolean;
  engine: { image: string; crs_version: string };
  sync: SyncStatus;
  health: WafHealth | null;
  routes: { detect: number; block: number; off: number };
}
export interface PolicyRoute {
  route: string;
  tenant: string;
  hosts: string[];
  path_prefix?: string | null;
  upstream: string | null;
  policy: WafPolicy | null;
  effective: { fail_mode: WafFailMode; active: boolean } | null;
}
export interface PolicyList {
  version: number | null;
  routes: PolicyRoute[];
}
export interface WafRuleHit {
  id: number;
  message: string | null;
  target: string | null;
}
export interface WafEvent {
  reference: string;
  time: number;
  route: string;
  /** Who asked, and for which page: absent for accounts that may not watch requests. */
  client_ip: string | null;
  method: string | null;
  path: string | null;
  action: 'blocked' | 'detected';
  score: number | null;
  rules: WafRuleHit[];
}

// ---- words ---------------------------------------------------------------------------------

export const MODES: { id: WafMode; label: string; text: string }[] = [
  { id: 'off', label: 'Off', text: 'The policy is kept in the configuration but requests do not go through the WAF.' },
  { id: 'detect', label: 'Detect', text: 'Requests are inspected and matches are logged; nothing is ever blocked, and requests still reach the application if the WAF is down.' },
  { id: 'block', label: 'Block', text: 'Requests that score at or above the threshold are answered 403. If the WAF is down the route fails closed by default: every request gets 503.' },
];
export const modeLabel = (m: WafMode | null | undefined) => (m ? (MODES.find((x) => x.id === m)?.label ?? m) : 'No policy');
export const modeTone = (m: WafMode | null | undefined): Tone => (m === 'block' ? 'ok' : m === 'detect' ? 'busy' : 'neutral');

export const PROFILES: { id: WafProfile; label: string }[] = [
  { id: 'none', label: 'None' },
  { id: 'wordpress', label: 'WordPress' },
];
export const COLLECTIONS: { id: WafCollection; label: string }[] = [
  { id: 'args', label: 'Argument (ARGS)' },
  { id: 'args_names', label: 'Argument name (ARGS_NAMES)' },
  { id: 'request_cookies', label: 'Cookie (REQUEST_COOKIES)' },
  { id: 'request_headers', label: 'Header (REQUEST_HEADERS)' },
];
export const collectionLabel = (c: WafCollection) => COLLECTIONS.find((x) => x.id === c)?.label ?? c;

export const FAIL_CLOSED_TEXT = 'Fail closed: while the WAF is down every request to this route is answered 503. Nothing reaches the application uninspected.';
export const FAIL_OPEN_TEXT = 'Fail open: while the WAF is down requests go straight to the application without inspection.';
export const failText = (m: WafFailMode) => (m === 'closed' ? FAIL_CLOSED_TEXT : FAIL_OPEN_TEXT);

export const SYNC: Record<SyncState, { tone: Tone; label: string; text: string }> = {
  not_managed: {
    tone: 'neutral',
    label: 'Not managed here',
    text: 'This panel was not started with a WAF admin socket, so it does not load configuration into a WAF. Policies are still saved and the gateway routes through the WAF address, but whoever runs the WAF must load its configuration.',
  },
  pending: {
    tone: 'busy',
    label: 'Waiting for the first load',
    text: 'The panel manages the WAF but has not loaded a configuration into it yet. This clears on its own once the WAF answers; re-sync to try now.',
  },
  in_sync: { tone: 'ok', label: 'In sync', text: 'The WAF runs the configuration rendered from the current policies.' },
  unreachable: {
    tone: 'bad',
    label: 'WAF unreachable',
    text: 'The WAF does not answer. The configuration is loaded again when it does. Blocking routes fail closed (503) by default while it is down; detecting routes pass requests through.',
  },
  refused: {
    tone: 'bad',
    label: 'Configuration refused',
    text: 'The WAF refused the latest configuration and keeps running the previous one, so newer policy changes are not in force. Fix the cause shown below, then re-sync.',
  },
};
export const syncInfo = (s: SyncState) => SYNC[s] ?? { tone: 'neutral' as Tone, label: s, text: '' };

const HEALTH: Record<string, { tone: Tone; text: string }> = {
  ok: { tone: 'ok', text: 'Healthy' },
  idle: { tone: 'neutral', text: 'Idle' },
  degraded: { tone: 'warn', text: 'Degraded' },
  disabled: { tone: 'neutral', text: 'Off' },
  unavailable: { tone: 'bad', text: 'Unavailable' },
};
/** The hop's health as the gateway reports it; `null` when the gateway could not be asked. */
export function healthInfo(h: WafHealth | null | undefined): { tone: Tone; text: string; detail: string } {
  if (!h) return { tone: 'neutral', text: 'Unknown', detail: 'The gateway did not report the WAF hop.' };
  const k = HEALTH[h.status] ?? { tone: 'neutral' as Tone, text: h.status };
  return { ...k, detail: h.detail };
}

/** What a route's policy ends up doing, in a few words. */
export function effectiveText(r: PolicyRoute): string {
  const p = r.policy;
  if (!p) return 'Not inspected';
  if (p.mode === 'off') return 'Not inspected (off)';
  if (!r.effective) return 'Not inspected';
  if (!r.effective.active) return 'Inactive: no WAF endpoint is set';
  if (p.mode === 'detect') return 'Inspected, never blocked';
  return r.effective.fail_mode === 'closed' ? 'Blocking, fails closed (503)' : 'Blocking, fails open';
}

export const skippedTotal = (s: SyncStatus) => Object.values(s.skipped_rules ?? {}).reduce((n, l) => n + l.length, 0);

export function actionTone(a: WafEvent['action']): Tone {
  return a === 'blocked' ? 'bad' : 'warn';
}

// ---- the policy form -----------------------------------------------------------------------

export const MAX_EXCLUSIONS = 100;
export const MAX_COMMENT = 200;
export const DEFAULT_THRESHOLD = 5;

export interface ExclusionForm {
  rule_id: string;
  path_prefix: string;
  /** '' = the whole rule, otherwise one variable of it. */
  collection: '' | WafCollection;
  name: string;
  comment: string;
}
export interface PolicyForm {
  mode: WafMode;
  paranoia: string;
  /** '' = same as paranoia. */
  detection_paranoia: string;
  inbound_threshold: string;
  profile: WafProfile;
  /** '' = the endpoint's default. */
  fail_mode: '' | WafFailMode;
  exclusions: ExclusionForm[];
}

export const emptyExclusion = (): ExclusionForm => ({ rule_id: '', path_prefix: '', collection: '', name: '', comment: '' });

export function policyToForm(p: WafPolicy | null | undefined): PolicyForm {
  return {
    mode: p?.mode ?? 'detect',
    paranoia: String(p?.paranoia ?? 1),
    detection_paranoia: p?.detection_paranoia === undefined ? '' : String(p.detection_paranoia),
    inbound_threshold: String(p?.inbound_threshold ?? DEFAULT_THRESHOLD),
    profile: p?.profile ?? 'none',
    fail_mode: p?.fail_mode ?? '',
    exclusions: (p?.exclusions ?? []).map((e) => ({
      rule_id: String(e.rule_id),
      path_prefix: e.path_prefix ?? '',
      collection: e.target?.collection ?? '',
      name: e.target?.name ?? '',
      comment: e.comment ?? '',
    })),
  };
}

const int = (s: string): number | null => (/^\d{1,10}$/.test(s.trim()) ? Number(s.trim()) : null);

/** The policy a form describes. Defaults are left out, as the gateway writes them. */
export function formToPolicy(f: PolicyForm): WafPolicy {
  const p: WafPolicy = { mode: f.mode };
  const paranoia = int(f.paranoia) ?? 1;
  if (paranoia !== 1) p.paranoia = paranoia;
  const det = int(f.detection_paranoia);
  if (det !== null) p.detection_paranoia = det;
  const threshold = int(f.inbound_threshold) ?? DEFAULT_THRESHOLD;
  if (threshold !== DEFAULT_THRESHOLD) p.inbound_threshold = threshold;
  if (f.profile !== 'none') p.profile = f.profile;
  // Detect always fails open; the gateway refuses an explicit "closed" there.
  if (f.fail_mode && f.mode === 'block') p.fail_mode = f.fail_mode;
  if (f.exclusions.length) {
    p.exclusions = f.exclusions.map((e) => {
      const x: WafExclusion = { rule_id: int(e.rule_id) ?? 0 };
      const path = e.path_prefix.trim();
      if (path) x.path_prefix = path;
      if (e.collection) x.target = { collection: e.collection, name: e.collection === 'request_headers' ? e.name.trim().toLowerCase() : e.name.trim() };
      const c = e.comment.trim();
      if (c) x.comment = c;
      return x;
    });
  }
  return p;
}

/** Whether removing a rule would switch the firewall off in disguise (CRS setup, scoring, reporting). */
export const isProtectedRule = (id: number) =>
  (id >= 900_000 && id <= 901_999) || (id >= 949_000 && id <= 949_999) || (id >= 959_000 && id <= 959_999) || (id >= 980_000 && id <= 980_999);

/** `null` when the rule id can be written; the message otherwise. The CRS membership is the server's check. */
export function ruleIdProblem(raw: string): string | null {
  const s = raw.trim();
  if (!s) return 'Required.';
  const n = int(s);
  if (n === null) return 'Use digits only, e.g. 942100.';
  if (n < 1 || n > 999_999) return 'A CRS rule id is 1 to 999999 (six digits, e.g. 942100).';
  if (isProtectedRule(n)) return `Rule ${n} belongs to CRS's setup, scoring or reporting and cannot be excluded. Set the mode to Off instead.`;
  return null;
}

/** The path prefix must already be in the canonical form the gateway stores. */
export function pathPrefixProblem(raw: string): string | null {
  const p = raw.trim();
  if (!p) return null;
  if (!p.startsWith('/')) return "Must start with '/'.";
  if (p === '/') return 'Leave it empty to cover the whole route.';
  if (p.endsWith('/')) return `Write it without the trailing slash: ${p.slice(0, -1)}.`;
  if (p.length > 256) return 'At most 256 characters.';
  for (const seg of p.slice(1).split('/')) {
    if (!seg) return "No empty segments ('//').";
    if (seg === '.' || seg === '..') return "No '.' or '..' segments.";
    if (!/^[A-Za-z0-9._~-]+$/.test(seg)) return "Segments may only contain letters, digits, '-', '_', '.' and '~'.";
  }
  return null;
}

export function targetNameProblem(name: string): string | null {
  const n = name.trim();
  if (!n) return 'Required when a variable is chosen.';
  if (n.length > 64 || !/^[A-Za-z0-9_.-]+$/.test(n)) return "1 to 64 letters, digits, '_', '.' or '-'.";
  return null;
}

/** Field errors keyed `paranoia`, `exclusions.N.rule_id` and so on; empty when the form is fine. */
export function validatePolicy(f: PolicyForm): Record<string, string> {
  const e: Record<string, string> = {};
  const paranoia = int(f.paranoia);
  if (paranoia === null || paranoia < 1 || paranoia > 4) e.paranoia = 'Choose 1 to 4.';
  if (f.detection_paranoia.trim() !== '') {
    const d = int(f.detection_paranoia);
    const low = paranoia ?? 1;
    if (d === null || d < low || d > 4) e.detection_paranoia = `Choose ${low} to 4: at least the blocking level.`;
  }
  const t = int(f.inbound_threshold);
  if (t === null || t < 1 || t > 100) e.inbound_threshold = 'A whole number from 1 to 100.';
  if (f.exclusions.length > MAX_EXCLUSIONS) e.exclusions = `At most ${MAX_EXCLUSIONS} exclusions.`;
  const seen: string[] = [];
  f.exclusions.forEach((x, i) => {
    const rule = ruleIdProblem(x.rule_id);
    if (rule) e[`exclusions.${i}.rule_id`] = rule;
    const path = pathPrefixProblem(x.path_prefix);
    if (path) e[`exclusions.${i}.path_prefix`] = path;
    if (x.collection) {
      const n = targetNameProblem(x.name);
      if (n) e[`exclusions.${i}.name`] = n;
    }
    // eslint-disable-next-line no-control-regex
    if (/[\u0000-\u001f\u007f-\u009f]/.test(x.comment)) e[`exclusions.${i}.comment`] = 'No line breaks or control characters.';
    else if ([...x.comment.trim()].length > MAX_COMMENT) e[`exclusions.${i}.comment`] = `At most ${MAX_COMMENT} characters.`;
    const sig = JSON.stringify([int(x.rule_id), x.path_prefix.trim(), x.collection, x.collection === 'request_headers' ? x.name.trim().toLowerCase() : x.name.trim()]);
    if (!rule && seen.includes(sig)) e[`exclusions.${i}.rule_id`] = 'The same exclusion is listed twice.';
    seen.push(sig);
  });
  return e;
}

export const hasProblems = (e: Record<string, string>) => Object.keys(e).length > 0;

/** Whether the form differs from the policy it was made from. */
export const policyChanged = (f: PolicyForm, p: WafPolicy | null) => JSON.stringify(formToPolicy(f)) !== JSON.stringify(p ? formToPolicy(policyToForm(p)) : null);

/**
 * Field errors for a policy from the gateway's refusal. It names exclusions as
 * `exclusions[2]: rule 12 is not in OWASP CRS 4.25.2` (a refused new exclusion) or in a
 * configuration-error list (`routes[0].waf.exclusions[2].comment: …`). What the form has no
 * field for stays in `rest`.
 */
export function policyServerErrors(message: string): { errors: Record<string, string>; rest: ConfigProblem[] } {
  const errors: Record<string, string> = {};
  const rest: ConfigProblem[] = [];
  const problems = configProblems(message).map((p) => {
    const m = /^exclusions\[(\d+)\]: (.*)$/s.exec(p.message);
    return p.path === '' && m ? { path: `exclusions[${m[1]}]`, message: m[2] ?? '' } : p;
  });
  for (const p of problems) {
    const ex = /exclusions\[(\d+)\](?:\.(\w+))?$/.exec(p.path);
    if (ex) {
      const i = ex[1];
      const sub = ex[2];
      const field = sub === 'comment' ? 'comment' : sub === 'path_prefix' ? 'path_prefix' : /path/i.test(p.message) ? 'path_prefix' : /target|header|variable/i.test(p.message) ? 'name' : 'rule_id';
      errors[`exclusions.${i}.${field}`] ??= p.message;
      continue;
    }
    const seg = p.path.replace(/\[\d+\]/g, '').split('.').pop() ?? '';
    if (['paranoia', 'detection_paranoia', 'inbound_threshold', 'fail_mode', 'exclusions'].includes(seg)) errors[seg] ??= p.message;
    else rest.push(p);
  }
  return { errors, rest };
}

export const problemsText = (ps: readonly ConfigProblem[]) => ps.map((p) => (p.path ? `${p.path}: ${p.message}` : p.message)).join('; ');

// ---- the endpoint form ---------------------------------------------------------------------

export const DEFAULT_HEALTH_PORT = 8081;
export const DEFAULT_SITE_HEADER = 'X-Ployrix-Waf-Site';
export const DEFAULT_INTERVAL_MS = 5000;
export const MIN_INTERVAL_MS = 500;
export const MAX_INTERVAL_MS = 60_000;

export interface EndpointForm {
  address: string;
  health_port: string;
  fail_mode: WafFailMode;
  site_header: string;
  check_interval_ms: string;
}

export function endpointToForm(e: WafEndpoint | null | undefined): EndpointForm {
  return {
    address: e?.address ?? '',
    health_port: String(e?.health_port ?? DEFAULT_HEALTH_PORT),
    fail_mode: e?.fail_mode ?? 'closed',
    site_header: e?.site_header ?? DEFAULT_SITE_HEADER,
    check_interval_ms: String(e?.check_interval_ms ?? DEFAULT_INTERVAL_MS),
  };
}

export function formToEndpoint(f: EndpointForm): WafEndpoint {
  const e: WafEndpoint = { address: f.address.trim() };
  const port = int(f.health_port) ?? DEFAULT_HEALTH_PORT;
  if (port !== DEFAULT_HEALTH_PORT) e.health_port = port;
  if (f.fail_mode !== 'closed') e.fail_mode = f.fail_mode;
  const header = f.site_header.trim();
  if (header !== DEFAULT_SITE_HEADER) e.site_header = header;
  const every = int(f.check_interval_ms) ?? DEFAULT_INTERVAL_MS;
  if (every !== DEFAULT_INTERVAL_MS) e.check_interval_ms = every;
  return e;
}

/** `host:port` or `ip:port` (a name is resolved like upstream target names); never a Unix socket. */
export function addressProblem(raw: string): string | null {
  const s = raw.trim();
  if (!s) return 'Required, e.g. ployrix-waf:8080.';
  if (s.startsWith('unix:')) return 'The WAF is reached over TCP; a Unix socket is not allowed.';
  const i = s.lastIndexOf(':');
  if (i <= 0) return 'Write it as host:port, e.g. ployrix-waf:8080.';
  const host = s.slice(0, i);
  const port = s.slice(i + 1);
  if (host.startsWith('[') || host.includes(':')) return 'IPv6 addresses are not accepted here; use a name or an IPv4 address.';
  if (!/^[A-Za-z0-9._-]+$/.test(host)) return 'The host may contain letters, digits, dots, hyphens and underscores.';
  const n = int(port);
  if (n === null || n < 1 || n > 65535) return 'The port is 1 to 65535.';
  return null;
}

/** `X-` then letters, digits and single hyphens, at most 64 characters (the gateway also limits the hyphen count). */
export function siteHeaderProblem(raw: string): string | null {
  const h = raw.trim();
  if (!(h.length >= 3 && h.length <= 64) || !/^[xX]-/.test(h) || !/^[A-Za-z0-9-]+$/.test(h) || h.endsWith('-') || h.includes('--')) {
    return "Start with 'X-', then letters, digits and single hyphens (64 characters at most).";
  }
  return null;
}

export function validateEndpoint(f: EndpointForm): Record<string, string> {
  const e: Record<string, string> = {};
  const a = addressProblem(f.address);
  if (a) e.address = a;
  const p = int(f.health_port);
  if (p === null || p < 1 || p > 65535) e.health_port = 'The port is 1 to 65535.';
  const h = siteHeaderProblem(f.site_header);
  if (h) e.site_header = h;
  const i = int(f.check_interval_ms);
  if (i === null || i < MIN_INTERVAL_MS || i > MAX_INTERVAL_MS) e.check_interval_ms = `${MIN_INTERVAL_MS.toLocaleString('en-US')} to ${MAX_INTERVAL_MS.toLocaleString('en-US')} milliseconds.`;
  return e;
}

/** Field errors for the endpoint from the gateway's refusal (`waf.address: …`). */
export function endpointServerErrors(message: string): { errors: Record<string, string>; rest: ConfigProblem[] } {
  const errors: Record<string, string> = {};
  const rest: ConfigProblem[] = [];
  for (const p of configProblems(message)) {
    const seg = p.path.split('.').pop() ?? '';
    if (p.path.startsWith('waf.') && ['address', 'health_port', 'fail_mode', 'site_header', 'check_interval_ms'].includes(seg)) errors[seg] ??= p.message;
    else rest.push(p);
  }
  return { errors, rest };
}

// ---- failures ------------------------------------------------------------------------------

export type WafFailure =
  /** Someone else changed the configuration: reload, then redo the change. */
  | { kind: 'conflict'; message: string }
  /** The account may not change the WAF. */
  | { kind: 'denied'; message: string }
  /** The gateway refused the change; the message names the problems. */
  | { kind: 'invalid'; message: string }
  /** No WAF is managed here (409 on re-sync). */
  | { kind: 'unmanaged'; message: string }
  | { kind: 'error'; message: string };

export function wafFailure(e: unknown): WafFailure {
  if (e instanceof ApiError) {
    if (e.status === 403) {
      if (refusedValue(e.message)) return { kind: 'invalid', message: e.message };
      return { kind: 'denied', message: `Your account cannot change the WAF: that needs the settings permission (owners and administrators). ${e.message ? `The server said: ${e.message}.` : ''}`.trim() };
    }
    if (e.status === 409 && /changed since you opened it/.test(e.message)) {
      return { kind: 'conflict', message: 'Someone else changed the configuration meanwhile. The page was reloaded with the current version; check it and try again.' };
    }
    if (e.status === 409 && /does not manage a WAF/.test(e.message)) return { kind: 'unmanaged', message: e.message };
    if (e.status === 404) return { kind: 'error', message: `${e.message || 'Not found'}. The page was reloaded.` };
    if (e.status === 422 || e.status === 400) return { kind: 'invalid', message: e.message };
  }
  return { kind: 'error', message: errorMessage(e) };
}

// ---- events --------------------------------------------------------------------------------

export const EVENT_LIMIT = 100;

export function eventsQuery(route: string, limit = EVENT_LIMIT): string {
  const q = new URLSearchParams({ limit: String(limit) });
  if (route) q.set('route', route);
  return q.toString();
}

/** A rule hit in one line: the id, what it means and the variable it matched (never its content). */
export function ruleText(r: WafRuleHit): string {
  return `${r.id}${r.message ? ` ${r.message}` : ''}${r.target ? ` (${r.target})` : ''}`;
}

/** Rules seen in recent events, once each with the most recent message: the suggestions for an exclusion's rule id. */
export function ruleSuggestions(events: readonly WafEvent[]): { id: number; message: string; hits: number }[] {
  const seen = new Map<number, { id: number; message: string; hits: number }>();
  for (const e of events) {
    for (const r of e.rules) {
      const cur = seen.get(r.id);
      if (cur) cur.hits += 1;
      else seen.set(r.id, { id: r.id, message: r.message ?? '', hits: 1 });
    }
  }
  return [...seen.values()].sort((a, b) => b.hits - a.hits || a.id - b.id);
}

/** The WAF mode written on a route of the configuration document (`null`: no policy). */
export function routeWafMode(route: unknown): WafMode | null {
  const w = route && typeof route === 'object' ? (route as { waf?: unknown }).waf : undefined;
  const m = w && typeof w === 'object' ? (w as { mode?: unknown }).mode : undefined;
  return m === 'off' || m === 'detect' || m === 'block' ? m : null;
}

/** Where a route's policy is edited. */
export const policyHref = (routeId: string) => `#/security/waf/policies?route=${encodeURIComponent(routeId)}`;
