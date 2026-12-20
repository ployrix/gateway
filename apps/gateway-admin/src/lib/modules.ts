// Capability modules: the shapes of `GET /api/v1/modules` and `PUT /api/v1/modules/{id}`
// (docs/CONFIGURATION.md §12a) and the rules the panel derives from them: which
// sections a disabled module hides, what can be switched, and what a switch changes.
import { ApiError, errorMessage } from './api';

/** The tones of `StatusBadge`. */
export type Tone = 'ok' | 'warn' | 'bad' | 'busy' | 'neutral';

export type ModuleState = 'enabled' | 'disabled' | 'planned' | 'not_compiled';
export type Availability = 'required' | 'optional' | 'planned';
export type HealthStatus = 'ok' | 'idle' | 'degraded' | 'disabled' | 'unavailable';

/** A panel section a module owns: a whole page (`fields` absent) or fields of a shared page. */
export interface NavHint {
  path: string;
  fields?: string[];
}
export interface ModuleUse {
  path: string;
  what: string;
}
export interface ModuleReport {
  id: string;
  title: string;
  description: string;
  availability: Availability;
  depends_on: string[];
  cargo_feature?: string;
  resources: string;
  docs: string;
  navigation: NavHint[];
  planned?: string;
  version: string;
  compiled: boolean;
  enabled: boolean;
  state: ModuleState;
  health: { status: HealthStatus; detail: string };
  used_by: ModuleUse[];
  used_by_total: number;
  process_users: string[];
  required_by: string[];
  runtime: { tasks: number; clients: number; storage: string[] };
}
export interface ModulesReport {
  version: string;
  generation: number;
  revision: string | null;
  panel_version: string;
  modules: ModuleReport[];
}
export interface ModuleProblem {
  path: string;
  message: string;
}
export interface ModuleDryRun {
  module: string;
  enabled: boolean;
  changes: boolean;
  valid: boolean;
  /** Why the change would be refused before validation (e.g. a missing permission). */
  reason?: string | null;
  errors: ModuleProblem[];
  used_by: ModuleUse[];
  process_users: string[];
}
export interface ModuleSwitched {
  version: number | null;
  module: string;
  enabled: boolean;
  changed: boolean;
}

/** A page hidden because every module that owns it is off. */
export interface HiddenSection {
  path: string;
  module: { id: string; title: string; state: ModuleState };
}

const running = (m: ModuleReport) => m.state === 'enabled';
const wholePage = (h: NavHint) => !h.fields || h.fields.length === 0;

/** Pages owned only by modules that are not running (disabled, planned or not in this build). */
export function hiddenSections(modules: readonly ModuleReport[]): HiddenSection[] {
  const owners: Record<string, ModuleReport[]> = {};
  for (const m of modules) for (const h of m.navigation) if (wholePage(h)) (owners[h.path] ??= []).push(m);
  const out: HiddenSection[] = [];
  for (const [path, list] of Object.entries(owners)) {
    if (list.some(running)) continue;
    const m = list[0]!;
    out.push({ path, module: { id: m.id, title: m.title, state: m.state } });
  }
  return out;
}

/** A module the build has no code for (`not_in_build` of `GET /api/v1/me`). */
export interface BuildGap {
  id: string;
  title: string;
  navigation: NavHint[];
}

/** The pages of modules that are not in this build: hidden whatever the document or the module report says. */
export function missingSections(gaps: readonly BuildGap[]): HiddenSection[] {
  return gaps.flatMap((g) => g.navigation.filter(wholePage).map((h) => ({ path: h.path, module: { id: g.id, title: g.title, state: 'not_compiled' as const } })));
}

/** Two lists of hidden pages as one; for a page in both, the entry of `first` stays. */
export function mergeHidden(first: readonly HiddenSection[], second: readonly HiddenSection[]): HiddenSection[] {
  return [...first, ...second.filter((s) => !first.some((f) => f.path === s.path))];
}

/** The hidden section an address (`#/cache/x` → `['cache', 'x']`) falls in, if any. */
export function sectionBlock(path: readonly string[], hidden: readonly HiddenSection[]): HiddenSection | null {
  const here = '/' + path.filter(Boolean).join('/');
  let best: HiddenSection | null = null;
  for (const h of hidden) {
    if (here === h.path || here.startsWith(h.path + '/')) if (!best || h.path.length > best.path.length) best = h;
  }
  return best;
}

/** Navigation entries whose page is not hidden. */
export function filterNav<T extends { href: string }>(items: readonly T[], hidden: readonly HiddenSection[]): T[] {
  return items.filter((i) => sectionBlock(i.href.split('/'), hidden) === null);
}

/** What switching does: `null` when the module cannot be switched here. */
export function nextSwitch(m: ModuleReport): boolean | null {
  if (m.availability !== 'optional') return null;
  if (m.state === 'disabled') return true;
  if (m.state === 'enabled') return false;
  // Not in this build: nothing to switch here (a release with it is installed instead).
  return null;
}

/** Why a module has no switch. */
export function lockReason(m: ModuleReport): string {
  if (m.availability === 'required') return 'Always on: the gateway cannot run without it.';
  if (m.availability === 'planned') return 'Not available in this version yet.';
  if (m.state === 'not_compiled') return 'Not in this build: install a release that includes it.';
  return '';
}

export function stateBadge(m: ModuleReport): { tone: Tone; text: string } {
  if (m.availability === 'required') return { tone: 'ok', text: 'Required' };
  switch (m.state) {
    case 'enabled':
      return { tone: 'ok', text: 'Enabled' };
    case 'disabled':
      return { tone: 'neutral', text: 'Disabled' };
    case 'planned':
      return { tone: 'neutral', text: 'Planned' };
    case 'not_compiled':
      return { tone: 'warn', text: 'Not in this build' };
  }
}

const HEALTH: Record<HealthStatus, { tone: Tone; text: string }> = {
  ok: { tone: 'ok', text: 'Healthy' },
  idle: { tone: 'neutral', text: 'Idle' },
  degraded: { tone: 'warn', text: 'Degraded' },
  disabled: { tone: 'neutral', text: 'Off' },
  unavailable: { tone: 'bad', text: 'Unavailable' },
};
export const healthBadge = (m: ModuleReport) => HEALTH[m.health.status] ?? { tone: 'neutral' as Tone, text: m.health.status };

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** What the module runs right now, in words. */
export function runtimeText(r: ModuleReport['runtime']): string {
  const parts: string[] = [];
  if (r.tasks) parts.push(plural(r.tasks, 'task', 'tasks'));
  if (r.clients) parts.push(plural(r.clients, 'client', 'clients'));
  parts.push(...r.storage);
  return parts.length ? parts.join(' · ') : 'Nothing running';
}

/** Titles for module ids (dependencies are reported as ids). */
export function titleOf(modules: readonly ModuleReport[], id: string): string {
  return modules.find((m) => m.id === id)?.title ?? id;
}

/**
 * The document's `modules` section before and after a switch, as the server writes it:
 * a switch equal to the default (on, unless planned) is dropped; an empty section is removed.
 */
export function modulesSection(doc: unknown, m: Pick<ModuleReport, 'id' | 'availability'>, enabled: boolean): { before: string; after: string } {
  const current = doc && typeof doc === 'object' && 'modules' in doc ? (doc as { modules: unknown }).modules : undefined;
  const map: Record<string, unknown> = current && typeof current === 'object' ? { ...(current as Record<string, unknown>) } : {};
  const before = render(current === undefined ? undefined : map);
  const defaultOn = m.availability !== 'planned';
  if (enabled === defaultOn) delete map[m.id];
  else map[m.id] = { enabled };
  const keys = Object.keys(map).sort();
  const sorted: Record<string, unknown> = {};
  for (const k of keys) sorted[k] = map[k];
  return { before, after: render(keys.length ? sorted : undefined) };
}
const render = (section: Record<string, unknown> | undefined) => (section === undefined ? '' : JSON.stringify({ modules: section }, null, 2));

/** How a switch (or its dry run) failed. */
export type SwitchFailure =
  | { kind: 'conflict'; message: string }
  | { kind: 'refused'; message: string; errors: ModuleProblem[]; usedBy: ModuleUse[] }
  | { kind: 'error'; message: string };

export function switchFailure(e: unknown): SwitchFailure {
  if (e instanceof ApiError && e.status === 409) {
    return { kind: 'conflict', message: 'Someone else changed the configuration. The list was reloaded; check the module again.' };
  }
  if (e instanceof ApiError && e.status === 422) {
    const b = (e.body && typeof e.body === 'object' ? e.body : {}) as { errors?: unknown; used_by?: unknown };
    return {
      kind: 'refused',
      message: e.message,
      errors: Array.isArray(b.errors) ? (b.errors as ModuleProblem[]) : [],
      usedBy: Array.isArray(b.used_by) ? (b.used_by as ModuleUse[]) : [],
    };
  }
  return { kind: 'error', message: errorMessage(e) };
}
