import { untrack } from 'svelte';
import { api } from './api';
import { Loader } from './loader.svelte';
import {
  hiddenSections, mergeHidden, missingSections, modulesSection, nextSwitch, sectionBlock, switchFailure,
  type BuildGap, type HiddenSection, type ModuleDryRun, type ModuleProblem, type ModuleReport, type ModulesReport, type ModuleSwitched, type ModuleUse,
} from './modules';
import type { ConfigCurrent } from './types';

/**
 * The one copy of the module list the panel uses for navigation: loaded once after
 * sign-in, refreshed after a module is switched. Until it loads (or when it cannot be
 * read) only the pages of modules this build does not have (`missing`, known from sign-in)
 * are hidden: hiding is a convenience, the gateway enforces modules itself.
 */
export class ModuleStore {
  readonly loader: Loader<ModulesReport>;
  private started = false;

  /** Modules this build has no code for (from the signed-in account's `not_in_build`). */
  missing = $state.raw<readonly BuildGap[]>([]);

  /** Pages of modules that are not running or not in this build. */
  readonly hidden: HiddenSection[];

  constructor(fetch: () => Promise<ModulesReport> = () => api.modules()) {
    this.loader = new Loader(fetch);
    this.hidden = $derived(mergeHidden(missingSections(this.missing), this.loader.data ? hiddenSections(this.loader.data.modules) : []));
  }

  get report(): ModulesReport | null {
    return this.loader.data;
  }

  /** Loads the list the first time it is needed; later calls do nothing. */
  ensure(): Promise<void> {
    return untrack(() => {
      if (this.started) return Promise.resolve();
      this.started = true;
      return this.loader.run();
    });
  }

  /** Reloads after a change; the current list stays visible meanwhile. */
  refresh(): Promise<void> {
    this.started = true;
    return this.loader.run(true);
  }

  /** Forgets the list (signed out), so the next account loads its own. */
  reset(): void {
    this.started = false;
    this.loader.data = null;
    this.loader.error = null;
  }

  /** The hidden section an address falls in (`router.path`). */
  blocking(path: readonly string[]): HiddenSection | null {
    return sectionBlock(path, this.hidden);
  }
}

export const modules = new ModuleStore();

/** The switch being reviewed: dry run first, then the user confirms. */
export interface Review {
  module: ModuleReport;
  enabled: boolean;
  phase: 'checking' | 'ready' | 'applying';
  /** The configuration version the switch is based on. */
  base: number | null;
  dry: ModuleDryRun | null;
  /** The document's `modules` section before and after (JSON text, '' when absent). */
  before: string;
  after: string;
  /** Refused by the server when applying (422). */
  refused: { message: string; errors: ModuleProblem[]; usedBy: ModuleUse[] } | null;
  error: string;
}

export interface SwitchDeps {
  config: () => Promise<ConfigCurrent>;
  dryRun: (id: string, enabled: boolean, base: number | null) => Promise<ModuleDryRun>;
  apply: (id: string, enabled: boolean, base: number | null) => Promise<ModuleSwitched>;
  /** Reloads the module list (navigation and the page). */
  refresh: () => Promise<void>;
  notify: (message: string) => void;
}

/**
 * Switching a module: the dry run and the current configuration give the preview
 * (what uses the module, what stops, the change to the document and its base version);
 * only a confirmed preview is applied. A stale base (409) reloads the list and says so.
 */
export class ModuleSwitch {
  review = $state<Review | null>(null);
  conflict = $state('');

  constructor(private deps: SwitchDeps) {}

  /** What blocks the switch: the server's refusal or an invalid dry run. */
  get blockers(): { message: string; errors: ModuleProblem[]; usedBy: ModuleUse[] } | null {
    const r = this.review;
    if (!r) return null;
    if (r.refused) return r.refused;
    if (r.dry && !r.dry.valid) return { message: r.dry.reason ?? '', errors: r.dry.errors, usedBy: r.dry.used_by };
    return null;
  }

  get canConfirm(): boolean {
    return this.review?.phase === 'ready' && this.blockers === null && !this.review.error;
  }

  async start(m: ModuleReport): Promise<void> {
    const enabled = nextSwitch(m);
    if (enabled === null) return;
    this.conflict = '';
    const mine: Review = { module: m, enabled, phase: 'checking', base: null, dry: null, before: '', after: '', refused: null, error: '' };
    this.review = mine;
    try {
      const cfg = await this.deps.config();
      const dry = await this.deps.dryRun(m.id, enabled, cfg.version);
      if (this.review?.module.id !== m.id) return;
      const section = modulesSection(cfg.document, m, enabled);
      this.review = { ...this.review, phase: 'ready', base: cfg.version, dry, before: section.before, after: section.after };
    } catch (e) {
      if (this.review?.module.id !== m.id) return;
      await this.failed(e);
    }
  }

  async confirm(): Promise<boolean> {
    const r = this.review;
    if (!r || !this.canConfirm) return false;
    this.review = { ...r, phase: 'applying' };
    try {
      const res = await this.deps.apply(r.module.id, r.enabled, r.base);
      this.review = null;
      const done = r.enabled ? 'enabled' : 'disabled';
      this.deps.notify(res.changed ? `${r.module.title} ${done} (configuration version ${res.version}).` : `${r.module.title} was already ${done}.`);
      await this.deps.refresh();
      return true;
    } catch (e) {
      await this.failed(e);
      return false;
    }
  }

  close(): void {
    this.review = null;
  }

  private async failed(e: unknown): Promise<void> {
    const f = switchFailure(e);
    if (!this.review) return;
    if (f.kind === 'conflict') {
      this.review = null;
      this.conflict = f.message;
      await this.deps.refresh();
    } else if (f.kind === 'refused') {
      this.review = { ...this.review, phase: 'ready', refused: { message: f.message, errors: f.errors, usedBy: f.usedBy } };
    } else {
      this.review = { ...this.review, phase: 'ready', error: f.message };
    }
  }
}
