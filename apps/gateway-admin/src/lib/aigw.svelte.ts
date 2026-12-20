import { api } from './api';
import {
  aiFailure, budgetsOf, currencyOf, modelsOf, pricingOf, providersOf, sectionOf,
  type AiBudget, type AiConfig, type AiModel, type AiProvider, type AiSection, type BudgetReport, type ModelPricing, type ProviderStates, type ProviderTest, type UsageReport,
} from './aigw';
import type { Outcome } from './apigw.svelte';
import { Loader } from './loader.svelte';
import type { ConfigCurrent } from './types';

/** The calls the AI Gateway screens make (`api` in the app, fakes in tests). */
export interface AiDeps {
  section: () => Promise<AiConfig>;
  config: () => Promise<ConfigCurrent>;
  putProvider: (id: string, p: AiProvider, base: number | null) => Promise<{ version: number }>;
  deleteProvider: (id: string, base: number | null) => Promise<{ version: number }>;
  putModel: (name: string, m: AiModel, base: number | null) => Promise<{ version: number }>;
  deleteModel: (name: string, base: number | null) => Promise<{ version: number }>;
  putPricing: (p: ModelPricing, base: number | null) => Promise<{ version: number }>;
  deletePricing: (provider: string, model: string, base: number | null) => Promise<{ version: number }>;
  putBudget: (id: string, b: AiBudget, base: number | null) => Promise<{ version: number }>;
  deleteBudget: (id: string, base: number | null) => Promise<{ version: number }>;
  usage: (query: string) => Promise<UsageReport>;
  budgets: (consumer: string | null) => Promise<BudgetReport>;
  states: () => Promise<ProviderStates>;
  test: (id: string) => Promise<ProviderTest>;
}

/**
 * The `ai_gateway` section and every change to it. A change names the version the screen was
 * read from (`base`); a stale base (409) reloads and says so, a missing permission (403) is
 * explained, a refusal (422) goes back to the form with the gateway's problems.
 */
export class AiStore {
  readonly loader: Loader<AiConfig>;
  conflict = $state('');
  denied = $state('');

  constructor(readonly deps: AiDeps) {
    this.loader = new Loader(() => deps.section());
  }

  get base(): number | null {
    return this.loader.data?.version ?? null;
  }
  get section(): AiSection {
    return sectionOf(this.loader.data);
  }
  get providers(): AiProvider[] {
    return providersOf(this.section);
  }
  get models(): AiModel[] {
    return modelsOf(this.section);
  }
  get pricing(): ModelPricing[] {
    return pricingOf(this.section);
  }
  get budgets(): AiBudget[] {
    return budgetsOf(this.section);
  }
  get currency(): string {
    return currencyOf(this.section);
  }

  reload(): Promise<void> {
    return this.loader.run(true);
  }

  private async change(op: (base: number | null) => Promise<{ version: number }>): Promise<Outcome<number>> {
    this.conflict = '';
    this.denied = '';
    try {
      const r = await op(this.base);
      await this.reload();
      return { ok: true, value: r.version };
    } catch (e) {
      const failure = aiFailure(e);
      if (failure.kind === 'conflict') {
        this.conflict = failure.message;
        await this.reload();
      } else if (failure.kind === 'denied') this.denied = failure.message;
      else if (failure.kind === 'error') await this.reload();
      return { ok: false, failure };
    }
  }

  saveProvider(p: AiProvider) {
    return this.change((base) => this.deps.putProvider(p.id, p, base));
  }
  removeProvider(id: string) {
    return this.change((base) => this.deps.deleteProvider(id, base));
  }
  /** Creates or replaces a model (names are fixed once created: routes and fallbacks refer to them). */
  saveModel(m: AiModel) {
    return this.change((base) => this.deps.putModel(m.name, m, base));
  }
  removeModel(name: string) {
    return this.change((base) => this.deps.deleteModel(name, base));
  }
  savePricing(p: ModelPricing) {
    return this.change((base) => this.deps.putPricing(p, base));
  }
  removePricing(provider: string, model: string) {
    return this.change((base) => this.deps.deletePricing(provider, model, base));
  }
  saveBudget(b: AiBudget) {
    return this.change((base) => this.deps.putBudget(b.id, b, base));
  }
  removeBudget(id: string) {
    return this.change((base) => this.deps.deleteBudget(id, base));
  }
}

/** The live calls. */
export const liveAiDeps = (): AiDeps => ({
  section: () => api.aiConfig(),
  config: () => api.config(),
  putProvider: (id, p, base) => api.aiPutProvider(id, p, base),
  deleteProvider: (id, base) => api.aiDeleteProvider(id, base),
  putModel: (name, m, base) => api.aiPutModel(name, m, base),
  deleteModel: (name, base) => api.aiDeleteModel(name, base),
  putPricing: (p, base) => api.aiPutPricing(p, base),
  deletePricing: (provider, model, base) => api.aiDeletePricing(provider, model, base),
  putBudget: (id, b, base) => api.aiPutBudget(id, b, base),
  deleteBudget: (id, base) => api.aiDeleteBudget(id, base),
  usage: (q) => api.aiUsage(q),
  budgets: (c) => api.aiBudgets(c),
  states: () => api.aiProviderStates(),
  test: (id) => api.aiTestProvider(id),
});
