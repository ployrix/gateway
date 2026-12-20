import { api } from './api';
import { Loader } from './loader.svelte';
import {
  consumerBody, consumerTenants, failureOf, keyBody,
  type ApiConsumer, type ConsumerForm, type ConsumerList, type ConsumerPatch, type Failure, type IssueBody, type IssuedKey, type KeyForm, type KeyPatch, type NewConsumer,
} from './apigw';
import { analyticsQuery, type AnalyticsFilter, type AnalyticsReport } from './apianalytics';
import type { QuotaReport } from './apiquota';
import type { Doc, Item } from './gwconfig';
import { LIST_LABEL, listOf, withList, type ProviderList, type ProvidersReport } from './idproviders';
import type { ConfigCurrent, GatewayDoc } from './types';

/** The calls the API Gateway screens make (`api` in the app, fakes in tests). */
export interface ApiGwDeps {
  list: () => Promise<ConsumerList>;
  config: () => Promise<ConfigCurrent>;
  create: (b: NewConsumer, base: number | null) => Promise<unknown>;
  update: (id: string, patch: ConsumerPatch, base: number | null) => Promise<unknown>;
  remove: (id: string, base: number | null) => Promise<unknown>;
  issue: (id: string, b: IssueBody, base: number | null) => Promise<IssuedKey>;
  rotate: (id: string, key: string, overlap: number, base: number | null) => Promise<IssuedKey>;
  revoke: (id: string, key: string, base: number | null) => Promise<unknown>;
  updateKey: (id: string, key: string, patch: KeyPatch, base: number | null) => Promise<unknown>;
  quotas: (consumer: string | null) => Promise<QuotaReport>;
  analytics: (query: string) => Promise<AnalyticsReport>;
  providers: () => Promise<ProvidersReport>;
  apply: (doc: Doc, base: number | null, note: string) => Promise<{ version: number }>;
}

export type Outcome<T> = { ok: true; value: T } | { ok: false; failure: Failure };

/**
 * Consumers and their keys. Every change is based on the version the list was read from;
 * a stale base (409) reloads the list and says so, a missing permission (403) is explained,
 * a refusal (422) goes back to the form. A new key's secret is held only while its dialog is
 * open (`secret`); `closeSecret` drops it.
 */
export class ConsumersStore {
  readonly loader: Loader<ConsumerList>;
  /** Consumer id → tenant, from the configuration document (the listing leaves tenants out). */
  tenants = $state.raw<Record<string, string>>({});
  conflict = $state('');
  denied = $state('');
  secret = $state.raw<IssuedKey | null>(null);
  /** Live quota usage of the consumer whose drawer is open (`loadUsage`). */
  usage = $state.raw<QuotaReport | null>(null);
  usageError = $state('');
  private usageFor: string | null = null;

  constructor(private deps: ApiGwDeps) {
    this.loader = new Loader(async () => {
      const list = await deps.list();
      try {
        this.tenants = consumerTenants((await deps.config()).document);
      } catch {
        // Tenants are extra detail; the list stands without them.
      }
      return list;
    });
  }

  get base(): number | null {
    return this.loader.data?.version ?? null;
  }
  get consumers(): ApiConsumer[] {
    return this.loader.data?.consumers ?? [];
  }
  find(id: string): ApiConsumer | undefined {
    return this.consumers.find((c) => c.id === id);
  }

  reload(): Promise<void> {
    return this.loader.run(true);
  }

  private async change<T>(op: (base: number | null) => Promise<T>): Promise<Outcome<T>> {
    this.conflict = '';
    this.denied = '';
    try {
      const value = await op(this.base);
      await this.reload();
      return { ok: true, value };
    } catch (e) {
      const failure = failureOf(e);
      if (failure.kind === 'conflict') {
        this.conflict = failure.message;
        await this.reload();
      } else if (failure.kind === 'denied') this.denied = failure.message;
      return { ok: false, failure };
    }
  }

  create(f: ConsumerForm) {
    return this.change((base) => this.deps.create(consumerBody(f), base));
  }
  update(id: string, patch: ConsumerPatch) {
    return this.change((base) => this.deps.update(id, patch, base));
  }
  setEnabled(c: ApiConsumer, enabled: boolean) {
    return this.update(c.id, { enabled });
  }
  remove(c: ApiConsumer) {
    return this.change((base) => this.deps.remove(c.id, base));
  }
  revoke(c: ApiConsumer, key: string) {
    return this.change((base) => this.deps.revoke(c.id, key, base));
  }

  async issue(c: ApiConsumer, f: KeyForm, now: number): Promise<Outcome<IssuedKey>> {
    const r = await this.change((base) => this.deps.issue(c.id, keyBody(f, now), base));
    if (r.ok) this.secret = r.value;
    return r;
  }
  async rotate(c: ApiConsumer, key: string, overlap: number): Promise<Outcome<IssuedKey>> {
    const r = await this.change((base) => this.deps.rotate(c.id, key, overlap, base));
    if (r.ok) this.secret = r.value;
    return r;
  }

  /** Changes a key's quota or label (`PATCH .../keys/{key}`); the usage is read again. */
  async updateKey(c: ApiConsumer, key: string, patch: KeyPatch): Promise<Outcome<unknown>> {
    const r = await this.change((base) => this.deps.updateKey(c.id, key, patch, base));
    if (r.ok) await this.loadUsage(c.id);
    return r;
  }
  /** A consumer's quota or rate limit changed: like `update`, then the usage is read again. */
  async updateLimits(c: ApiConsumer, patch: ConsumerPatch): Promise<Outcome<unknown>> {
    const r = await this.update(c.id, patch);
    if (r.ok) await this.loadUsage(c.id);
    return r;
  }

  /** Reads the live usage of one consumer's quotas (`null` forgets it). An answer for another consumer is dropped. */
  async loadUsage(consumer: string | null): Promise<void> {
    this.usageFor = consumer;
    if (consumer === null) {
      this.usage = null;
      this.usageError = '';
      return;
    }
    try {
      const r = await this.deps.quotas(consumer);
      if (this.usageFor !== consumer) return;
      this.usage = r;
      this.usageError = '';
    } catch (e) {
      if (this.usageFor !== consumer) return;
      this.usageError = failureOf(e).message;
    }
  }

  /** The secret dialog closed: the key is forgotten. */
  closeSecret(): void {
    this.secret = null;
  }
}

/**
 * Identity providers (`api_gateway.jwt_providers`, `introspection_providers`, `oidc_clients`)
 * live in the configuration document and change through the normal apply with `base`; the
 * server lets only owners change them. Their live state comes from `GET /providers`.
 */
export class ProvidersStore {
  readonly loader: Loader<ConfigCurrent>;
  conflict = $state('');
  denied = $state('');
  status = $state.raw<ProvidersReport | null>(null);
  statusError = $state('');

  constructor(private deps: Pick<ApiGwDeps, 'config' | 'apply'> & Partial<Pick<ApiGwDeps, 'providers'>>) {
    this.loader = new Loader(() => deps.config());
  }

  get base(): number | null {
    return this.loader.data?.version ?? null;
  }
  get doc(): Doc {
    const d = this.loader.data?.document;
    return d && typeof d === 'object' && !Array.isArray(d) ? (d as Doc) : {};
  }
  get list(): Item[] {
    return listOf(this.doc, 'jwt_providers');
  }
  listOf(kind: ProviderList): Item[] {
    return listOf(this.doc, kind);
  }

  /** Reads the providers' live state; a failure leaves the lists usable and says why. */
  async loadStatus(): Promise<void> {
    if (!this.deps.providers) return;
    try {
      this.status = await this.deps.providers();
      this.statusError = '';
    } catch (e) {
      this.statusError = failureOf(e).message;
    }
  }

  private async write(kind: ProviderList, list: Item[], note: string): Promise<Outcome<number>> {
    this.conflict = '';
    this.denied = '';
    try {
      const r = await this.deps.apply(withList(this.doc, kind, list), this.base, note);
      await this.loader.run(true);
      void this.loadStatus();
      return { ok: true, value: r.version };
    } catch (e) {
      const failure = failureOf(e);
      if (failure.kind === 'conflict') {
        this.conflict = failure.message.replace('The list was reloaded', 'The providers were reloaded');
        await this.loader.run(true);
      } else if (failure.kind === 'denied') this.denied = failure.message;
      return { ok: false, failure };
    }
  }

  /** Adds (`index` null) or replaces an entry of `kind`. */
  save(item: Item, index: number | null, kind: ProviderList = 'jwt_providers'): Promise<Outcome<number>> {
    const list = [...this.listOf(kind)];
    if (index === null) list.push(item);
    else list[index] = item;
    return this.write(kind, list, `${index === null ? 'add' : 'edit'} ${LIST_LABEL[kind]} ${String(item.id ?? '')}`);
  }
  remove(index: number, kind: ProviderList = 'jwt_providers'): Promise<Outcome<number>> {
    const all = this.listOf(kind);
    return this.write(kind, all.filter((_, i) => i !== index), `remove ${LIST_LABEL[kind]} ${String(all[index]?.id ?? '')}`);
  }
}

/** Analytics for one filter; `load` keeps the last report while a new one is read. */
export class AnalyticsStore {
  readonly loader: Loader<AnalyticsReport>;
  filter = $state.raw<AnalyticsFilter | null>(null);

  constructor(private deps: Pick<ApiGwDeps, 'analytics'>) {
    this.loader = new Loader(() => (this.filter ? deps.analytics(analyticsQuery(this.filter)) : Promise.reject(new Error('no filter'))));
  }

  /** Reads the report for `f`; `silent` (polling) keeps showing the current one meanwhile. */
  load(f: AnalyticsFilter, silent = false): Promise<void> {
    const same = this.filter !== null && JSON.stringify(this.filter) === JSON.stringify(f);
    this.filter = f;
    return this.loader.run(silent && same);
  }
}

/** The live calls. */
export const liveDeps = (): ApiGwDeps => ({
  list: () => api.apiConsumers(),
  config: () => api.config(),
  create: (b, base) => api.createConsumer(b, base),
  update: (id, patch, base) => api.updateConsumer(id, patch, base),
  remove: (id, base) => api.deleteConsumer(id, base),
  issue: (id, b, base) => api.issueKey(id, b, base),
  rotate: (id, key, overlap, base) => api.rotateKey(id, key, overlap, base),
  revoke: (id, key, base) => api.revokeKey(id, key, base),
  updateKey: (id, key, patch, base) => api.updateKey(id, key, patch, base),
  quotas: (consumer) => api.apiQuotas(consumer),
  analytics: (query) => api.apiAnalytics(query),
  providers: () => api.apiProviders(),
  apply: (doc, base, note) => api.apply(doc as GatewayDoc, base, note),
});
