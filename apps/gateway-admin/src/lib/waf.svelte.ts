import { api } from './api';
import { Loader } from './loader.svelte';
import {
  wafFailure,
  type PolicyList, type PolicyRoute, type SyncStatus, type WafEndpoint, type WafEvent, type WafFailure, type WafPolicy, type WafStatus,
} from './waf';

/** The calls the WAF screens make (`api` in the app, fakes in tests). */
export interface WafDeps {
  status: () => Promise<WafStatus>;
  policies: () => Promise<PolicyList>;
  setPolicy: (route: string, policy: WafPolicy | null, base: number | null) => Promise<{ version: number }>;
  setEndpoint: (endpoint: WafEndpoint | null, base: number | null) => Promise<{ version: number }>;
  events: (query: string) => Promise<{ events: WafEvent[] }>;
  sync: () => Promise<{ sync: SyncStatus }>;
}

export const liveWafDeps = (): WafDeps => ({
  status: () => api.wafStatus(),
  policies: () => api.wafPolicies(),
  setPolicy: (route, policy, base) => api.wafSetPolicy(route, policy, base),
  setEndpoint: (endpoint, base) => api.wafSetEndpoint(endpoint, base),
  events: (q) => api.wafEvents(q),
  sync: () => api.wafSync(),
});

export type WafOutcome<T> = { ok: true; value: T } | { ok: false; failure: WafFailure };

/**
 * The WAF's status and policies, and every change to them. A change names the version the
 * screen was read from (`base`): a stale base (409) reloads and says so, a missing permission
 * (403) is explained, a refusal (422) goes back to the form.
 */
export class WafStore {
  readonly status: Loader<WafStatus>;
  readonly policies: Loader<PolicyList>;
  conflict = $state('');
  denied = $state('');
  /** The last re-sync's failure (shown beside the sync state). */
  syncError = $state('');
  syncing = $state(false);

  constructor(readonly deps: WafDeps) {
    this.status = new Loader(() => deps.status());
    this.policies = new Loader(() => deps.policies());
  }

  /** The version the screens were read from: the policies list when loaded, else the status. */
  get base(): number | null {
    return this.policies.data?.version ?? this.status.data?.version ?? null;
  }
  get routes(): PolicyRoute[] {
    return this.policies.data?.routes ?? [];
  }

  routeOf(id: string): PolicyRoute | undefined {
    return this.routes.find((r) => r.route === id);
  }

  async reload(silent = true): Promise<void> {
    await Promise.all([this.status.run(silent), this.policies.run(silent)]);
  }

  private async change(op: (base: number | null) => Promise<{ version: number }>): Promise<WafOutcome<number>> {
    this.conflict = '';
    this.denied = '';
    try {
      const r = await op(this.base);
      await this.reload();
      return { ok: true, value: r.version };
    } catch (e) {
      const failure = wafFailure(e);
      if (failure.kind === 'conflict') {
        this.conflict = failure.message;
        await this.reload();
      } else if (failure.kind === 'denied') this.denied = failure.message;
      else if (failure.kind === 'error') await this.reload();
      return { ok: false, failure };
    }
  }

  savePolicy(route: string, policy: WafPolicy | null) {
    return this.change((base) => this.deps.setPolicy(route, policy, base));
  }
  saveEndpoint(endpoint: WafEndpoint | null) {
    return this.change((base) => this.deps.setEndpoint(endpoint, base));
  }

  /** Loads the running configuration into the WAF again. */
  async resync(): Promise<WafOutcome<SyncStatus>> {
    this.syncing = true;
    this.syncError = '';
    this.denied = '';
    try {
      const r = await this.deps.sync();
      await this.status.run(true);
      return { ok: true, value: r.sync };
    } catch (e) {
      const failure = wafFailure(e);
      if (failure.kind === 'denied') this.denied = failure.message;
      else this.syncError = failure.message;
      await this.status.run(true);
      return { ok: false, failure };
    } finally {
      this.syncing = false;
    }
  }
}
