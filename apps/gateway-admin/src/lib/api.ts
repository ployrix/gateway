// The only place that calls fetch. The session cookie is httpOnly; the CSRF token lives in this
// module variable only (never in storage, URLs or the DOM).
import type { ConsumerList, ConsumerPatch, IssueBody, IssuedKey, KeyPatch, NewConsumer } from './apigw';
import type { RequestsAnswer, RequestsQuestion } from './requests';
import type { TrafficSample } from './traffic';
import type { AnalyticsReport } from './apianalytics';
import type { ConfigPlan, DomainPlan, DomainRequest, NewAcme } from './domains';
import type { PresetRequest } from './presets';
import type { MiddlewareSet, SetList } from './middlewareSets';
import type { BuiltLabels, Discovery, LabelRequest } from './containers';
import type { SiteList, SiteRelease } from './sites';
import type { PipelineCheck, PipelineStep } from './pipeline';
import type { BrowseRoot, Listing } from './browse';
import type { CertInfo, ImportPlan, ImportRequest } from './certificates';
import type { QuotaReport } from './apiquota';
import type { AiBudget, AiConfig, AiModel, AiProvider, BudgetReport, ModelPricing, ProviderStates, ProviderTest, UsageReport } from './aigw';
import type { ProvidersReport } from './idproviders';
import type { PolicyList, SyncStatus, WafEndpoint, WafEvent, WafPolicy, WafStatus } from './waf';
import type { HostCacheStats, PurgeBody } from './cache';
import type { DoctorRun, FixRequest, FixPreview } from './doctor';
import type { Schema } from './completion';
import type { BlocklistStatus } from './blocklist';
import type { GeoipOutcome, GeoipStatus } from './geoip';
import type { ModuleDryRun, ModuleSwitched, ModulesReport } from './modules';
import type {
  Alerts,
  AlertSettings,
  AlertSettingsView,
  AlertTest,
  ApiToken,
  AuditEntry,
  AuthState,
  BackupInfo,
  BackupList,
  BackupVerify,
  ConfigCurrent,
  EmailSettings,
  Enrollment,
  GatewayDoc,
  GatewayStatus,
  Me,
  PasskeyList,
  Permission,
  RemoveUnavailableResult,
  Role,
  RouteSources,
  SessionInfo,
  SystemInfo,
  UpdateCheck,
  User,
  Versions,
  WebauthnOptions,
} from './types';

export type ApiReason = 'reauth' | 'enroll' | 'mfa' | null;

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
    public reason: ApiReason = null,
    /** The parsed response body, for answers that carry more than a message (422 `used_by`). */
    public body: unknown = null,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

let csrf: string | null = null;
export const setCsrfToken = (t: string | null) => {
  csrf = t;
};
export const getCsrfToken = () => csrf;

type ReauthHandler = () => Promise<boolean>;
let reauthHandler: ReauthHandler | null = null;
/** The UI asks for the password, calls `api.reauth`, and says whether it worked. */
export const onReauth = (h: ReauthHandler | null) => {
  reauthHandler = h;
};
let unauthorizedHandler: (() => void) | null = null;
/** Called when a request outside the sign-in flow says the session is not (fully) valid. */
export const onUnauthorized = (h: (() => void) | null) => {
  unauthorizedHandler = h;
};

/** Splits a trailing `[reauth]`, `[enroll]` or `[mfa]` marker off a server message. */
export function parseError(status: number, body: unknown, statusText = ''): ApiError {
  let message = '';
  if (body && typeof body === 'object' && 'error' in body && typeof body.error === 'string') message = body.error;
  else if (typeof body === 'string') message = body;
  message = message.trim() || statusText || `request failed (${status})`;
  const m = /\s*\[(reauth|enroll|mfa)\]\s*$/.exec(message);
  if (m) return new ApiError(status, message.slice(0, m.index).trim(), m[1] as ApiReason, body);
  return new ApiError(status, message, null, body);
}

/** Where a stored error-page preview is served (same origin, with the session cookie). */
export const errorPagePreviewUrl = (id: string): string => `/api/v1/error-pages/preview/${encodeURIComponent(id)}`;

/** A model name in a path: `/` stays (the route takes the rest of the path), the rest is encoded. */
export const modelPath = (name: string) => encodeURIComponent(name).replace(/%2F/g, '/');

export const errorMessage = (e: unknown): string => (e instanceof Error ? e.message : String(e));

interface Opts {
  /** Do not ask for the password and retry on `[reauth]`. */
  noReauth?: boolean;
  /** Return the body as a Blob (file downloads) instead of parsing it. */
  blob?: boolean;
}

export async function request<T>(method: string, path: string, body?: unknown, opts: Opts = {}): Promise<T> {
  const headers: Record<string, string> = {};
  const init: RequestInit = { method, credentials: 'same-origin', headers };
  if (method !== 'GET' && method !== 'HEAD') {
    if (csrf) headers['X-CSRF-Token'] = csrf;
    if (body instanceof Blob) {
      // Uploads (site archives) go as they are.
      headers['Content-Type'] = 'application/octet-stream';
      init.body = body;
    } else if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
  }
  let res: Response;
  try {
    res = await fetch(`/api/v1${path}`, init);
  } catch {
    throw new ApiError(0, 'cannot reach the admin server');
  }
  if (res.ok && opts.blob) return (await res.blob()) as T;
  const text = await res.text();
  let data: unknown = text;
  if (text && (res.headers.get('Content-Type') ?? '').includes('json')) {
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
  }
  if (res.ok) return (text ? data : undefined) as T;
  const err = parseError(res.status, data, res.statusText);
  if (err.reason === 'reauth' && !opts.noReauth && reauthHandler && (await reauthHandler())) {
    return request<T>(method, path, body, { ...opts, noReauth: true });
  }
  const inFlow = path.startsWith('/auth/') && path !== '/auth/me';
  if (!inFlow && (res.status === 401 || err.reason === 'enroll' || err.reason === 'mfa') && err.reason !== 'reauth') {
    unauthorizedHandler?.();
  }
  throw err;
}

const get = <T>(p: string) => request<T>('GET', p);
const post = <T>(p: string, b: unknown = {}, o?: Opts) => request<T>('POST', p, b, o);

/** Stores the CSRF token a sign-in step returned. */
async function withCsrf<T extends { csrf?: string | null }>(p: Promise<T>): Promise<T> {
  const r = await p;
  if (r?.csrf) setCsrfToken(r.csrf);
  return r;
}

export interface NewTokenResult {
  id: number;
  token: string;
  expires_at: number;
}

let schemaCache: Promise<Schema> | null = null;
/** The JSON Schema of the configuration document, fetched once per page load. */
function configSchema(): Promise<Schema> {
  if (!schemaCache) {
    schemaCache = get<Schema>('/config/schema').catch((e: unknown) => {
      schemaCache = null;
      throw e;
    });
  }
  return schemaCache;
}

export const api = {
  authState: () => get<AuthState>('/auth/state'),
  setup: (setup_token: string, email: string, password: string) =>
    withCsrf(post<{ next: string; csrf: string }>('/auth/setup', { setup_token, email, password })),
  login: (email: string, password: string) =>
    withCsrf(post<{ next: 'mfa' | 'enroll'; csrf: string }>('/auth/login', { email, password })),
  mfa: (b: { code: string } | { recovery_code: string }) =>
    withCsrf(post<{ recovery_codes_left: number; csrf: string }>('/auth/mfa', b)),
  enrollBegin: (b?: { code: string } | { recovery_code: string }) => post<Enrollment>('/auth/enroll/begin', b ?? {}),
  enrollConfirm: (code: string) => withCsrf(post<{ recovery_codes: string[]; csrf: string }>('/auth/enroll/confirm', { code })),
  logout: async () => {
    try {
      await post('/auth/logout');
    } finally {
      setCsrfToken(null);
    }
  },
  me: async () => {
    const m = await get<Me>('/auth/me');
    if (m.csrf) setCsrfToken(m.csrf);
    return m;
  },
  mfaPasskeyBegin: () => post<WebauthnOptions>('/auth/mfa/passkey/begin'),
  mfaPasskey: (credential: unknown) =>
    withCsrf(post<{ recovery_codes_left: number; csrf: string }>('/auth/mfa/passkey', credential)),
  passkeys: () => get<PasskeyList>('/auth/passkeys'),
  passkeyBegin: () => post<WebauthnOptions>('/auth/passkeys/begin'),
  passkeyFinish: (name: string, credential: unknown) => post<{ id: number }>('/auth/passkeys/finish', { name, credential }),
  removePasskey: (id: number) => request<unknown>('DELETE', `/auth/passkeys/${id}`),
  reauth: (password: string) => post<{ reauth_until: number }>('/auth/reauth', { password }, { noReauth: true }),
  changePassword: (current: string, next: string) => withCsrf(post<{ csrf: string }>('/auth/password', { current, new: next })),
  regenerateCodes: () => post<{ recovery_codes: string[] }>('/auth/recovery-codes'),
  sessions: () => get<SessionInfo[]>('/auth/sessions'),
  revokeOthers: () => post<{ revoked: number }>('/auth/sessions/revoke-others'),
  revokeSession: (id: string) => request<unknown>('DELETE', `/auth/sessions/${id}`),
  forgot: (email: string) => post<{ message: string }>('/auth/forgot', { email }),
  reset: (token: string, password: string) => post<unknown>('/auth/reset', { token, password }),

  gatewayStatus: () => get<GatewayStatus>('/gateway/status'),
  trafficRoutes: () => get<TrafficSample>('/traffic/routes'),
  /** Requests answered since the last question; asking is what makes the gateway keep them. */
  requests: (q: RequestsQuestion) => post<RequestsAnswer>('/requests', q),
  doctorRun: (domain?: string) => post<DoctorRun>('/doctor/run', domain ? { domain } : {}),
  doctorPreview: (fix: FixRequest) => post<FixPreview>('/doctor/preview', fix),
  doctorApply: (fix: FixRequest, digest: string) => post<{ version: number }>('/doctor/apply', { ...fix, digest, confirm: true }),
  config: () => get<ConfigCurrent>('/config'),
  configSchema,
  /** Turns a basic-auth password into a bcrypt hash (the server hashes; the plain password is not kept). */
  basicAuthHash: (password: string) => post<{ hash: string }>('/config/basic-auth-hash', { password }),
  /** Stores a filled error page for the preview frame; the frame loads `errorPagePreviewUrl(id)`. */
  errorPagePreview: (html: string, status: number, host: string) =>
    post<{ id: string; request_id: string; expires_in: number }>('/error-pages/preview', { html, status, host }),
  validate: (document: unknown) => post<{ valid: boolean; error?: string; hint?: string; errors?: { path: string; message: string }[]; warnings?: { path: string; message: string }[] }>('/config/validate', document),
  /** What a route runs and in which order (the gateway's phase model), for a route not yet applied. */
  configPipeline: (route: unknown) => post<PipelineCheck>('/config/pipeline', route),
  /** The running document with a domain added by the server's wizard engine; nothing is applied. */
  domainPlan: (r: DomainRequest) => post<DomainPlan>('/domains/plan', r),
  presetPlan: (r: PresetRequest) => post<ConfigPlan>('/presets/plan', r),
  middlewareSets: () => get<SetList>('/middleware-sets'),
  middlewareSetSave: (name: string, description: string, middlewares: Record<string, unknown>) =>
    request<MiddlewareSet>('PUT', `/middleware-sets/${encodeURIComponent(name)}`, { description, middlewares }),
  middlewareSetDelete: (name: string) => request<void>('DELETE', `/middleware-sets/${encodeURIComponent(name)}`),
  /** The running document with the set written into `routes`; nothing is applied. */
  middlewareSetPlan: (name: string, routes: string[]) => post<ConfigPlan>(`/middleware-sets/${encodeURIComponent(name)}/plan`, { routes }),
  /** The panel's own security posture (accounts, tokens, sign-ins, how it is reached). */
  posture: () => get<Posture>('/security/posture'),
  /** The running document with an upstream's target weights set for a canary share; nothing is applied. */
  /** Further gateway nodes and whether each runs the running version. */
  nodes: () => get<{ version: number | null; nodes: NodeState[]; invites: NodeInvite[] }>('/nodes'),
  /** Pushes the running version to nodes that do not run it. */
  nodesSync: () => post<{ steps: NodeStep[] }>('/nodes/sync', {}),
  /** A single-use enrollment code for a remote node (shown once, valid 30 minutes). */
  nodeInvite: (name: string, address: string) => post<{ name: string; code: string; expires_at: number }>('/nodes/invites', { name, address }),
  /** Removes a node (or its pending invite); a remote node's certificate is revoked. */
  nodeRemove: (name: string) => request<void>('DELETE', `/nodes/${encodeURIComponent(name)}`),
  /** Another proxy's configuration as gateway routes, with what was not converted; nothing is applied. */
  migratePlan: (r: MigrateRequest) => post<MigratePlan>('/migrate/plan', r),
  rolloutPlan: (r: RolloutRequest) => post<ConfigPlan & { share: number }>('/rollouts/plan', r),
  /** Which route each listener gives a request, answered by the gateway's live routers. Read-only. */
  inspect: (q: InspectQuestion) => post<InspectAnswer>('/inspect', q),
  containers: () => get<Discovery>('/containers'),
  sites: () => get<SiteList>('/sites'),
  siteUpload: (name: string, archive: Blob) => post<SiteRelease>(`/sites/${encodeURIComponent(name)}/releases`, archive),
  siteReleaseDelete: (name: string, id: string) => request<void>('DELETE', `/sites/${encodeURIComponent(name)}/releases/${encodeURIComponent(id)}`),
  siteDelete: (name: string) => request<void>('DELETE', `/sites/${encodeURIComponent(name)}`),
  browseRoots: () => get<{ roots: BrowseRoot[] }>('/browse/roots'),
  browse: (root: number, path: string) => get<Listing>(`/browse?root=${root}&path=${encodeURIComponent(path)}`),
  containerLabels: (r: LabelRequest) => post<BuiltLabels>('/containers/labels', r),
  certificates: () => get<CertInfo[]>('/certificates'),
  certificateImport: (r: ImportRequest) => post<ImportPlan>('/certificates/import', r),
  certificateRenew: (name: string) => post<{ queued: string }>(`/certificates/${encodeURIComponent(name)}/renew`),
  /** Removes imported pairs nothing uses (the running configuration, any applied version) and imported over 24 h ago. */
  certificatesPrune: () => post<{ removed: number; staging: number; kept: number }>('/certificates/prune', {}),
  apply: (document: GatewayDoc, base: number | null, note: string) =>
    request<{ version: number }>('PUT', '/config', { document, base, note }),
  /** Hits, misses and the rest per tenant and host, for one or all. */
  cacheStats: (tenant?: string, host?: string) => {
    const q = new URLSearchParams();
    if (tenant) q.set('tenant', tenant);
    if (host) q.set('host', host);
    return get<{ hosts: HostCacheStats[] }>(`/cache/stats${q.size ? `?${q}` : ''}`);
  },
  /** The paths cached for a tenant's host (shared tier, no queries), most recently used first. */
  cachePaths: (tenant: string, host: string, prefix = '/', limit = 20) => {
    const q = new URLSearchParams({ tenant, host, prefix, limit: String(limit) });
    return get<{ paths: string[] }>(`/cache/paths?${q}`);
  },
  /** Drops pages from the gateway's cache; how many entries went. */
  cachePurge: (body: PurgeBody) => post<{ purged: number }>('/cache/purge', body),
  /** How the lists of the document's `blocklist` are doing. */
  blocklistStatus: () => get<BlocklistStatus>('/blocklist/status'),
  /** Country and network databases: automatic updates from DB-IP Lite. */
  geoipStatus: () => get<GeoipStatus>('/geoip/status'),
  saveGeoipAuto: (enabled: boolean) => request<{ enabled: boolean }>('PUT', '/settings/geoip', { enabled }),
  geoipUpdateNow: () => post<GeoipOutcome>('/geoip/update-now'),
  /** Capability modules as the gateway reports them (readers). */
  modules: () => get<ModulesReport>('/modules'),
  /** Checks switching a module (`dry_run`): what would be refused and what uses it. Nothing is applied. */
  moduleDryRun: (id: string, enabled: boolean, base: number | null) =>
    request<ModuleDryRun>('PUT', `/modules/${encodeURIComponent(id)}`, { enabled, base, dry_run: true }),
  /** Switches a module as a new configuration version based on `base` (409 when another version is current). */
  switchModule: (id: string, enabled: boolean, base: number | null) =>
    request<ModuleSwitched>('PUT', `/modules/${encodeURIComponent(id)}`, { enabled, base }),
  /** API Gateway consumers with their keys' ids and states (never a digest or secret). */
  apiConsumers: () => get<ConsumerList>('/api-gateway/consumers'),
  createConsumer: (b: NewConsumer, base: number | null) => post<unknown>('/api-gateway/consumers', { ...b, base }),
  updateConsumer: (id: string, patch: ConsumerPatch, base: number | null) => request<unknown>('PATCH', `/api-gateway/consumers/${encodeURIComponent(id)}`, { ...patch, base }),
  deleteConsumer: (id: string, base: number | null) =>
    request<unknown>('DELETE', `/api-gateway/consumers/${encodeURIComponent(id)}${base === null ? '' : `?base=${base}`}`),
  /** A new key; the answer is the only place its secret appears. */
  issueKey: (id: string, b: IssueBody, base: number | null) => post<IssuedKey>(`/api-gateway/consumers/${encodeURIComponent(id)}/keys`, { ...b, base }),
  rotateKey: (id: string, key: string, overlap_seconds: number, base: number | null) =>
    post<IssuedKey>(`/api-gateway/consumers/${encodeURIComponent(id)}/keys/${encodeURIComponent(key)}/rotate`, { overlap_seconds, base }),
  revokeKey: (id: string, key: string, base: number | null) =>
    post<unknown>(`/api-gateway/consumers/${encodeURIComponent(id)}/keys/${encodeURIComponent(key)}/revoke`, { base }),
  /** A key's quota or label: absent fields stay, null removes. */
  updateKey: (id: string, key: string, patch: KeyPatch, base: number | null) =>
    request<unknown>('PATCH', `/api-gateway/consumers/${encodeURIComponent(id)}/keys/${encodeURIComponent(key)}`, { ...patch, base }),
  /** Live usage of quotas (all, or one consumer's). */
  apiQuotas: (consumer: string | null) => get<QuotaReport>(`/api-gateway/quotas${consumer === null ? '' : `?consumer=${encodeURIComponent(consumer)}`}`),
  /** Usage analytics; `query` is built by `analyticsQuery`. */
  apiAnalytics: (query: string) => get<AnalyticsReport>(`/api-gateway/analytics?${query}`),
  /** Live state of JWT and introspection providers, OIDC clients and LDAP directories (no secret). */
  apiProviders: () => get<ProvidersReport>('/api-gateway/providers'),
  /** The AI Gateway section of the current version (key files are named, never read). */
  aiConfig: () => get<AiConfig>('/ai-gateway'),
  /** Each change is a new configuration version based on `base` (409 when another is current). Owners only. */
  aiPutProvider: (id: string, p: AiProvider, base: number | null) => request<{ version: number }>('PUT', `/ai-gateway/providers/${encodeURIComponent(id)}`, { ...p, base }),
  aiDeleteProvider: (id: string, base: number | null) => request<{ version: number }>('DELETE', `/ai-gateway/providers/${encodeURIComponent(id)}${base === null ? '' : `?base=${base}`}`),
  aiPutModel: (name: string, m: AiModel, base: number | null) => request<{ version: number }>('PUT', `/ai-gateway/models/${modelPath(name)}`, { ...m, base }),
  aiDeleteModel: (name: string, base: number | null) => request<{ version: number }>('DELETE', `/ai-gateway/models/${modelPath(name)}${base === null ? '' : `?base=${base}`}`),
  /** One (provider, model)'s whole price history. */
  aiPutPricing: (p: ModelPricing, base: number | null) => request<{ version: number }>('PUT', '/ai-gateway/pricing', { ...p, base }),
  aiDeletePricing: (provider: string, model: string, base: number | null) => {
    const q = new URLSearchParams({ provider, model });
    if (base !== null) q.set('base', String(base));
    return request<{ version: number }>('DELETE', `/ai-gateway/pricing?${q}`);
  },
  aiPutBudget: (id: string, b: AiBudget, base: number | null) => request<{ version: number }>('PUT', `/ai-gateway/budgets/${encodeURIComponent(id)}`, { ...b, base }),
  aiDeleteBudget: (id: string, base: number | null) => request<{ version: number }>('DELETE', `/ai-gateway/budgets/${encodeURIComponent(id)}${base === null ? '' : `?base=${base}`}`),
  /** Tokens, requests and estimated cost; `query` is built by `usageQuery`. */
  aiUsage: (query: string) => get<UsageReport>(`/ai-gateway/usage?${query}`),
  /** Each budget's limits, spend and reservations now (all, or one consumer's). */
  aiBudgets: (consumer: string | null = null) => get<BudgetReport>(`/ai-gateway/budgets${consumer === null ? '' : `?consumer=${encodeURIComponent(consumer)}`}`),
  aiProviderStates: () => get<ProviderStates>('/ai-gateway/providers/state'),
  /** Lists the provider's models; the answer says whether that was billable. */
  aiTestProvider: (id: string) => post<ProviderTest>(`/ai-gateway/providers/${encodeURIComponent(id)}/test`),
  /** The web application firewall: module state, engine, sync and counts (readers). */
  wafStatus: () => get<WafStatus>('/waf'),
  wafPolicies: () => get<PolicyList>('/waf/policies'),
  /** Sets (or with `null` removes) a route's policy as a new configuration version based on `base`. Settings permission. */
  wafSetPolicy: (route: string, policy: WafPolicy | null, base: number | null) =>
    request<{ version: number }>('PUT', `/waf/policies/${encodeURIComponent(route)}`, { policy, base }),
  wafSetEndpoint: (endpoint: WafEndpoint | null, base: number | null) => request<{ version: number }>('PUT', '/waf/endpoint', { endpoint, base }),
  /** Newest first; `query` is built by `eventsQuery`. */
  wafEvents: (query: string) => get<{ events: WafEvent[] }>(`/waf/events?${query}`),
  /** Loads the running configuration into the WAF again (409 when this panel manages no WAF). */
  wafSync: () => post<{ sync: SyncStatus }>('/waf/sync'),
  versions: () => get<Versions>('/config/versions'),
  /** Dry run: lists what would go and changes nothing. With `base` (the dry run's version): removes it as a new version. */
  removeUnavailable: (body: { dry_run: true } | { base: number }) => post<RemoveUnavailableResult>('/config/remove-unavailable', body),
  version: (id: number) => get<{ id: number; document: GatewayDoc | null }>(`/config/versions/${id}`),
  rollback: (id: number, base: number | null) => post<{ version: number }>(`/config/versions/${id}/rollback`, { base }),

  users: () => get<User[]>('/users'),
  createUser: (email: string, password: string, role: Role) => post<User>('/users', { email, password, role }),
  updateUser: (id: number, patch: { role?: Role; disabled?: boolean; reset_mfa?: boolean }) =>
    request<User>('PATCH', `/users/${id}`, patch),
  deleteUser: (id: number) => request<void>('DELETE', `/users/${id}`),
  revokeUserSessions: (id: number) => post<{ revoked: number }>(`/users/${id}/sessions/revoke`),

  tokens: () => get<ApiToken[]>('/tokens'),
  createToken: (name: string, scopes: Permission[], days: number) => post<NewTokenResult>('/tokens', { name, scopes, days }),
  revokeToken: (id: number) => request<void>('DELETE', `/tokens/${id}`),

  emailSettings: () => get<{ settings: Omit<EmailSettings, 'password'> | null; password_set: boolean }>('/settings/email'),
  saveEmail: (s: EmailSettings) => request<unknown>('PUT', '/settings/email', s),
  testEmail: () => post<{ sent_to: string }>('/settings/email/test'),

  alerts: () => get<Alerts>('/alerts'),
  alertSettings: () => get<AlertSettingsView>('/settings/alerts'),
  saveAlertSettings: (s: AlertSettings) => request<unknown>('PUT', '/settings/alerts', s),
  testAlerts: () => post<AlertTest>('/settings/alerts/test'),

  backups: () => get<BackupList>('/backups'),
  createBackup: () => post<BackupInfo>('/backups'),
  saveBackupPolicy: (interval_hours: number, keep: number) => request<unknown>('PUT', '/backups/policy', { interval_hours, keep }),
  downloadBackup: (name: string) => request<Blob>('GET', `/backups/${encodeURIComponent(name)}`, undefined, { blob: true }),
  deleteBackup: (name: string) => request<void>('DELETE', `/backups/${encodeURIComponent(name)}`),
  verifyBackup: (name: string) => post<BackupVerify>(`/backups/${encodeURIComponent(name)}/verify`),

  system: () => get<SystemInfo>('/system'),
  checkUpdate: () => post<UpdateCheck>('/system/update/check'),
  applyUpdate: (version: string) => post<unknown>('/system/update/apply', { version }),
  saveSources: (sources: RouteSources) => request<unknown>('PUT', '/system/sources', { sources }),
  restartGateway: () => post<unknown>('/system/restart-gateway'),

  audit: (before?: number, limit = 50) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (before !== undefined) q.set('before', String(before));
    return get<AuditEntry[]>(`/audit?${q}`);
  },
};

export interface InspectQuestion {
  host: string;
  path: string;
  method?: string;
  listener?: string;
  headers?: Record<string, string>;
}
export interface InspectRoute {
  id: string;
  tenant: string;
  hosts: string[];
  path_prefix: string;
  path_exact: boolean;
  path_regex?: string | null;
  methods: string[];
  /** Names only: values can be shared secrets. */
  header_names: string[];
  query_names?: string[];
  priority: number;
  action: string;
  target: unknown;
  middlewares: string[];
  /** Middlewares kept but switched off. */
  disabled?: string[];
  /** What the gateway runs for the route, in its order. */
  pipeline?: PipelineStep[] | null;
  /** The route's retry policy, when it has one. */
  retry?: { attempts: number; statuses: number[]; on_timeout: boolean } | null;
  /** The route's traffic mirror, when it has one. */
  mirror?: { upstream: string; percent: number } | null;
  chosen: boolean;
}
export interface InspectListener {
  listener: string;
  protocol: 'http' | 'https' | 'tcp' | 'udp';
  route?: string | null;
  tenant?: string | null;
  acme_challenge?: boolean;
  note?: string;
  chosen?: InspectRoute | null;
  candidates?: InspectRoute[];
}
export interface InspectAnswer {
  generation: number;
  host: string;
  method: string;
  path: string;
  listeners: InspectListener[];
}

export type PostureLevel = 'ok' | 'recommendation' | 'warning' | 'critical';
export interface PostureCheck {
  id: string;
  level: PostureLevel;
  title: string;
  detail: string;
  fix?: string;
  /** A panel screen that fixes it. */
  link?: string;
}
export interface Posture {
  checked_at: number;
  checks: PostureCheck[];
}

export interface RolloutRequest {
  upstream: string;
  /** Target addresses that are the canary; ones the upstream lacks are added. */
  canary: string[];
  /** 0 aborts (the canary leaves), 100 promotes (only the canary stays). */
  percent: number;
}

export type MigrateSource = 'nginx' | 'traefik' | 'caddy';

export interface MigrateRequest {
  source: MigrateSource;
  text: string;
  tenant?: string;
  /** Turns automatic certificates on, for the sites with HTTPS. */
  acme?: NewAcme;
}

export interface NotConverted {
  at: string;
  what: string;
  reason: string;
  /** The gateway's own default does the same job. */
  harmless: boolean;
}

export interface MigratePlan extends ConfigPlan {
  report: { routes: number; upstreams: number; not_converted: NotConverted[] };
}

export interface NodeState {
  name: string;
  address: string;
  /** `local`: loopback or a Unix socket on the panel's host; `remote`: mutual TLS. */
  kind: 'local' | 'remote';
  reachable: boolean;
  generation: number | null;
  revision: string | null;
  sequence: number | null;
  node_id: string | null;
  ready: boolean | null;
  in_sync: boolean;
  error: string | null;
  /** Remote nodes: when the management certificate expires (Unix seconds). */
  cert_not_after: number | null;
  warnings: string[];
  /** Static site releases the running version needs on this node (absent: none). */
  content?: NodeContent;
  /** Whether its rate limits and quotas count with the other gateways' (absent: the running version has none). */
  limits?: { shared: boolean; problem?: string };
}

/** Whether a node holds the site releases the running version serves. */
export interface NodeContent {
  needed: number;
  present: number;
  /** `site/release` of those the node lacks or holds with another digest. */
  missing: string[];
  /** A local node reading the panel's sites folder itself. */
  shared?: boolean;
  /** Why content cannot be sent (no content folder, or one at another path). */
  problem?: string;
}

export interface NodeInvite {
  name: string;
  address: string;
  expires_at: number;
  created_by: string;
}

export interface NodeStep {
  name: string;
  /** `held`: nothing was sent, because the running version has parts this build cannot serve. */
  outcome: 'applied' | 'in_sync' | 'failed' | 'not_tried' | 'waiting' | 'held';
  error: string | null;
  attempts?: number;
}
