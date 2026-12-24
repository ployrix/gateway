// The AI Gateway (ADR G0012, docs/CONFIGURATION.md §11c): the shapes of the panel API under
// /api/v1/ai-gateway, form state and checks that mirror the gateway's own rules
// (crates/config/src/ai_gateway.rs), money arithmetic on the decimal strings the API uses,
// and the figures the screens derive from usage, budgets and provider state. Pure, unit-tested.
import { ApiError, errorMessage } from './api';
import { failureOf, refusedValue, type ConfigProblem, type Failure } from './apigw';
import { isObject, str, type Item } from './gwconfig';
import { filePathProblem } from './idproviders';
import { idProblem } from './validation';

// ---- the document's section ----------------------------------------------------------------

export type ProviderKind = 'openai' | 'anthropic' | 'gemini' | 'ollama' | 'openai_compatible';
export const PROVIDER_KINDS: { id: ProviderKind; label: string }[] = [
  { id: 'openai', label: 'OpenAI' },
  { id: 'anthropic', label: 'Anthropic' },
  { id: 'gemini', label: 'Google Gemini' },
  { id: 'ollama', label: 'Ollama' },
  { id: 'openai_compatible', label: 'OpenAI-compatible' },
];
export const kindLabel = (k: string) => PROVIDER_KINDS.find((x) => x.id === k)?.label ?? k;
/** The API's address when the document gives none (`null`: required). */
export const DEFAULT_BASE_URL: Record<ProviderKind, string | null> = {
  openai: 'https://api.openai.com/v1',
  anthropic: 'https://api.anthropic.com/v1',
  gemini: 'https://generativelanguage.googleapis.com/v1beta',
  ollama: 'http://127.0.0.1:11434/v1',
  openai_compatible: null,
};
/** Kinds whose calls need an API key file. */
export const needsKey = (k: string) => k === 'openai' || k === 'anthropic' || k === 'gemini';
/** Kinds without an embeddings API the gateway speaks. */
export const hasEmbeddings = (k: string) => k !== 'anthropic';

export interface AiProvider {
  id: string;
  kind: ProviderKind;
  base_url?: string;
  api_key_file?: string;
  /** Instead of `api_key_file` for non-owners: a key file is set (its path is the owner's). */
  api_key_file_set?: boolean;
  ca_bundle?: string;
  allow_private_addresses?: boolean;
  connect_timeout_ms?: number;
  first_byte_timeout_ms?: number;
  idle_timeout_ms?: number;
  max_concurrency?: number;
}

export type Capability = 'chat' | 'embeddings' | 'tools' | 'vision' | 'streaming' | 'json';
export const CAPABILITIES: { id: Capability; label: string; hint: string }[] = [
  { id: 'chat', label: 'Chat', hint: 'POST /chat/completions' },
  { id: 'embeddings', label: 'Embeddings', hint: 'POST /embeddings' },
  { id: 'streaming', label: 'Streaming', hint: 'stream: true' },
  { id: 'tools', label: 'Tools', hint: 'tool calls' },
  { id: 'vision', label: 'Vision', hint: 'image parts' },
  { id: 'json', label: 'JSON mode', hint: 'response_format' },
];
const CHAT_ONLY: Capability[] = ['tools', 'vision', 'streaming', 'json'];

export interface ModelTarget {
  provider: string;
  model: string;
  weight?: number;
}
export interface AiModel {
  name: string;
  tenant?: string;
  capabilities: Capability[];
  targets: ModelTarget[];
  fallbacks?: string[];
  max_output_tokens?: number;
}
export interface PriceVersion {
  /** Unix seconds from which this version applies. */
  since: number;
  /** Per million tokens, in the section's currency. */
  input: string;
  output: string;
  cached_input?: string;
  note?: string;
}
export interface ModelPricing {
  provider: string;
  model: string;
  versions: PriceVersion[];
}
export type BudgetScope = 'consumer' | 'key' | 'tenant';
export const BUDGET_SCOPES: { id: BudgetScope; label: string }[] = [
  { id: 'consumer', label: 'Consumer' },
  { id: 'key', label: 'API key' },
  { id: 'tenant', label: 'Tenant' },
];
export interface AiBudget {
  id: string;
  scope: BudgetScope;
  subject: string;
  daily_spend?: string;
  monthly_spend?: string;
  daily_tokens?: number;
  monthly_tokens?: number;
}
export interface AiSection {
  providers?: AiProvider[];
  models?: AiModel[];
  pricing?: ModelPricing[];
  budgets?: AiBudget[];
  currency?: string;
  [k: string]: unknown;
}
/** `GET /ai-gateway`: the current version's section (null when the document has none). */
export interface AiConfig {
  version: number | null;
  ai_gateway: AiSection | null;
}

// ---- live state ----------------------------------------------------------------------------

export interface ProviderState {
  id: string;
  kind: string;
  base_url: string | null;
  has_api_key_file: boolean;
  healthy: boolean;
  consecutive_failures: number;
  in_flight: number;
  max_concurrency: number;
  last_ok_unix: number | null;
  last_error: { at_unix: number; error: string } | null;
}
export interface ProviderStates {
  providers: ProviderState[];
}
/** `POST /ai-gateway/providers/{id}/test`. */
export interface ProviderTest {
  id: string;
  ok: boolean;
  billable: boolean;
  latency_ms: number;
  method: string;
  models?: string[];
  error?: string;
}

export type UsageWindow = '24h' | '7d' | '30d' | 'total';
export const USAGE_WINDOWS: { id: UsageWindow; label: string; text: string }[] = [
  { id: '24h', label: '24 hours', text: 'last 24 hours' },
  { id: '7d', label: '7 days', text: 'last 7 days' },
  { id: '30d', label: '30 days', text: 'last 30 days' },
  { id: 'total', label: 'Total', text: 'since the gateway started counting' },
];
export type GroupBy = 'model' | 'provider' | 'upstream_model' | 'consumer' | 'key' | 'tenant';
export const GROUP_BY: { id: GroupBy; label: string }[] = [
  { id: 'model', label: 'Model' },
  { id: 'provider', label: 'Provider' },
  { id: 'upstream_model', label: 'Upstream model' },
  { id: 'consumer', label: 'Consumer' },
  { id: 'key', label: 'API key' },
  { id: 'tenant', label: 'Tenant' },
];
export const groupLabel = (g: string) => GROUP_BY.find((x) => x.id === g)?.label ?? g;

export interface UsageRow {
  requests: number;
  errors: number;
  prompt_tokens: number;
  completion_tokens: number;
  estimated_cost: string;
  /** Only in the `total` window (kept as totals only). */
  cached_tokens?: number;
  reasoning_tokens?: number;
  estimated_token_requests?: number;
  unpriced_requests?: number;
  avg_latency_ms?: number | null;
  avg_ttft_ms?: number | null;
  [group: string]: unknown;
}
export interface UsageReport {
  window: UsageWindow;
  group_by: GroupBy;
  currency: string;
  cost_note: string;
  rows: UsageRow[];
  total_rows: number;
  shown_estimated_cost: string;
  series: number;
  max_series: number;
}
export interface BudgetWindowUse {
  window: 'daily' | 'monthly';
  resets_at: number;
  spend_limit: string | null;
  spent: string;
  tokens_limit: number | null;
  tokens: number;
}
export interface BudgetUse {
  id: string;
  scope: BudgetScope;
  subject: string;
  windows: BudgetWindowUse[];
  reserved: string;
  reserved_tokens: number;
}
export interface BudgetReport {
  currency?: string;
  now_unix?: number;
  note?: string;
  budgets: BudgetUse[];
}

// ---- money ---------------------------------------------------------------------------------

/** Largest amount in the document (whole currency units). */
export const MAX_AMOUNT_UNITS = 1_000_000_000;
export const MAX_TOKENS_LIMIT = 1_000_000_000_000_000n;
export const MAX_OUTPUT_TOKENS = 10_000_000;
export const MAX_TARGETS = 8;
export const MAX_FALLBACKS = 4;
export const MAX_PRICE_VERSIONS = 32;
export const MAX_WEIGHT = 1_000;

/** Why an amount is refused (the gateway's `Money::parse`): a decimal with at most 6 decimals. */
export function moneyProblem(s: string, required = true): string | null {
  const v = s.trim();
  if (v === '') return required ? 'Required.' : null;
  if (v.length > 24 || !/^\d+(\.\d{1,6})?$/.test(v)) return 'An amount like 12.50, at most 6 decimals.';
  const int = BigInt(v.split('.')[0] ?? '0');
  if (int > BigInt(MAX_AMOUNT_UNITS)) return `At most ${MAX_AMOUNT_UNITS.toLocaleString('en-US')}.`;
  return null;
}

/** A decimal amount ("1.5", "0.000000123") as nano-units (10⁻⁹), exactly; 0 for anything else. */
export function nanos(s: string | null | undefined): bigint {
  const m = /^(\d+)(?:\.(\d{1,9})\d*)?$/.exec((s ?? '').trim());
  if (!m) return 0n;
  return BigInt(m[1] ?? '0') * 1_000_000_000n + BigInt((m[2] ?? '').padEnd(9, '0') || '0');
}

/** Nano-units as the gateway writes them: 9 decimals, trailing zeros trimmed to at least 2. */
export function formatNanos(n: bigint): string {
  const whole = n / 1_000_000_000n;
  let frac = (n % 1_000_000_000n).toString().padStart(9, '0');
  while (frac.length > 2 && frac.endsWith('0')) frac = frac.slice(0, -1);
  return `${whole}.${frac}`;
}

/** The sum of decimal amounts, exactly. */
export const sumMoney = (list: readonly (string | null | undefined)[]) => formatNanos(list.reduce((a, s) => a + nanos(s), 0n));

/** "USD 12.50" with grouped thousands; tiny amounts keep their digits ("USD 0.000123"). */
export function money(s: string | null | undefined, currency = ''): string {
  const v = formatNanos(nanos(s));
  const [int = '0', frac = '00'] = v.split('.');
  const grouped = BigInt(int).toLocaleString('en-US');
  return `${currency ? `${currency} ` : ''}${grouped}.${frac}`;
}

// ---- small helpers -------------------------------------------------------------------------

const wholeIn = (s: string, lo: number, hi: number) => /^\d+$/.test(s) && Number(s) >= lo && Number(s) <= hi;
const optNum = (s: string): number | undefined => (s.trim() === '' ? undefined : Number(s.trim()));
const numStr = (v: unknown) => (typeof v === 'number' ? String(v) : '');
export const count = (n: number | null | undefined) => (typeof n === 'number' ? n.toLocaleString('en-US') : '—');
/** 1234567 → "1.23M", for figures; exact counts stay in tables. */
export function compact(n: number): string {
  if (n < 10_000) return n.toLocaleString('en-US');
  for (const [d, u] of [[1e12, 'T'], [1e9, 'B'], [1e6, 'M'], [1e3, 'k']] as const) {
    if (n >= d) return `${(n / d).toFixed(n / d >= 100 ? 0 : n / d >= 10 ? 1 : 2)}${u}`;
  }
  return String(n);
}
export const percent = (part: number, whole: number) => (whole > 0 ? `${((part / whole) * 100).toFixed(part / whole < 0.1 && part > 0 ? 1 : 0)}%` : '—');

/** A model name (aliases and upstream names): 1-128 of letters, digits and `._:/@-+`. */
export const isModelName = (s: string) => s.length >= 1 && s.length <= 128 && /^[A-Za-z0-9._:/@+-]+$/.test(s);
const MODEL_NAME_TEXT = '1 to 128 of letters, digits and . _ : / @ - +';

export function sectionOf(c: AiConfig | null | undefined): AiSection {
  return c?.ai_gateway && isObject(c.ai_gateway) ? c.ai_gateway : {};
}
export const providersOf = (s: AiSection): AiProvider[] => (Array.isArray(s.providers) ? s.providers : []);
export const modelsOf = (s: AiSection): AiModel[] => (Array.isArray(s.models) ? s.models : []);
export const pricingOf = (s: AiSection): ModelPricing[] => (Array.isArray(s.pricing) ? s.pricing : []);
export const budgetsOf = (s: AiSection): AiBudget[] => (Array.isArray(s.budgets) ? s.budgets : []);
export const currencyOf = (s: AiSection) => (typeof s.currency === 'string' && s.currency ? s.currency : 'USD');

// ---- server answers ------------------------------------------------------------------------

/** How a change failed, with words for the AI Gateway (a 403 is not about consumers here). */
export function aiFailure(e: unknown): Failure {
  if (e instanceof ApiError && e.status === 403 && !refusedValue(e.message)) {
    return {
      kind: 'denied',
      message: /owner/i.test(e.message)
        ? `Only an owner can change AI providers: they name endpoints the gateway calls and key files it reads. ${e.message ? `The server said: ${e.message}.` : ''}`.trim()
        : `Your account cannot change the AI Gateway: that needs the configuration permission (owners, administrators and operators). ${e.message ? `The server said: ${e.message}.` : ''}`.trim(),
    };
  }
  if (e instanceof ApiError && e.status === 409 && !/changed since you opened it/.test(e.message)) return { kind: 'error', message: e.message };
  if (e instanceof ApiError && e.status === 404) return { kind: 'error', message: `${e.message || 'Not found'}. The list was reloaded.` };
  const f = failureOf(e);
  return f.kind === 'error' ? { kind: 'error', message: errorMessage(e) } : f;
}

/**
 * Field errors for one entry of a list from the gateway's problems:
 * `ai_gateway.models[2].targets[0].weight` → `targets.0.weight` for entry 2 of `models`.
 * A problem of the whole entry is keyed ''; problems elsewhere stay in `rest`.
 */
export function entryErrors(problems: readonly ConfigProblem[], list: 'providers' | 'models' | 'pricing' | 'budgets', index: number): { errors: Record<string, string>; rest: ConfigProblem[] } {
  const prefix = `ai_gateway.${list}[${index}]`;
  const errors: Record<string, string> = {};
  const rest: ConfigProblem[] = [];
  for (const p of problems) {
    // A refused value (`refusedValue`): one entry changes at a time, so it is this one.
    const refused = p.path.startsWith(`/ai_gateway/${list}/[`) ? /\]\/(.+)$/.exec(p.path)?.[1] : undefined;
    if (refused) errors[refused.replaceAll('/', '.')] ??= p.message;
    else if (p.path === prefix || p.path.startsWith(`${prefix}.`)) {
      const key = p.path.slice(prefix.length).replace(/^\./, '').replace(/\[(\d+)\]/g, '.$1');
      errors[key] ??= p.message;
    } else rest.push(p);
  }
  return { errors, rest };
}

export const problemsText = (ps: readonly ConfigProblem[]) => ps.map((p) => (p.path ? `${p.path}: ${p.message}` : p.message)).join('; ');

// ---- providers -----------------------------------------------------------------------------

export interface ProviderForm {
  id: string;
  kind: ProviderKind;
  base_url: string;
  api_key_file: string;
  ca_bundle: string;
  allow_private_addresses: boolean;
  connect_timeout_ms: string;
  first_byte_timeout_ms: string;
  idle_timeout_ms: string;
  max_concurrency: string;
}

export function providerToForm(p: AiProvider | null): ProviderForm {
  return {
    id: p?.id ?? '',
    kind: p?.kind ?? 'openai',
    base_url: p?.base_url ?? '',
    api_key_file: p?.api_key_file ?? '',
    ca_bundle: p?.ca_bundle ?? '',
    allow_private_addresses: p?.allow_private_addresses === true,
    connect_timeout_ms: numStr(p?.connect_timeout_ms),
    first_byte_timeout_ms: numStr(p?.first_byte_timeout_ms),
    idle_timeout_ms: numStr(p?.idle_timeout_ms),
    max_concurrency: numStr(p?.max_concurrency),
  };
}

export function formToProvider(f: ProviderForm): AiProvider {
  const p: AiProvider = { id: f.id.trim(), kind: f.kind };
  if (f.base_url.trim()) p.base_url = f.base_url.trim();
  if (f.api_key_file.trim()) p.api_key_file = f.api_key_file.trim();
  if (f.ca_bundle.trim()) p.ca_bundle = f.ca_bundle.trim();
  if (f.allow_private_addresses) p.allow_private_addresses = true;
  for (const k of ['connect_timeout_ms', 'first_byte_timeout_ms', 'idle_timeout_ms', 'max_concurrency'] as const) {
    const n = optNum(f[k]);
    if (n !== undefined) p[k] = n;
  }
  return p;
}

/** The gateway's `check_base_url`: https, or http only with private addresses; no credentials, query or fragment. */
export function baseUrlProblem(url: string, allowPrivate: boolean): string | null {
  if (url.length > 2048) return 'At most 2048 characters.';
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return 'Not a URL.';
  }
  if (u.protocol === 'http:') {
    if (!allowPrivate) return 'http:// only with "Allow private addresses" (local servers); use https://.';
  } else if (u.protocol !== 'https:') return 'Must start with https:// (or http:// for a local server).';
  if (u.username || u.password) return 'No user name or password in the URL.';
  if (url.includes('?')) return 'No query (?…).';
  if (url.includes('#')) return 'No fragment (#…).';
  return null;
}

const RANGES = {
  connect_timeout_ms: [100, 60_000],
  first_byte_timeout_ms: [1_000, 600_000],
  idle_timeout_ms: [1_000, 600_000],
  max_concurrency: [1, 10_000],
} as const;

export function validateProvider(f: ProviderForm, taken: readonly string[]): Record<string, string> {
  const e: Record<string, string> = {};
  const id = f.id.trim();
  const idp = idProblem(id) ?? (taken.includes(id) ? `Another provider already uses '${id}'.` : null);
  if (idp) e.id = idp;
  const url = f.base_url.trim();
  if (url) {
    const p = baseUrlProblem(url, f.allow_private_addresses);
    if (p) e.base_url = p;
  } else if (f.kind === 'openai_compatible') e.base_url = 'Required for OpenAI-compatible servers: the API root, e.g. https://llm.example.com/v1.';
  else if (f.kind === 'ollama' && !f.allow_private_addresses) e.base_url = `Ollama's default address ${DEFAULT_BASE_URL.ollama} is local: turn on "Allow private addresses", or give an https:// address.`;
  const key = f.api_key_file.trim();
  if (key) {
    const p = filePathProblem(key);
    if (p) e.api_key_file = p.replace('the secret', 'the API key');
  } else if (needsKey(f.kind)) e.api_key_file = `${kindLabel(f.kind)} needs an API key file: the path of a file holding the key.`;
  const ca = f.ca_bundle.trim();
  if (ca && (!ca.startsWith('/') || ca.length > 1024)) e.ca_bundle = 'An absolute path of at most 1024 bytes.';
  for (const [k, [lo, hi]] of Object.entries(RANGES)) {
    const v = f[k as keyof typeof RANGES].trim();
    if (v !== '' && !wholeIn(v, lo, hi)) e[k] = `A whole number from ${lo.toLocaleString('en-US')} to ${hi.toLocaleString('en-US')}.`;
  }
  return e;
}

/** What refers to a provider: models with a target on it and its price tables. */
export function providerUses(s: AiSection, id: string): { models: string[]; pricing: string[] } {
  return {
    models: modelsOf(s).filter((m) => m.targets.some((t) => t.provider === id)).map((m) => m.name),
    pricing: pricingOf(s).filter((p) => p.provider === id).map((p) => p.model),
  };
}

export type Tone = 'ok' | 'warn' | 'bad' | 'busy' | 'neutral';
/** A provider's health for a badge. */
export function providerHealth(s: ProviderState | undefined): { tone: Tone; text: string } {
  if (!s) return { tone: 'neutral', text: 'Not running' };
  if (!s.healthy) return { tone: 'bad', text: 'Unhealthy' };
  if (s.consecutive_failures > 0) return { tone: 'warn', text: `${s.consecutive_failures} failure${s.consecutive_failures === 1 ? '' : 's'}` };
  return { tone: 'ok', text: s.last_ok_unix ? 'Healthy' : 'No calls yet' };
}

/** What a connection test answered, in a sentence that always says whether it cost money. */
export function testSummary(t: ProviderTest): { tone: Tone; text: string; billing: string } {
  const billing = t.billable
    ? `Billable: this test (${t.method}) may be charged by the provider.`
    : `Not billable: the test only asks for the model list (${t.method}); no tokens are used.`;
  if (t.ok) {
    const n = t.models?.length ?? 0;
    return { tone: 'ok', text: `Reached in ${count(t.latency_ms)} ms; the provider lists ${n} model${n === 1 ? '' : 's'}.`, billing };
  }
  return { tone: 'bad', text: `Failed after ${count(t.latency_ms)} ms: ${t.error ?? 'no detail'}`, billing };
}

// ---- models --------------------------------------------------------------------------------

export interface TargetForm {
  provider: string;
  model: string;
  weight: string;
}
export interface ModelForm {
  name: string;
  tenant: string;
  capabilities: Capability[];
  targets: TargetForm[];
  /** Tried in this order. */
  fallbacks: string[];
  max_output_tokens: string;
}

export function modelToForm(m: AiModel | null): ModelForm {
  return {
    name: m?.name ?? '',
    tenant: m?.tenant ?? '',
    capabilities: m ? [...m.capabilities] : ['chat', 'streaming'],
    targets: m ? m.targets.map((t) => ({ provider: t.provider, model: t.model, weight: numStr(t.weight) })) : [{ provider: '', model: '', weight: '' }],
    fallbacks: [...(m?.fallbacks ?? [])],
    max_output_tokens: numStr(m?.max_output_tokens),
  };
}

export function formToModel(f: ModelForm): AiModel {
  const order = CAPABILITIES.map((c) => c.id);
  const m: AiModel = {
    name: f.name.trim(),
    capabilities: [...f.capabilities].sort((a, b) => order.indexOf(a) - order.indexOf(b)),
    targets: f.targets.map((t) => {
      const w = optNum(t.weight);
      return w === undefined ? { provider: t.provider.trim(), model: t.model.trim() } : { provider: t.provider.trim(), model: t.model.trim(), weight: w };
    }),
  };
  if (f.tenant.trim()) m.tenant = f.tenant.trim();
  if (f.fallbacks.length) m.fallbacks = [...f.fallbacks];
  const max = optNum(f.max_output_tokens);
  if (max !== undefined) m.max_output_tokens = max;
  return m;
}

/** Moves entry `i` of a list one place up (-1) or down (+1); unchanged at the ends. */
export function move<T>(list: readonly T[], i: number, by: -1 | 1): T[] {
  const j = i + by;
  if (i < 0 || j < 0 || i >= list.length || j >= list.length) return [...list];
  const out = [...list];
  [out[i], out[j]] = [out[j] as T, out[i] as T];
  return out;
}

/** Errors keyed like the server's (`name`, `targets.0.provider`, `fallbacks.1`, ...). */
export function validateModel(f: ModelForm, s: AiSection, original: string | null): Record<string, string> {
  const e: Record<string, string> = {};
  const name = f.name.trim();
  const models = modelsOf(s);
  if (!isModelName(name)) e.name = name ? `${MODEL_NAME_TEXT}.` : 'Required: the name clients send as model.';
  else if (name !== original && models.some((m) => m.name === name)) e.name = `Another model is already called '${name}'.`;
  const tenant = f.tenant.trim();
  if (tenant) {
    const p = idProblem(tenant);
    if (p) e.tenant = p;
  }
  const caps = f.capabilities;
  if (caps.length === 0) e.capabilities = 'Choose at least one capability.';
  else if (!caps.includes('chat') && caps.some((c) => CHAT_ONLY.includes(c))) e.capabilities = 'Streaming, tools, vision and JSON mode need Chat.';
  const max = f.max_output_tokens.trim();
  if (max !== '' && !wholeIn(max, 1, MAX_OUTPUT_TOKENS)) e.max_output_tokens = `A whole number from 1 to ${MAX_OUTPUT_TOKENS.toLocaleString('en-US')}.`;
  if (f.targets.length === 0 || f.targets.length > MAX_TARGETS) e.targets = `Needs 1 to ${MAX_TARGETS} targets.`;
  const providers = providersOf(s);
  f.targets.forEach((t, j) => {
    const p = providers.find((x) => x.id === t.provider.trim());
    if (!t.provider.trim()) e[`targets.${j}.provider`] = 'Choose a provider.';
    else if (!p) e[`targets.${j}.provider`] = `There is no provider '${t.provider.trim()}'.`;
    else if (caps.includes('embeddings') && !hasEmbeddings(p.kind)) e[`targets.${j}.provider`] = `${kindLabel(p.kind)} has no embeddings API; remove Embeddings or this target.`;
    if (!isModelName(t.model.trim())) e[`targets.${j}.model`] = t.model.trim() ? `${MODEL_NAME_TEXT}.` : "Required: the provider's name for the model.";
    if (t.weight.trim() !== '' && !wholeIn(t.weight.trim(), 1, MAX_WEIGHT)) e[`targets.${j}.weight`] = `1 to ${MAX_WEIGHT}.`;
  });
  if (f.fallbacks.length > MAX_FALLBACKS) e.fallbacks = `At most ${MAX_FALLBACKS} fallbacks.`;
  const seen = new Set<string>();
  f.fallbacks.forEach((fb, j) => {
    const fm = models.find((m) => m.name === fb);
    if (fb === name) e[`fallbacks.${j}`] = 'A model cannot be its own fallback.';
    else if (seen.has(fb)) e[`fallbacks.${j}`] = `'${fb}' is listed twice.`;
    else if (!fm) e[`fallbacks.${j}`] = `There is no model '${fb}'.`;
    else if (fm.tenant && fm.tenant !== (tenant || undefined)) e[`fallbacks.${j}`] = `Model '${fb}' belongs to tenant ${fm.tenant}.`;
    seen.add(fb);
  });
  return e;
}

/** Models a model may fall back to: others of its tenant or of every tenant. */
export function fallbackChoices(s: AiSection, name: string, tenant: string): string[] {
  return modelsOf(s)
    .filter((m) => m.name !== name && (!m.tenant || m.tenant === (tenant.trim() || undefined)))
    .map((m) => m.name);
}

/** Models and routes that use a model: other models' fallbacks and routes' `models`. */
export function modelUses(s: AiSection, routes: readonly Item[], name: string): { models: string[]; routes: string[] } {
  return {
    models: modelsOf(s).filter((m) => m.fallbacks?.includes(name)).map((m) => m.name),
    routes: routes.filter((r) => isObject(r.action) && str(r.action, 'type') === 'ai' && Array.isArray(r.action.models) && r.action.models.includes(name)).map((r) => str(r, 'id')),
  };
}

/** Upstream model names known for a provider (targets and prices), for suggestions. */
export function upstreamModels(s: AiSection, provider: string): string[] {
  const out = new Set<string>();
  for (const m of modelsOf(s)) for (const t of m.targets) if (t.provider === provider) out.add(t.model);
  for (const p of pricingOf(s)) if (p.provider === provider) out.add(p.model);
  return [...out].sort();
}

/** Share of traffic per target from the weights (default 1). */
export function weightShares(targets: readonly ModelTarget[]): number[] {
  const ws = targets.map((t) => t.weight ?? 1);
  const sum = ws.reduce((a, b) => a + b, 0);
  return ws.map((w) => (sum > 0 ? w / sum : 0));
}

// ---- pricing -------------------------------------------------------------------------------

export type SinceMode = 'now' | 'start' | 'at';
export interface PriceForm {
  since_mode: SinceMode;
  /** `YYYY-MM-DDTHH:MM`, read as UTC. */
  since_at: string;
  input: string;
  output: string;
  cached_input: string;
  note: string;
}
export const emptyPriceForm = (mode: SinceMode = 'now'): PriceForm => ({ since_mode: mode, since_at: '', input: '', output: '', cached_input: '', note: '' });

/** `YYYY-MM-DDTHH:MM` (UTC) → Unix seconds, or null. */
export function parseUtc(s: string): number | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})$/.exec(s.trim());
  if (!m) return null;
  const t = Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]));
  return Number.isFinite(t) && t >= 0 ? Math.floor(t / 1000) : null;
}
/** Unix seconds → `2026-12-13 09:30 UTC` ("from the start" for 0). */
export function utcText(unix: number): string {
  if (unix === 0) return 'From the start';
  const d = new Date(unix * 1000).toISOString();
  return `${d.slice(0, 10)} ${d.slice(11, 16)} UTC`;
}

export function priceSince(f: PriceForm, now: number): number | null {
  if (f.since_mode === 'start') return 0;
  if (f.since_mode === 'now') return now;
  return parseUtc(f.since_at);
}

export function validatePrice(f: PriceForm, existing: readonly PriceVersion[], now: number): Record<string, string> {
  const e: Record<string, string> = {};
  const since = priceSince(f, now);
  if (since === null) e.since = 'A date and time (UTC).';
  else if (existing.some((v) => v.since === since)) e.since = 'Another version starts at this time.';
  if (existing.length >= MAX_PRICE_VERSIONS) e.since = `At most ${MAX_PRICE_VERSIONS} versions; delete an old one first.`;
  for (const k of ['input', 'output'] as const) {
    const p = moneyProblem(f[k]);
    if (p) e[k] = p;
  }
  const c = moneyProblem(f.cached_input, false);
  if (c) e.cached_input = c;
  if ([...f.note].length > 256 || [...f.note].some((ch) => ch.charCodeAt(0) < 32 || ch.charCodeAt(0) === 127)) e.note = 'At most 256 characters on one line.';
  return e;
}

export function formToPrice(f: PriceForm, now: number): PriceVersion {
  const v: PriceVersion = { since: priceSince(f, now) ?? now, input: f.input.trim(), output: f.output.trim() };
  if (f.cached_input.trim()) v.cached_input = f.cached_input.trim();
  if (f.note.trim()) v.note = f.note.trim();
  return v;
}

/** Newest first. */
export const versionsByTime = (vs: readonly PriceVersion[]) => [...vs].sort((a, b) => b.since - a.since);
/** The version that prices a call at `now`: the newest not after it. */
export function inForce(vs: readonly PriceVersion[], now: number): PriceVersion | null {
  return versionsByTime(vs).find((v) => v.since <= now) ?? null;
}

export function validatePricingKey(provider: string, model: string, s: AiSection): Record<string, string> {
  const e: Record<string, string> = {};
  if (!provider) e.provider = 'Choose a provider.';
  else if (!providersOf(s).some((p) => p.id === provider)) e.provider = `There is no provider '${provider}'.`;
  if (!isModelName(model.trim())) e.model = model.trim() ? `${MODEL_NAME_TEXT}.` : "Required: the provider's name for the model.";
  else if (pricingOf(s).some((p) => p.provider === provider && p.model === model.trim())) e.model = `'${model.trim()}' of '${provider}' already has prices; add a version to it instead.`;
  return e;
}

/** Upstream models some model routes to without a price: a spend budget refuses those calls. */
export function unpricedTargets(s: AiSection): { provider: string; model: string }[] {
  const priced = new Set(pricingOf(s).map((p) => `${p.provider}\u0000${p.model}`));
  const out = new Map<string, { provider: string; model: string }>();
  for (const m of modelsOf(s)) for (const t of m.targets) if (!priced.has(`${t.provider}\u0000${t.model}`)) out.set(`${t.provider}\u0000${t.model}`, { provider: t.provider, model: t.model });
  return [...out.values()];
}

// ---- budgets -------------------------------------------------------------------------------

export interface BudgetForm {
  id: string;
  scope: BudgetScope;
  subject: string;
  daily_spend: string;
  monthly_spend: string;
  daily_tokens: string;
  monthly_tokens: string;
}

export function budgetToForm(b: AiBudget | null, preset?: { scope: BudgetScope; subject: string }): BudgetForm {
  return {
    id: b?.id ?? (preset ? `${preset.subject}-ai`.slice(0, 128) : ''),
    scope: b?.scope ?? preset?.scope ?? 'consumer',
    subject: b?.subject ?? preset?.subject ?? '',
    daily_spend: b?.daily_spend ?? '',
    monthly_spend: b?.monthly_spend ?? '',
    daily_tokens: numStr(b?.daily_tokens),
    monthly_tokens: numStr(b?.monthly_tokens),
  };
}

export function formToBudget(f: BudgetForm): AiBudget {
  const b: AiBudget = { id: f.id.trim(), scope: f.scope, subject: f.subject.trim() };
  if (f.daily_spend.trim()) b.daily_spend = f.daily_spend.trim();
  if (f.monthly_spend.trim()) b.monthly_spend = f.monthly_spend.trim();
  if (f.daily_tokens.trim()) b.daily_tokens = Number(f.daily_tokens.trim());
  if (f.monthly_tokens.trim()) b.monthly_tokens = Number(f.monthly_tokens.trim());
  return b;
}

/** Consumers and their keys in the document (`api_gateway.consumers`), for budget subjects. */
export function subjectsOf(doc: unknown): { consumers: { id: string; name: string; tenant: string }[]; keys: { id: string; consumer: string; label: string }[] } {
  const g = isObject(doc) && isObject(doc.api_gateway) ? doc.api_gateway : null;
  const list = g && Array.isArray(g.consumers) ? g.consumers.filter(isObject) : [];
  return {
    consumers: list.map((c) => ({ id: str(c, 'id'), name: str(c, 'name'), tenant: str(c, 'tenant') })),
    keys: list.flatMap((c) => (Array.isArray(c.api_keys) ? c.api_keys.filter(isObject) : []).map((k) => ({ id: str(k, 'id'), consumer: str(c, 'id'), label: str(k, 'label') }))),
  };
}

export function validateBudget(f: BudgetForm, s: AiSection, subjects: ReturnType<typeof subjectsOf>, original: string | null): Record<string, string> {
  const e: Record<string, string> = {};
  const id = f.id.trim();
  const others = budgetsOf(s).filter((b) => b.id !== original);
  const idp = idProblem(id) ?? (others.some((b) => b.id === id) ? `Another budget already uses '${id}'.` : null);
  if (idp) e.id = idp;
  const subject = f.subject.trim();
  if (!subject) e.subject = f.scope === 'tenant' ? 'Required: the tenant.' : `Choose a ${f.scope === 'key' ? 'key' : 'consumer'}.`;
  else if (f.scope === 'consumer' && !subjects.consumers.some((c) => c.id === subject)) e.subject = `There is no consumer '${subject}'.`;
  else if (f.scope === 'key' && !subjects.keys.some((k) => k.id === subject)) e.subject = `There is no API key with id '${subject}'.`;
  else if (f.scope === 'tenant' && idProblem(subject)) e.subject = 'Not a tenant id.';
  else if (others.some((b) => b.scope === f.scope && b.subject === subject)) e.subject = `This ${f.scope} already has a budget (${others.find((b) => b.scope === f.scope && b.subject === subject)?.id}); edit that one.`;
  for (const k of ['daily_spend', 'monthly_spend'] as const) {
    const p = moneyProblem(f[k], false);
    if (p) e[k] = p;
  }
  for (const k of ['daily_tokens', 'monthly_tokens'] as const) {
    const v = f[k].trim();
    if (v !== '' && (!/^\d{1,19}$/.test(v) || BigInt(v) < 1n || BigInt(v) > MAX_TOKENS_LIMIT)) e[k] = 'A whole number from 1 to 10^18.';
  }
  if (!f.daily_spend.trim() && !f.monthly_spend.trim() && !f.daily_tokens.trim() && !f.monthly_tokens.trim()) e.limits = 'Set at least one limit.';
  return e;
}

export type MeterTone = 'ok' | 'warn' | 'bad';
export interface BudgetMeter {
  key: string;
  label: string;
  used: string;
  limit: string;
  ratio: number;
  tone: MeterTone;
  resets: string;
  /** Spoken by screen readers. */
  text: string;
}

function resetsIn(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `in ${s} s`;
  if (s < 3_600) return `in ${Math.round(s / 60)} min`;
  if (s < 86_400) return `in ${Math.round(s / 3_600)} h`;
  const d = Math.round(s / 86_400);
  return `in ${d} day${d === 1 ? '' : 's'}`;
}

const toneOf = (ratio: number): MeterTone => (ratio >= 1 ? 'bad' : ratio >= 0.8 ? 'warn' : 'ok');

/** One meter per limit a budget has: spend and tokens, daily and monthly. */
export function budgetMeters(b: BudgetUse, currency: string, now: number): BudgetMeter[] {
  const out: BudgetMeter[] = [];
  for (const w of b.windows) {
    const name = w.window === 'daily' ? 'Day' : 'Month';
    const resets = resetsIn(w.resets_at - now);
    if (w.spend_limit !== null) {
      const lim = nanos(w.spend_limit);
      const used = nanos(w.spent);
      const ratio = lim > 0n ? Math.min(1, Number((used * 10_000n) / lim) / 10_000) : 0;
      out.push({ key: `${w.window}-spend`, label: `${name}, spend`, used: money(w.spent), limit: money(w.spend_limit, currency), ratio, tone: toneOf(ratio), resets, text: `${money(w.spent, currency)} of ${money(w.spend_limit, currency)} spent (estimate)` });
    }
    if (w.tokens_limit !== null) {
      const ratio = w.tokens_limit > 0 ? Math.min(1, w.tokens / w.tokens_limit) : 0;
      out.push({ key: `${w.window}-tokens`, label: `${name}, tokens`, used: count(w.tokens), limit: count(w.tokens_limit), ratio, tone: toneOf(ratio), resets, text: `${count(w.tokens)} of ${count(w.tokens_limit)} tokens used` });
    }
  }
  return out;
}

/** "USD 5.00/day · 2,000,000 tokens/month" for lists. */
export function budgetSummary(b: AiBudget, currency: string): string {
  const parts: string[] = [];
  if (b.daily_spend) parts.push(`${money(b.daily_spend, currency)}/day`);
  if (b.monthly_spend) parts.push(`${money(b.monthly_spend, currency)}/month`);
  if (b.daily_tokens) parts.push(`${count(b.daily_tokens)} tokens/day`);
  if (b.monthly_tokens) parts.push(`${count(b.monthly_tokens)} tokens/month`);
  return parts.join(' · ');
}

// ---- usage ---------------------------------------------------------------------------------

export interface UsageFilter {
  window: UsageWindow;
  group_by: GroupBy;
  tenant: string;
  consumer: string;
}
export const DEFAULT_FILTER: UsageFilter = { window: '24h', group_by: 'model', tenant: '', consumer: '' };

export function filterFromQuery(q: URLSearchParams): UsageFilter {
  const w = q.get('window');
  const g = q.get('group_by');
  return {
    window: USAGE_WINDOWS.some((x) => x.id === w) ? (w as UsageWindow) : DEFAULT_FILTER.window,
    group_by: GROUP_BY.some((x) => x.id === g) ? (g as GroupBy) : DEFAULT_FILTER.group_by,
    tenant: (q.get('tenant') ?? '').slice(0, 256),
    consumer: (q.get('consumer') ?? '').slice(0, 256),
  };
}
/** The address part (`?window=7d&group_by=consumer`); defaults are left out. */
export function filterToQuery(f: UsageFilter): string {
  const q = new URLSearchParams();
  if (f.window !== DEFAULT_FILTER.window) q.set('window', f.window);
  if (f.group_by !== DEFAULT_FILTER.group_by) q.set('group_by', f.group_by);
  if (f.tenant) q.set('tenant', f.tenant);
  if (f.consumer) q.set('consumer', f.consumer);
  return q.size ? `?${q}` : '';
}
/** The API query for `GET /ai-gateway/usage`. */
export function usageQuery(f: Pick<UsageFilter, 'window' | 'group_by'> & Partial<UsageFilter>, limit = 100): string {
  const q = new URLSearchParams({ window: f.window, group_by: f.group_by, limit: String(limit) });
  if (f.tenant) q.set('tenant', f.tenant);
  if (f.consumer) q.set('consumer', f.consumer);
  return q.toString();
}

/** A row's group value (`model`, `consumer`, ...). */
export const rowName = (r: UsageRow, g: GroupBy): string => (typeof r[g] === 'string' ? (r[g] as string) : '');
/** How a group value reads: `_other` is the overflow series, `-` an unauthenticated or keyless call. */
export function nameLabel(name: string): string {
  if (name === '_other') return 'Other (over the series limit)';
  if (name === '-' || name === '') return 'None';
  return name;
}

export interface UsageTotals {
  requests: number;
  errors: number;
  prompt: number;
  completion: number;
  cost: string;
  /** Only known from the `total` window. */
  cached: number | null;
  reasoning: number | null;
  estimated: number | null;
  unpriced: number | null;
}

export function totals(rows: readonly UsageRow[]): UsageTotals {
  const has = (k: keyof UsageRow) => rows.length > 0 && rows.every((r) => typeof r[k] === 'number');
  const sum = (k: keyof UsageRow) => rows.reduce((n, r) => n + (typeof r[k] === 'number' ? (r[k] as number) : 0), 0);
  return {
    requests: sum('requests'),
    errors: sum('errors'),
    prompt: sum('prompt_tokens'),
    completion: sum('completion_tokens'),
    cost: sumMoney(rows.map((r) => r.estimated_cost)),
    cached: has('cached_tokens') ? sum('cached_tokens') : null,
    reasoning: has('reasoning_tokens') ? sum('reasoning_tokens') : null,
    estimated: has('estimated_token_requests') ? sum('estimated_token_requests') : null,
    unpriced: has('unpriced_requests') ? sum('unpriced_requests') : null,
  };
}

export interface Bar {
  key: string;
  label: string;
  value: number;
  /** 0..1 of the largest. */
  ratio: number;
  display: string;
}

/**
 * The bars of the cost chart: estimated cost per row, largest first; when nothing has a
 * cost (no prices yet), tokens instead, so the chart still says where the traffic went.
 */
export function costBars(report: Pick<UsageReport, 'rows' | 'group_by' | 'currency'>, n = 10): { metric: 'cost' | 'tokens'; bars: Bar[] } {
  const anyCost = report.rows.some((r) => nanos(r.estimated_cost) > 0n);
  const metric = anyCost ? 'cost' : 'tokens';
  const value = (r: UsageRow) => (anyCost ? Number(nanos(r.estimated_cost)) / 1e9 : r.prompt_tokens + r.completion_tokens);
  const rows = [...report.rows].sort((a, b) => value(b) - value(a)).slice(0, n);
  const max = Math.max(0, ...rows.map(value));
  return {
    metric,
    bars: rows.map((r) => {
      const name = rowName(r, report.group_by);
      return { key: name, label: nameLabel(name), value: value(r), ratio: max > 0 ? value(r) / max : 0, display: anyCost ? money(r.estimated_cost, report.currency) : `${count(r.prompt_tokens + r.completion_tokens)} tokens` };
    }),
  };
}

/** A notice when the report shows only part of the rows or the series overflowed. */
export function usageNotice(r: UsageReport): string {
  const parts: string[] = [];
  if (r.total_rows > r.rows.length) parts.push(`Showing the ${count(r.rows.length)} most expensive of ${count(r.total_rows)} rows; the totals above count only these.`);
  if (r.series >= r.max_series) parts.push(`The gateway keeps at most ${count(r.max_series)} usage series; newer combinations are counted under "Other". Raise ai_gateway.limits.max_series to separate them.`);
  return parts.join(' ');
}

/** Providers by state for the overview: configured, running and healthy. */
export function providerCounts(s: AiSection, states: ProviderStates | null): { configured: number; healthy: number; unhealthy: number; inFlight: number } {
  const list = states?.providers ?? [];
  return {
    configured: providersOf(s).length,
    healthy: list.filter((p) => p.healthy).length,
    unhealthy: list.filter((p) => !p.healthy).length,
    inFlight: list.reduce((n, p) => n + p.in_flight, 0),
  };
}

// ---- routes --------------------------------------------------------------------------------

/** Model names a route of `tenant` may serve (models of its tenant or of every tenant). */
export function routeModelChoices(s: AiSection, tenant: string): string[] {
  return modelsOf(s)
    .filter((m) => !m.tenant || m.tenant === tenant.trim())
    .map((m) => m.name);
}

/** Problems of an `ai` route the panel can see before asking the gateway. */
export function aiRouteErrors(p: { models: readonly string[]; tenant: string; authKind: string; cache: boolean; compress: boolean; section: AiSection | null }): Record<string, string> {
  const e: Record<string, string> = {};
  if (!p.section) e.action = 'The AI action needs the top-level ai_gateway section: add a provider and a model under AI Gateway first.';
  if (p.authKind === 'none') e.auth = 'AI routes need API key, JWT, token introspection, browser-login or LDAP authentication: an open endpoint would spend your money for anyone.';
  if (p.cache) e.cache = 'AI answers are never cached. Turn caching off for this route.';
  if (p.compress) e.compress = 'Compression would hold back streamed answers; it is not allowed on AI routes.';
  const ms = p.section ? modelsOf(p.section) : [];
  p.models.forEach((name, j) => {
    const m = ms.find((x) => x.name === name);
    if (!m) e[`models.${j}`] = `There is no model '${name}'.`;
    else if (m.tenant && m.tenant !== p.tenant.trim()) e[`models.${j}`] = `Model '${name}' belongs to tenant ${m.tenant}.`;
  });
  if (p.models.length > 256) e.models = 'At most 256 models.';
  return e;
}

/** The gateway's verdict on an `ai` route (`routes[i]…`) mapped to the editor's fields. */
export function aiRouteServerErrors(problems: readonly ConfigProblem[], index: number): Record<string, string> {
  const e: Record<string, string> = {};
  const p = `routes[${index}]`;
  for (const x of problems) {
    let k: string | null = null;
    if (x.path === `${p}.action`) k = 'action';
    else if (x.path.startsWith(`${p}.action.models`)) k = x.path.slice(`${p}.action.`.length).replace(/\[(\d+)\]/g, '.$1');
    else if (x.path === `${p}.middlewares` && /AI routes/.test(x.message)) k = 'auth';
    else if (x.path === `${p}.middlewares.cache` && /AI/.test(x.message)) k = 'cache';
    else if (x.path === `${p}.middlewares.compress`) k = 'compress';
    if (k) e[k] ??= x.message;
  }
  return e;
}
