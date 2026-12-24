import { describe, expect, it, vi } from 'vitest';
import { ApiError, modelPath } from './api';
import {
  aiFailure, aiRouteErrors, aiRouteServerErrors, baseUrlProblem, budgetMeters, budgetSummary, budgetToForm, compact, costBars, entryErrors, fallbackChoices, filterFromQuery, filterToQuery,
  formatNanos, formToBudget, formToModel, formToPrice, formToProvider, inForce, isModelName, modelToForm, modelUses, money, moneyProblem, move, nameLabel, nanos, parseUtc, priceSince,
  providerHealth, providerToForm, providerUses, routeModelChoices, subjectsOf, sumMoney, testSummary, totals, unpricedTargets, usageNotice, usageQuery, utcText, validateBudget,
  validateModel, validatePrice, validatePricingKey, validateProvider, weightShares, emptyPriceForm,
  type AiSection, type BudgetUse, type ProviderState, type UsageReport, type UsageRow,
} from './aigw';
import { AiStore, type AiDeps } from './aigw.svelte';
import { describeAction, formToRoute, routeToForm } from './forms';
import { configProblems } from './apigw';
import { hiddenSections, type ModuleReport } from './modules';
import { navActive, navGroups, navVisible } from './nav';

const NOW = 1_800_000_000;

const section = (): AiSection => ({
  providers: [
    { id: 'oai', kind: 'openai', api_key_file: '/srv/ployrix-gateway/secrets/openai.key' },
    { id: 'claude', kind: 'anthropic', api_key_file: '/srv/ployrix-gateway/secrets/anthropic.key' },
    { id: 'local', kind: 'ollama', allow_private_addresses: true },
  ],
  models: [
    { name: 'smart', capabilities: ['chat', 'streaming'], targets: [{ provider: 'oai', model: 'gpt-4o', weight: 3 }, { provider: 'claude', model: 'claude-sonnet-4-5' }], fallbacks: ['cheap'] },
    { name: 'cheap', capabilities: ['chat'], targets: [{ provider: 'local', model: 'llama3.1:8b' }] },
    { name: 'acme-only', tenant: 'acme', capabilities: ['chat'], targets: [{ provider: 'oai', model: 'gpt-4o-mini' }] },
  ],
  pricing: [{ provider: 'oai', model: 'gpt-4o', versions: [{ since: 0, input: '2.50', output: '10.00', cached_input: '1.25' }, { since: NOW + 100, input: '2.00', output: '8.00' }] }],
  budgets: [{ id: 'team-a', scope: 'consumer', subject: 'team-a', monthly_spend: '100' }],
});

describe('money', () => {
  it('accepts what the gateway parses and refuses the rest', () => {
    for (const ok of ['0', '12.5', '0.000150', '1000000000']) expect(moneyProblem(ok)).toBeNull();
    for (const bad of ['', '1.', '.5', '-1', '1.1234567', '1e3', '12,50']) expect(moneyProblem(bad)).not.toBeNull();
    expect(moneyProblem('1000000001')).toMatch(/At most/);
    expect(moneyProblem('', false)).toBeNull();
  });
  it('adds decimal strings exactly and formats like the gateway', () => {
    expect(nanos('1.5')).toBe(1_500_000_000n);
    expect(nanos('0.000000123')).toBe(123n);
    expect(nanos('junk')).toBe(0n);
    expect(formatNanos(1_500_000_000n)).toBe('1.50');
    expect(formatNanos(123n)).toBe('0.000000123');
    expect(sumMoney(['0.1', '0.2', null])).toBe('0.30');
    expect(money('1234567.5', 'USD')).toBe('USD 1,234,567.50');
    expect(money('0.000123')).toBe('0.000123');
  });
  it('shortens large counts for figures', () => {
    expect(compact(9_999)).toBe('9,999');
    expect(compact(1_234_567)).toBe('1.23M');
    expect(compact(25_000)).toBe('25.0k');
  });
});

describe('providers', () => {
  it('round-trips a provider through the form, dropping empty fields', () => {
    const p = { id: 'x', kind: 'openai_compatible' as const, base_url: 'https://llm.example.com/v1', max_concurrency: 8 };
    expect(formToProvider(providerToForm(p))).toEqual(p);
  });
  it('mirrors the gateway rules for URLs, keys and ranges', () => {
    const f = (o: Partial<ReturnType<typeof providerToForm>>) => ({ ...providerToForm(null), id: 'p', api_key_file: '/srv/k', ...o });
    expect(validateProvider(f({}), [])).toEqual({});
    expect(validateProvider(f({ id: 'oai' }), ['oai']).id).toMatch(/already/);
    expect(validateProvider(f({ api_key_file: '' }), []).api_key_file).toMatch(/needs an API key file/);
    expect(validateProvider(f({ api_key_file: '/etc/key' }), []).api_key_file).toMatch(/refused/);
    expect(validateProvider(f({ kind: 'openai_compatible', api_key_file: '' }), []).base_url).toMatch(/Required/);
    expect(validateProvider(f({ kind: 'ollama', api_key_file: '' }), []).base_url).toMatch(/Allow private addresses/);
    expect(validateProvider(f({ kind: 'ollama', api_key_file: '', allow_private_addresses: true }), [])).toEqual({});
    expect(validateProvider(f({ connect_timeout_ms: '50' }), []).connect_timeout_ms).toMatch(/100 to 60,000/);
    expect(baseUrlProblem('http://10.0.0.5:8000/v1', false)).toMatch(/http:\/\/ only/);
    expect(baseUrlProblem('http://10.0.0.5:8000/v1', true)).toBeNull();
    expect(baseUrlProblem('https://u:p@x.com/v1', false)).toMatch(/user name/);
    expect(baseUrlProblem('https://x.com/v1?a=1', false)).toMatch(/query/);
    expect(baseUrlProblem('ftp://x.com', true)).toMatch(/https/);
  });
  it('tells what uses a provider', () => {
    expect(providerUses(section(), 'oai')).toEqual({ models: ['smart', 'acme-only'], pricing: ['gpt-4o'] });
    expect(providerUses(section(), 'local')).toEqual({ models: ['cheap'], pricing: [] });
  });
  it('reads health and connection tests, always saying whether a test is billable', () => {
    const st = (o: Partial<ProviderState>): ProviderState => ({ id: 'p', kind: 'openai', base_url: null, has_api_key_file: true, healthy: true, consecutive_failures: 0, in_flight: 0, max_concurrency: 64, last_ok_unix: NOW, last_error: null, ...o });
    expect(providerHealth(undefined).text).toBe('Not running');
    expect(providerHealth(st({})).tone).toBe('ok');
    expect(providerHealth(st({ consecutive_failures: 2 })).tone).toBe('warn');
    expect(providerHealth(st({ healthy: false })).tone).toBe('bad');
    const ok = testSummary({ id: 'p', ok: true, billable: false, latency_ms: 12, method: 'GET /models', models: ['a', 'b'] });
    expect(ok.text).toMatch(/2 models/);
    expect(ok.billing).toMatch(/^Not billable/);
    const bad = testSummary({ id: 'p', ok: false, billable: true, latency_ms: 5, method: 'GET /models', error: 'connection refused' });
    expect(bad.tone).toBe('bad');
    expect(bad.billing).toMatch(/^Billable/);
  });
});

describe('models', () => {
  it('round-trips a model and orders capabilities', () => {
    const m = section().models?.[0];
    if (!m) throw new Error('fixture');
    const out = formToModel({ ...modelToForm(m), capabilities: ['streaming', 'chat'] });
    expect(out).toEqual(m);
  });
  it('mirrors the gateway rules', () => {
    const s = section();
    const f = (o: Partial<ReturnType<typeof modelToForm>>) => ({ ...modelToForm(null), name: 'new', targets: [{ provider: 'oai', model: 'gpt-4o', weight: '' }], ...o });
    expect(validateModel(f({}), s, null)).toEqual({});
    expect(validateModel(f({ name: 'smart' }), s, null).name).toMatch(/already/);
    expect(validateModel(f({ name: 'smart' }), s, 'smart').name).toBeUndefined();
    expect(validateModel(f({ name: 'bad name' }), s, null).name).toMatch(/1 to 128/);
    expect(validateModel(f({ capabilities: [] }), s, null).capabilities).toMatch(/at least one/);
    expect(validateModel(f({ capabilities: ['embeddings', 'tools'] }), s, null).capabilities).toMatch(/need Chat/);
    expect(validateModel(f({ capabilities: ['embeddings'], targets: [{ provider: 'claude', model: 'x', weight: '' }] }), s, null)['targets.0.provider']).toMatch(/no embeddings/);
    expect(validateModel(f({ targets: [{ provider: 'nope', model: 'x', weight: '1001' }] }), s, null)).toMatchObject({ 'targets.0.provider': expect.stringMatching(/no provider/), 'targets.0.weight': '1 to 1000.' });
    expect(validateModel(f({ targets: [] }), s, null).targets).toMatch(/1 to 8/);
    expect(validateModel(f({ fallbacks: ['new', 'cheap', 'cheap', 'ghost', 'acme-only'] }), s, null)).toMatchObject({
      fallbacks: 'At most 4 fallbacks.', 'fallbacks.0': expect.stringMatching(/own fallback/), 'fallbacks.2': expect.stringMatching(/twice/), 'fallbacks.3': expect.stringMatching(/no model/), 'fallbacks.4': expect.stringMatching(/tenant acme/),
    });
    expect(validateModel(f({ max_output_tokens: '0' }), s, null).max_output_tokens).toMatch(/1 to 10,000,000/);
  });
  it('offers fallbacks of the same tenant and orders them', () => {
    expect(fallbackChoices(section(), 'smart', '')).toEqual(['cheap']);
    expect(fallbackChoices(section(), 'x', 'acme')).toEqual(['smart', 'cheap', 'acme-only']);
    expect(move(['a', 'b', 'c'], 2, -1)).toEqual(['a', 'c', 'b']);
    expect(move(['a', 'b'], 0, -1)).toEqual(['a', 'b']);
    expect(weightShares([{ provider: 'a', model: 'x', weight: 3 }, { provider: 'b', model: 'y' }])).toEqual([0.75, 0.25]);
  });
  it('finds models and routes that refer to a model', () => {
    const routes = [{ id: 'r1', action: { type: 'ai', models: ['cheap'] } }, { id: 'r2', action: { type: 'forward', upstream: 'x' } }];
    expect(modelUses(section(), routes, 'cheap')).toEqual({ models: ['smart'], routes: ['r1'] });
    expect(isModelName('meta/llama-3.1:8b@q4+x')).toBe(true);
    expect(modelPath('meta/llama 3')).toBe('meta/llama%203');
  });
});

describe('pricing', () => {
  it('picks the version in force and lists unpriced targets', () => {
    const vs = section().pricing?.[0]?.versions ?? [];
    expect(inForce(vs, NOW)?.input).toBe('2.50');
    expect(inForce(vs, NOW + 200)?.input).toBe('2.00');
    expect(unpricedTargets(section())).toEqual([
      { provider: 'claude', model: 'claude-sonnet-4-5' }, { provider: 'local', model: 'llama3.1:8b' }, { provider: 'oai', model: 'gpt-4o-mini' },
    ]);
  });
  it('reads start times as UTC', () => {
    expect(parseUtc('2026-12-13T09:30')).toBe(Date.UTC(2026, 11, 13, 9, 30) / 1000);
    expect(parseUtc('13/12/2026')).toBeNull();
    expect(utcText(0)).toBe('From the start');
    expect(utcText(Date.UTC(2026, 11, 13, 9, 30) / 1000)).toBe('2026-12-13 09:30 UTC');
    expect(priceSince({ ...emptyPriceForm('start') }, NOW)).toBe(0);
    expect(priceSince({ ...emptyPriceForm('now') }, NOW)).toBe(NOW);
  });
  it('validates a version against the history', () => {
    const vs = section().pricing?.[0]?.versions ?? [];
    expect(validatePrice({ ...emptyPriceForm('start'), input: '1', output: '2' }, vs, NOW).since).toMatch(/same time|starts at this time/);
    expect(validatePrice({ ...emptyPriceForm('at'), since_at: 'x', input: '1', output: '' }, vs, NOW)).toMatchObject({ since: expect.any(String), output: 'Required.' });
    expect(validatePrice({ ...emptyPriceForm('now'), input: '1', output: '2', cached_input: '0.5', note: 'list price' }, vs, NOW)).toEqual({});
    expect(validatePrice({ ...emptyPriceForm('now'), input: '1', output: '2', note: 'a\nb' }, vs, NOW).note).toBeDefined();
    expect(formToPrice({ ...emptyPriceForm('now'), input: '1', output: '2' }, NOW)).toEqual({ since: NOW, input: '1', output: '2' });
    expect(validatePricingKey('oai', 'gpt-4o', section()).model).toMatch(/add a version/);
    expect(validatePricingKey('ghost', 'x', section()).provider).toMatch(/no provider/);
  });
});

describe('budgets', () => {
  const doc = { api_gateway: { consumers: [{ id: 'team-a', name: 'Team A', tenant: 't', api_keys: [{ id: '0123456789abcdef', label: 'ci' }] }, { id: 'team-b', name: 'B' }] } };
  it('reads subjects from the document', () => {
    expect(subjectsOf(doc).keys).toEqual([{ id: '0123456789abcdef', consumer: 'team-a', label: 'ci' }]);
    expect(subjectsOf(null)).toEqual({ consumers: [], keys: [] });
  });
  it('mirrors the gateway rules', () => {
    const s = section();
    const subj = subjectsOf(doc);
    const f = (o: Partial<ReturnType<typeof budgetToForm>>) => ({ ...budgetToForm(null), id: 'b', subject: 'team-b', daily_tokens: '1000', ...o });
    expect(validateBudget(f({}), s, subj, null)).toEqual({});
    expect(validateBudget(f({ subject: 'team-a' }), s, subj, null).subject).toMatch(/already has a budget/);
    expect(validateBudget(f({ subject: 'team-a', id: 'team-a' }), s, subj, 'team-a')).toEqual({});
    expect(validateBudget(f({ subject: 'ghost' }), s, subj, null).subject).toMatch(/no consumer/);
    expect(validateBudget(f({ scope: 'key', subject: '0123456789abcdef' }), s, subj, null)).toEqual({});
    expect(validateBudget(f({ scope: 'key', subject: 'nope' }), s, subj, null).subject).toMatch(/no API key/);
    expect(validateBudget(f({ scope: 'tenant', subject: 'Bad Tenant' }), s, subj, null).subject).toMatch(/tenant/);
    expect(validateBudget(f({ daily_tokens: '' }), s, subj, null).limits).toMatch(/at least one/);
    expect(validateBudget(f({ daily_tokens: '0', monthly_spend: '1.1234567' }), s, subj, null)).toMatchObject({ daily_tokens: expect.any(String), monthly_spend: expect.any(String) });
    expect(validateBudget(f({ monthly_tokens: '1000000000000000001' }), s, subj, null).monthly_tokens).toBeDefined();
    expect(formToBudget(f({ daily_spend: ' 5 ' }))).toEqual({ id: 'b', scope: 'consumer', subject: 'team-b', daily_spend: '5', daily_tokens: 1000 });
    expect(budgetToForm(null, { scope: 'consumer', subject: 'team-b' })).toMatchObject({ id: 'team-b-ai', subject: 'team-b' });
    expect(budgetSummary({ id: 'x', scope: 'consumer', subject: 'a', daily_spend: '5', monthly_tokens: 2_000_000 }, 'USD')).toBe('USD 5.00/day · 2,000,000 tokens/month');
  });
  it('turns live use into meters', () => {
    const use: BudgetUse = {
      id: 'b', scope: 'consumer', subject: 'a', reserved: '0.00', reserved_tokens: 0,
      windows: [
        { window: 'daily', resets_at: NOW + 3_600, spend_limit: '5.00', spent: '4.50', tokens_limit: null, tokens: 10 },
        { window: 'monthly', resets_at: NOW + 86_400 * 3, spend_limit: null, spent: '4.50', tokens_limit: 100, tokens: 150 },
      ],
    };
    const m = budgetMeters(use, 'USD', NOW);
    expect(m.map((x) => x.key)).toEqual(['daily-spend', 'monthly-tokens']);
    expect(m[0]).toMatchObject({ ratio: 0.9, tone: 'warn', used: '4.50', limit: 'USD 5.00', resets: 'in 1 h' });
    expect(m[1]).toMatchObject({ ratio: 1, tone: 'bad', resets: 'in 3 days' });
  });
});

describe('usage', () => {
  const row = (o: Partial<UsageRow>): UsageRow => ({ requests: 1, errors: 0, prompt_tokens: 10, completion_tokens: 5, estimated_cost: '0.00', ...o });
  const report = (rows: UsageRow[], o: Partial<UsageReport> = {}): UsageReport => ({ window: '24h', group_by: 'model', currency: 'USD', cost_note: 'estimates', rows, total_rows: rows.length, shown_estimated_cost: '0.00', series: 1, max_series: 1000, ...o });
  it('keeps the filter in the address, defaults left out', () => {
    expect(filterToQuery({ window: '24h', group_by: 'model', tenant: '', consumer: '' })).toBe('');
    const q = filterToQuery({ window: '7d', group_by: 'consumer', tenant: 't', consumer: 'a b' });
    expect(filterFromQuery(new URLSearchParams(q.slice(1)))).toEqual({ window: '7d', group_by: 'consumer', tenant: 't', consumer: 'a b' });
    expect(filterFromQuery(new URLSearchParams('window=1y&group_by=x'))).toMatchObject({ window: '24h', group_by: 'model' });
    expect(usageQuery({ window: 'total', group_by: 'provider', consumer: 'c' }, 50)).toBe('window=total&group_by=provider&limit=50&consumer=c');
  });
  it('sums rows exactly and knows what only totals carry', () => {
    const t = totals([row({ estimated_cost: '0.1' }), row({ estimated_cost: '0.2', errors: 1 })]);
    expect(t).toMatchObject({ requests: 2, errors: 1, prompt: 20, completion: 10, cost: '0.30', cached: null, estimated: null });
    const all = totals([row({ cached_tokens: 3, reasoning_tokens: 1, estimated_token_requests: 1, unpriced_requests: 0 })]);
    expect(all).toMatchObject({ cached: 3, reasoning: 1, estimated: 1, unpriced: 0 });
  });
  it('charts cost, or tokens while nothing is priced', () => {
    const c = costBars(report([row({ model: 'a', estimated_cost: '1.00' }), row({ model: 'b', estimated_cost: '3.00' })]));
    expect(c.metric).toBe('cost');
    expect(c.bars.map((b) => [b.key, b.ratio])).toEqual([['b', 1], ['a', 1 / 3]]);
    expect(c.bars[0]?.display).toBe('USD 3.00');
    const tk = costBars(report([row({ model: 'a', prompt_tokens: 100 })]));
    expect(tk.metric).toBe('tokens');
    expect(tk.bars[0]?.display).toBe('105 tokens');
    expect(nameLabel('_other')).toMatch(/Other/);
    expect(nameLabel('-')).toBe('None');
  });
  it('says when rows or series overflow', () => {
    expect(usageNotice(report([row({})]))).toBe('');
    expect(usageNotice(report([row({})], { total_rows: 5, series: 1000 }))).toMatch(/1 most expensive of 5.*max_series/);
  });
});

describe('server answers', () => {
  it('maps problems of an entry to its fields', () => {
    const ps = configProblems('the configuration is not valid: 3 configuration errors; ai_gateway.models[1].targets[0].weight: must be 1-1000; ai_gateway.models[1]: bad; routes[0].action.models[0]: no ai_gateway.models entry \'x\'');
    const { errors, rest } = entryErrors(ps, 'models', 1);
    expect(errors).toEqual({ 'targets.0.weight': 'must be 1-1000', '': 'bad' });
    expect(rest.map((p) => p.path)).toEqual(['routes[0].action.models[0]']);
  });
  it('puts a path nobody may use under its field', () => {
    const f = aiFailure(new ApiError(403, '/ai_gateway/providers/[openai]/api_key_file: use an absolute path without . or .. components'));
    if (f.kind !== 'invalid') throw new Error(`expected invalid, got ${f.kind}`);
    expect(entryErrors(f.problems, 'providers', 3)).toEqual({ errors: { api_key_file: 'use an absolute path without . or .. components' }, rest: [] });
  });
  it('explains refusals in AI terms', () => {
    expect(aiFailure(new ApiError(403, 'only an owner may change `ai_gateway.providers`')).message).toMatch(/^Only an owner can change AI providers/);
    expect(aiFailure(new ApiError(403, 'missing permission')).message).toMatch(/configuration permission/);
    expect(aiFailure(new ApiError(409, 'the configuration changed since you opened it (now version 9); reload and apply again')).kind).toBe('conflict');
    expect(aiFailure(new ApiError(409, 'the gateway has no configuration yet; apply one first')).kind).toBe('error');
    expect(aiFailure(new ApiError(422, 'the configuration is not valid: 1 configuration error; ai_gateway.budgets[0].subject: no api_gateway.consumers entry \'x\''))).toMatchObject({ kind: 'invalid' });
  });
});

describe('AI routes', () => {
  it('keeps the action and its models through the route form', () => {
    const route = { id: 'ai', tenant: 't', hosts: ['x.com'], listeners: ['web'], path_prefix: '/llm', action: { type: 'ai', models: ['smart'] } };
    const f = routeToForm(route, { tenant: '', listeners: [] });
    expect(f).toMatchObject({ action: 'ai', ai_models: ['smart'] });
    expect(formToRoute(route, { ...f, ai_models: [] }).action).toEqual({ type: 'ai' });
    expect(describeAction(route.action)).toBe('AI Gateway: smart');
    expect(describeAction({ type: 'ai' })).toMatch(/every model/);
  });
  it('checks what the panel can see and maps the gateway verdict', () => {
    const s = section();
    expect(routeModelChoices(s, 'acme')).toEqual(['smart', 'cheap', 'acme-only']);
    expect(routeModelChoices(s, 'other')).toEqual(['smart', 'cheap']);
    const e = aiRouteErrors({ models: ['acme-only', 'ghost'], tenant: 'other', authKind: 'none', cache: true, compress: true, section: s });
    expect(Object.keys(e).sort()).toEqual(['auth', 'cache', 'compress', 'models.0', 'models.1']);
    expect(aiRouteErrors({ models: [], tenant: '', authKind: 'api_key', cache: false, compress: false, section: null }).action).toMatch(/ai_gateway section/);
    const ps = configProblems("the configuration is not valid: 3 configuration errors; routes[2].middlewares: AI routes need api_key, jwt, introspection or oidc (an open endpoint spends the operator's money for anyone); routes[2].action.models[1]: no ai_gateway.models entry 'x'; routes[2].middlewares.compress: would hold back streamed answers; not on AI routes");
    expect(aiRouteServerErrors(ps, 2)).toEqual({ auth: expect.stringMatching(/AI routes need/), 'models.1': "no ai_gateway.models entry 'x'", compress: expect.stringMatching(/streamed/) });
  });
});

describe('AiStore', () => {
  const deps = (o: Partial<AiDeps> = {}): AiDeps => {
    let version = 4;
    return {
      section: vi.fn(async () => ({ version, ai_gateway: section() })),
      config: vi.fn(),
      putProvider: vi.fn(async () => ({ version: ++version })),
      deleteProvider: vi.fn(async () => ({ version: ++version })),
      putModel: vi.fn(async () => ({ version: ++version })),
      deleteModel: vi.fn(async () => ({ version: ++version })),
      putPricing: vi.fn(async () => ({ version: ++version })),
      deletePricing: vi.fn(async () => ({ version: ++version })),
      putBudget: vi.fn(async () => ({ version: ++version })),
      deleteBudget: vi.fn(async () => ({ version: ++version })),
      usage: vi.fn(),
      budgets: vi.fn(),
      states: vi.fn(),
      test: vi.fn(),
      ...o,
    } as AiDeps;
  };
  it('bases every change on the version it read and reloads after', async () => {
    const d = deps();
    const s = new AiStore(d);
    await s.loader.run();
    expect(s.base).toBe(4);
    expect(s.models.map((m) => m.name)).toEqual(['smart', 'cheap', 'acme-only']);
    const r = await s.saveBudget({ id: 'b', scope: 'tenant', subject: 't', daily_tokens: 5 });
    expect(r).toEqual({ ok: true, value: 5 });
    expect(d.putBudget).toHaveBeenCalledWith('b', { id: 'b', scope: 'tenant', subject: 't', daily_tokens: 5 }, 4);
    expect(s.base).toBe(5);
    await s.removePricing('oai', 'gpt-4o');
    expect(d.deletePricing).toHaveBeenCalledWith('oai', 'gpt-4o', 5);
  });
  it('reloads on a stale base and explains a refusal', async () => {
    const d = deps({ putModel: vi.fn(async () => Promise.reject(new ApiError(409, 'the configuration changed since you opened it (now version 7); reload and apply again'))) });
    const s = new AiStore(d);
    await s.loader.run();
    const r = await s.saveModel({ name: 'x', capabilities: ['chat'], targets: [{ provider: 'oai', model: 'm' }] });
    expect(r.ok).toBe(false);
    expect(s.conflict).toMatch(/reloaded/);
    expect(d.section).toHaveBeenCalledTimes(2);
    const d2 = deps({ putProvider: vi.fn(async () => Promise.reject(new ApiError(403, 'only an owner may change `ai_gateway.providers`'))) });
    const s2 = new AiStore(d2);
    await s2.loader.run();
    await s2.saveProvider({ id: 'p', kind: 'openai' });
    expect(s2.denied).toMatch(/Only an owner/);
  });
  it('has empty lists without a section', async () => {
    const s = new AiStore(deps({ section: vi.fn(async () => ({ version: null, ai_gateway: null })) }));
    await s.loader.run();
    expect([s.providers, s.models, s.pricing, s.budgets, s.currency, s.base]).toEqual([[], [], [], [], 'USD', null]);
  });
});

describe('AI Gateway navigation', () => {
  const mod = (state: 'enabled' | 'disabled'): ModuleReport[] => [{
    id: 'ai_gateway', title: 'AI Gateway', description: '', availability: 'optional', depends_on: ['api_gateway'], resources: '', docs: '', version: '1', compiled: true,
    enabled: state === 'enabled', state, health: { status: 'idle', detail: '' }, used_by: [], used_by_total: 0, process_users: [], required_by: [],
    runtime: { tasks: 0, clients: 0, storage: [] }, navigation: [{ path: '/ai-gateway' }],
  }];
  const all = () => true;
  it('is a group while the module runs and hidden when it is off', () => {
    const g = navGroups(navVisible(all, hiddenSections(mod('enabled')))).find((x) => x.title === 'AI Gateway');
    expect(g?.items.map((i) => i.label)).toEqual(['AI summary', 'Providers', 'Models', 'Pricing', 'Budgets', 'Usage and cost']);
    expect(navVisible(all, hiddenSections(mod('disabled'))).some((n) => n.href.startsWith('/ai-gateway'))).toBe(false);
    expect(navVisible((p) => p !== 'read', []).some((n) => n.href.startsWith('/ai-gateway'))).toBe(false);
  });
  it('marks the current page, the bare section being the overview', () => {
    const items = navVisible(all, []).filter((n) => n.group === 'AI Gateway');
    expect(items.filter((i) => navActive(i, ['ai-gateway'])).map((i) => i.label)).toEqual(['AI summary']);
    expect(items.filter((i) => navActive(i, ['ai-gateway', 'pricing'])).map((i) => i.label)).toEqual(['Pricing']);
  });
});
