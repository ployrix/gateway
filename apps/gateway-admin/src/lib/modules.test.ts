import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError, api, setCsrfToken } from './api';
import {
  filterNav, hiddenSections, lockReason, mergeHidden, missingSections, modulesSection, nextSwitch, runtimeText, sectionBlock, stateBadge, switchFailure,
  type ModuleReport, type ModulesReport,
} from './modules';
import { ModuleStore, ModuleSwitch, type SwitchDeps } from './modules.svelte';
import { NAV, navVisible } from './nav';
import { nav as paletteNav } from './palette-entries';
import type { ConfigCurrent } from './types';

function mod(id: string, over: Partial<ModuleReport> = {}): ModuleReport {
  return {
    id,
    title: id.replace(/_/g, ' '),
    description: '',
    availability: 'optional',
    depends_on: [],
    resources: '',
    docs: 'CONFIGURATION.md#modules',
    navigation: [],
    version: '0.9.0',
    compiled: true,
    enabled: true,
    state: 'enabled',
    health: { status: 'idle', detail: '' },
    used_by: [],
    used_by_total: 0,
    process_users: [],
    required_by: [],
    runtime: { tasks: 0, clients: 0, storage: [] },
    ...over,
  };
}

// The shapes the gateway reports (crates/config/src/modules.rs).
const core = mod('core_proxy', { availability: 'required', navigation: [{ path: '/overview' }, { path: '/traffic' }, { path: '/config' }] });
const cacheOn = mod('http_cache', {
  title: 'HTTP cache',
  navigation: [{ path: '/cache' }, { path: '/config/routes', fields: ['middlewares.cache'] }, { path: '/config/settings', fields: ['cache'] }],
});
const cacheOff = { ...cacheOn, enabled: false, state: 'disabled' as const, health: { status: 'disabled' as const, detail: '' } };
const waf = mod('waf', { availability: 'planned', enabled: false, state: 'planned', navigation: [{ path: '/security/waf' }], planned: 'a later release' });
const admin = mod('admin', { availability: 'required', navigation: [{ path: '/security' }, { path: '/settings' }] });
const report = (...modules: ModuleReport[]): ModulesReport => ({ version: '0.9.0', generation: 3, revision: null, panel_version: '0.9.0', modules });
const all = () => true;

describe('hidden sections', () => {
  it('hides whole pages of modules that are off, never shared pages', () => {
    const hidden = hiddenSections([core, cacheOff, waf, admin]);
    expect(hidden.map((h) => h.path).sort()).toEqual(['/cache', '/security/waf']);
    expect(hidden.find((h) => h.path === '/cache')?.module).toEqual({ id: 'http_cache', title: 'HTTP cache', state: 'disabled' });
    expect(hiddenSections([core, cacheOn, admin])).toEqual([]);
  });

  it('keeps a page that another running module also owns', () => {
    const other = mod('observability', { navigation: [{ path: '/cache' }] });
    expect(hiddenSections([cacheOff, other])).toEqual([]);
  });

  it('finds the hidden section of an address, including sub-pages, by whole segments', () => {
    const hidden = hiddenSections([core, cacheOff, waf, admin]);
    expect(sectionBlock(['cache'], hidden)?.module.id).toBe('http_cache');
    expect(sectionBlock(['cache', 'stats'], hidden)?.module.id).toBe('http_cache');
    expect(sectionBlock(['cachex'], hidden)).toBeNull();
    expect(sectionBlock(['security'], hidden)).toBeNull();
    expect(sectionBlock(['security', 'waf'], hidden)?.module.id).toBe('waf');
    expect(sectionBlock(['security', 'users'], hidden)).toBeNull();
    expect(sectionBlock([], hidden)).toBeNull();
  });
});

describe('navigation filtering', () => {
  it('drops the menus of disabled modules from the sidebar and the palette', () => {
    const hidden = hiddenSections([core, cacheOff, admin]);
    const hrefs = navVisible(all, hidden).map((n) => n.href);
    expect(hrefs).not.toContain('/cache');
    expect(hrefs).toEqual(NAV.map((n) => n.href).filter((h) => h !== '/cache'));
    expect(paletteNav(all, hidden).some((e) => e.href === '#/cache')).toBe(false);
    expect(paletteNav(all, []).some((e) => e.href === '#/cache')).toBe(true);
  });

  it('shows everything while the list is unknown, and still applies permissions', () => {
    expect(navVisible(all).map((n) => n.href)).toEqual(NAV.map((n) => n.href));
    expect(navVisible(() => false, []).every((n) => !n.needs)).toBe(true);
    expect(filterNav([{ href: '/cache' }, { href: '/config' }], hiddenSections([cacheOff]))).toEqual([{ href: '/config' }]);
  });

  it('lists Modules in the palette for readers', () => {
    expect(paletteNav((p) => p === 'read').some((e) => e.href === '#/settings/modules')).toBe(true);
    expect(paletteNav(() => false).some((e) => e.href === '#/settings/modules')).toBe(false);
  });
});

describe('switches and labels', () => {
  it('switches only optional modules', () => {
    expect(nextSwitch(cacheOn)).toBe(false);
    expect(nextSwitch(cacheOff)).toBe(true);
    // A module this build lacks offers no switch, only the reason.
    expect(nextSwitch(mod('x', { state: 'not_compiled' }))).toBeNull();
    expect(lockReason(mod('x', { state: 'not_compiled' }))).toMatch(/Not in this build/);
    expect(nextSwitch(core)).toBeNull();
    expect(nextSwitch(waf)).toBeNull();
    expect(lockReason(core)).toMatch(/Always on/);
    expect(lockReason(waf)).toMatch(/Not available/);
    expect(lockReason(cacheOn)).toBe('');
  });

  it('labels states and the live footprint', () => {
    expect(stateBadge(core)).toEqual({ tone: 'ok', text: 'Required' });
    expect(stateBadge(cacheOff)).toEqual({ tone: 'neutral', text: 'Disabled' });
    expect(stateBadge(waf).text).toBe('Planned');
    expect(stateBadge(mod('x', { state: 'not_compiled' })).tone).toBe('warn');
    expect(runtimeText({ tasks: 0, clients: 0, storage: [] })).toBe('Nothing running');
    expect(runtimeText({ tasks: 2, clients: 1, storage: ['memory: 10 bytes'] })).toBe('2 tasks · 1 client · memory: 10 bytes');
  });

  it('previews the modules section as the server writes it', () => {
    const off = modulesSection({ routes: [] }, cacheOn, false);
    expect(off.before).toBe('');
    expect(JSON.parse(off.after)).toEqual({ modules: { http_cache: { enabled: false } } });
    const on = modulesSection({ modules: { http_cache: { enabled: false } } }, cacheOff, true);
    expect(JSON.parse(on.before)).toEqual({ modules: { http_cache: { enabled: false } } });
    expect(on.after).toBe('');
    const keep = modulesSection({ modules: { cluster: { enabled: false } } }, cacheOn, false);
    expect(JSON.parse(keep.after)).toEqual({ modules: { cluster: { enabled: false }, http_cache: { enabled: false } } });
    expect(modulesSection(null, cacheOn, true)).toEqual({ before: '', after: '' });
  });
});

describe('switch failures', () => {
  it('reads 409 as a conflict and 422 with every use named', () => {
    expect(switchFailure(new ApiError(409, 'stale')).kind).toBe('conflict');
    const body = { error: 'http_cache is disabled but…', errors: [{ path: 'cache', message: 'm' }], used_by: [{ path: 'cache', what: 'the cache settings' }] };
    expect(switchFailure(new ApiError(422, body.error, null, body))).toEqual({
      kind: 'refused',
      message: body.error,
      errors: body.errors,
      usedBy: body.used_by,
    });
    expect(switchFailure(new ApiError(422, 'not available'))).toMatchObject({ kind: 'refused', errors: [], usedBy: [] });
    expect(switchFailure(new Error('boom'))).toEqual({ kind: 'error', message: 'boom' });
  });
});

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

describe('the module API calls', () => {
  let fetchMock: ReturnType<typeof vi.fn>;
  beforeEach(() => {
    fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    setCsrfToken('tok');
  });
  afterEach(() => vi.unstubAllGlobals());

  it('sends the dry run and the switch with the base version and the CSRF token', async () => {
    fetchMock.mockImplementation(async () => json(200, { valid: true }));
    await api.moduleDryRun('http_cache', false, 7);
    const [url] = fetchMock.mock.calls.at(-1) as [string];
    let [, init] = fetchMock.mock.calls.at(-1) as [string, RequestInit & { headers: Record<string, string> }];
    expect(url).toBe('/api/v1/modules/http_cache');
    expect(init.method).toBe('PUT');
    expect(init.headers['X-CSRF-Token']).toBe('tok');
    expect(JSON.parse(init.body as string)).toEqual({ enabled: false, base: 7, dry_run: true });
    await api.switchModule('http_cache', false, 7);
    [, init] = fetchMock.mock.calls.at(-1) as [string, RequestInit & { headers: Record<string, string> }];
    expect(JSON.parse(init.body as string)).toEqual({ enabled: false, base: 7 });
  });

  it('keeps the 422 body on the error', async () => {
    fetchMock.mockResolvedValue(json(422, { error: 'refused', errors: [], used_by: [{ path: 'cache', what: 'x' }] }));
    const e = await api.switchModule('http_cache', false, 7).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ApiError);
    expect(switchFailure(e)).toMatchObject({ kind: 'refused', usedBy: [{ path: 'cache', what: 'x' }] });
  });
});

describe('a module that is not in this build (the AI Gateway preview)', () => {
  const aiNav = [{ path: '/ai-gateway' }];
  const aiOn = mod('ai_gateway', { title: 'AI Gateway', cargo_feature: 'ai-gateway', depends_on: ['api_gateway'], navigation: aiNav });
  const aiMissing = { ...aiOn, compiled: false, state: 'not_compiled' as const, health: { status: 'unavailable' as const, detail: 'this build has no feature `ai-gateway`' } };
  const aiGroup = (hidden: Parameters<typeof navVisible>[1]) => navVisible(all, hidden).filter((n) => n.group === 'AI Gateway');
  const aiPages = NAV.filter((n) => n.group === 'AI Gateway').length;

  it('hides the AI Gateway group and its palette entries when the report says so', () => {
    const hidden = hiddenSections([core, aiMissing, admin]);
    expect(hidden).toEqual([{ path: '/ai-gateway', module: { id: 'ai_gateway', title: 'AI Gateway', state: 'not_compiled' } }]);
    expect(aiPages).toBeGreaterThan(0);
    expect(aiGroup(hidden)).toEqual([]);
    expect(paletteNav(all, hidden).some((e) => e.href?.startsWith('#/ai-gateway'))).toBe(false);
    // A direct address is answered by the "not in this build" state, not by the page.
    expect(sectionBlock(['ai-gateway', 'providers'], hidden)?.module.state).toBe('not_compiled');
    // The switch the document holds does not bring it back.
    const off = { ...aiMissing, enabled: false, state: 'disabled' as const };
    expect(aiGroup(hiddenSections([core, off, admin]))).toEqual([]);
  });

  it('shows the group when the report says the module is available', () => {
    const hidden = hiddenSections([core, aiOn, admin]);
    expect(hidden).toEqual([]);
    expect(aiGroup(hidden)).toHaveLength(aiPages);
    expect(paletteNav(all, hidden).filter((e) => e.href?.startsWith('#/ai-gateway'))).toHaveLength(aiPages);
    expect(sectionBlock(['ai-gateway', 'providers'], hidden)).toBeNull();
  });

  it('hides it from sign-in on, before and without the module report', async () => {
    const gap = { id: 'ai_gateway', title: 'AI Gateway', navigation: aiNav };
    expect(missingSections([gap])).toEqual([{ path: '/ai-gateway', module: { id: 'ai_gateway', title: 'AI Gateway', state: 'not_compiled' } }]);
    expect(missingSections([{ ...gap, navigation: [{ path: '/config/routes', fields: ['action'] }] }])).toEqual([]);
    const store = new ModuleStore(async () => {
      throw new ApiError(502, 'the gateway is unreachable');
    });
    store.missing = [gap];
    expect(store.blocking(['ai-gateway', 'usage'])?.module.state).toBe('not_compiled');
    await store.ensure();
    expect(store.loader.kind).toBe('error');
    expect(aiGroup(store.hidden)).toEqual([]);
    // A report that has the module does not override what this build lacks.
    const loaded = new ModuleStore(async () => report(core, aiOn, cacheOff, admin));
    loaded.missing = [gap];
    await loaded.ensure();
    expect(loaded.hidden.map((h) => h.path).sort()).toEqual(['/ai-gateway', '/cache']);
    expect(mergeHidden(missingSections([gap]), hiddenSections([aiMissing]))).toHaveLength(1);
    loaded.missing = [];
    expect(aiGroup(loaded.hidden)).toHaveLength(aiPages);
  });
});

describe('ModuleStore', () => {
  it('loads once, hides pages, refreshes after a change and resets on sign-out', async () => {
    let current = report(core, cacheOn, admin);
    const fetch = vi.fn(async () => current);
    const store = new ModuleStore(fetch);
    expect(store.hidden).toEqual([]);
    await store.ensure();
    await store.ensure();
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(store.blocking(['cache'])).toBeNull();
    current = report(core, cacheOff, admin);
    await store.refresh();
    expect(fetch).toHaveBeenCalledTimes(2);
    expect(store.blocking(['cache'])?.module.title).toBe('HTTP cache');
    store.reset();
    expect(store.report).toBeNull();
    expect(store.hidden).toEqual([]);
    await store.ensure();
    expect(fetch).toHaveBeenCalledTimes(3);
  });

  it('hides nothing when the list cannot be read', async () => {
    const store = new ModuleStore(async () => {
      throw new ApiError(502, 'the gateway is unreachable');
    });
    await store.ensure();
    expect(store.loader.kind).toBe('error');
    expect(store.hidden).toEqual([]);
  });
});

describe('ModuleSwitch (the disable flow)', () => {
  function deps(over: Partial<SwitchDeps> = {}) {
    const d = {
      config: vi.fn(async () => ({ version: 7, document: { routes: [] } })),
      dryRun: vi.fn(async (module: string, enabled: boolean) => ({ module, enabled, changes: true, valid: true, errors: [], used_by: [], process_users: [] })),
      apply: vi.fn(async (module: string, enabled: boolean) => ({ version: 8, module, enabled, changed: true })),
      refresh: vi.fn(async () => {}),
      notify: vi.fn(),
      ...over,
    };
    return d;
  }

  it('dry run → preview → confirm applies on the previewed base and reloads the list', async () => {
    const d = deps();
    const flow = new ModuleSwitch(d);
    await flow.start(cacheOn);
    expect(d.dryRun).toHaveBeenCalledWith('http_cache', false, 7);
    expect(d.apply).not.toHaveBeenCalled();
    expect(flow.review?.phase).toBe('ready');
    expect(flow.review?.base).toBe(7);
    expect(JSON.parse(flow.review!.after)).toEqual({ modules: { http_cache: { enabled: false } } });
    expect(flow.blockers).toBeNull();
    expect(flow.canConfirm).toBe(true);
    expect(await flow.confirm()).toBe(true);
    expect(d.apply).toHaveBeenCalledWith('http_cache', false, 7);
    expect(d.refresh).toHaveBeenCalledTimes(1);
    expect(d.notify).toHaveBeenCalledWith('HTTP cache disabled (configuration version 8).');
    expect(flow.review).toBeNull();
  });

  it('shows what uses the module from the dry run and does not apply', async () => {
    const used = [{ path: 'routes[0].middlewares.cache', what: "route 'blog'" }];
    const d = deps({
      dryRun: vi.fn(async () => ({ module: 'http_cache', enabled: false, changes: true, valid: false, errors: [{ path: 'routes[0].middlewares.cache', message: 'in use' }], used_by: used, process_users: [] })),
    });
    const flow = new ModuleSwitch(d);
    await flow.start(cacheOn);
    expect(flow.blockers?.usedBy).toEqual(used);
    expect(flow.canConfirm).toBe(false);
    expect(await flow.confirm()).toBe(false);
    expect(d.apply).not.toHaveBeenCalled();
  });

  it('shows the guard reason when a dry run is refused before validation', async () => {
    const d = deps({
      dryRun: vi.fn(async () => ({ module: 'observability', enabled: false, changes: true, valid: false, reason: 'switching modules needs the Settings permission', errors: [], used_by: [], process_users: [] })),
    });
    const flow = new ModuleSwitch(d);
    await flow.start(cacheOn);
    expect(flow.blockers?.message).toBe('switching modules needs the Settings permission');
    expect(flow.canConfirm).toBe(false);
  });

  it('keeps the dialog with every use named when applying is refused (422)', async () => {
    const body = { error: 'http_cache is disabled but the configuration uses it', errors: [{ path: 'cache', message: 'x' }], used_by: [{ path: 'cache', what: 'the cache settings' }] };
    const d = deps({ apply: vi.fn(async () => Promise.reject(new ApiError(422, body.error, null, body))) });
    const flow = new ModuleSwitch(d);
    await flow.start(cacheOn);
    expect(await flow.confirm()).toBe(false);
    expect(flow.review?.refused?.usedBy).toEqual(body.used_by);
    expect(flow.blockers?.message).toBe(body.error);
    expect(flow.canConfirm).toBe(false);
    expect(d.refresh).not.toHaveBeenCalled();
  });

  it('reloads the list and says so on a stale base (409), from the dry run or the switch', async () => {
    const stale = () => Promise.reject(new ApiError(409, 'the configuration changed'));
    let d = deps({ apply: vi.fn(stale) });
    let flow = new ModuleSwitch(d);
    await flow.start(cacheOn);
    await flow.confirm();
    expect(flow.review).toBeNull();
    expect(flow.conflict).toMatch(/reloaded/);
    expect(d.refresh).toHaveBeenCalledTimes(1);

    const dry = vi.fn<SwitchDeps['dryRun']>(stale);
    d = deps({ dryRun: dry });
    flow = new ModuleSwitch(d);
    await flow.start(cacheOn);
    expect(flow.review).toBeNull();
    expect(d.refresh).toHaveBeenCalledTimes(1);
    // A new attempt clears the notice.
    dry.mockImplementation(async (module: string, enabled: boolean) => ({ module, enabled, changes: true, valid: true, errors: [], used_by: [], process_users: [] }));
    await flow.start(cacheOn);
    expect(flow.conflict).toBe('');
  });

  it('enables a disabled module, never switches required or planned ones, and drops a closed review', async () => {
    const d = deps();
    const flow = new ModuleSwitch(d);
    await flow.start(core);
    await flow.start(waf);
    expect(d.dryRun).not.toHaveBeenCalled();
    await flow.start(cacheOff);
    expect(d.dryRun).toHaveBeenCalledWith('http_cache', true, 7);
    await flow.confirm();
    expect(d.notify).toHaveBeenCalledWith('HTTP cache enabled (configuration version 8).');

    let release!: () => void;
    const slow = deps({ config: vi.fn(() => new Promise<ConfigCurrent>((r) => (release = () => r({ version: 9, document: {} as ConfigCurrent['document'] })))) });
    const f2 = new ModuleSwitch(slow);
    const p = f2.start(cacheOn);
    f2.close();
    release();
    await p;
    expect(f2.review).toBeNull();
  });

  it('shows other failures without applying', async () => {
    const d = deps({ config: vi.fn(async () => Promise.reject(new ApiError(502, 'the gateway is unreachable'))) });
    const flow = new ModuleSwitch(d);
    await flow.start(cacheOn);
    expect(flow.review?.error).toBe('the gateway is unreachable');
    expect(flow.canConfirm).toBe(false);
  });
});
