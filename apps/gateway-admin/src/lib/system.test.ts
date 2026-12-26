import { describe, expect, it } from 'vitest';
import type { SystemInfo, SystemManaged } from './types';
import { blankSources, formToSources, isBusy, lastResult, phaseOf, progressText, sourcesToForm, statusTone, unitWord, validateSources, versionChanged, watchState, WATCH_CAP_MS, usesLocalSocket } from './system';

const docker = (over: Partial<ReturnType<typeof blankSources>> = {}) => ({ ...blankSources('docker'), ...over });
const consul = (over: Partial<ReturnType<typeof blankSources>> = {}) => ({ ...blankSources('consul'), url: 'http://127.0.0.1:8500', ...over });

describe('sources form', () => {
  it('round-trips each kind', () => {
    for (const s of [
      { kind: 'none' as const },
      { kind: 'docker' as const, endpoint: 'tcp://10.0.0.5:2376', swarm: true, network: 'edge', constraints: ['a=b'], allow_hosts: ['*.example.com'], tls_ca: '/etc/ca.pem', tls_cert: '/etc/c.pem', tls_key: '/etc/k.pem' },
      { kind: 'nomad' as const, url: 'https://n:4646', token_file: '/etc/t', tls_ca: '/etc/ca' },
    ]) expect(formToSources(sourcesToForm(s))).toEqual(s);
  });
  it('leaves out empty optional fields', () => {
    expect(formToSources(docker())).toEqual({ kind: 'docker', endpoint: 'unix:///var/run/docker.sock' });
    expect(formToSources(docker({ constraints: 'a=b\n\n c=d , e=f', allowHosts: 'x.com, *.y.com' }))).toMatchObject({ constraints: ['a=b', 'c=d', 'e=f'], allow_hosts: ['x.com', '*.y.com'] });
  });
});

describe('validateSources', () => {
  it('accepts valid forms', () => {
    expect(validateSources(blankSources())).toEqual({});
    expect(validateSources(docker())).toEqual({});
    expect(validateSources(docker({ endpoint: 'tcp://host:2376', tlsCa: '/etc/ca.pem' }))).toEqual({});
    expect(validateSources(consul())).toEqual({});
    expect(validateSources(consul({ url: 'https://c:8501', catalogCa: '/etc/ca.pem', tokenFile: '/etc/tok' }))).toEqual({});
  });
  it('checks the Docker endpoint', () => {
    expect(validateSources(docker({ endpoint: 'http://x:1' })).endpoint).toBeTruthy();
    expect(validateSources(docker({ endpoint: 'unix://relative.sock' })).endpoint).toBeTruthy();
    expect(validateSources(docker({ endpoint: 'unix:///a/../b.sock' })).endpoint).toBeTruthy();
    expect(validateSources(docker({ endpoint: 'tcp://hostonly' })).endpoint).toBeTruthy();
    expect(validateSources(docker({ endpoint: 'tcp://h:1/x' })).endpoint).toBeTruthy();
    expect(validateSources(docker({ endpoint: 'unix:///a b' })).endpoint).toBeTruthy();
  });
  it('allows TLS files only with tcp:// and absolute safe paths', () => {
    expect(validateSources(docker({ tlsCa: '/etc/ca.pem' })).tlsCa).toBeTruthy();
    const e = validateSources(docker({ endpoint: 'tcp://h:1', tlsCa: 'ca.pem', tlsCert: '/a/$b', tlsKey: '/a b' }));
    expect(Object.keys(e).sort()).toEqual(['tlsCa', 'tlsCert', 'tlsKey']);
  });
  it('checks constraints, hosts and network', () => {
    expect(validateSources(docker({ constraints: 'nolabel' })).constraints).toBeTruthy();
    expect(validateSources(docker({ constraints: '=v' })).constraints).toBeTruthy();
    expect(validateSources(docker({ constraints: Array.from({ length: 17 }, (_, i) => `a=${i}`).join('\n') })).constraints).toBeTruthy();
    expect(validateSources(docker({ constraints: Array.from({ length: 16 }, (_, i) => `a=${i}`).join('\n') })).constraints).toBeUndefined();
    expect(validateSources(docker({ allowHosts: 'ok.com\nbad host' })).allowHosts).toBeTruthy();
    expect(validateSources(docker({ allowHosts: Array.from({ length: 65 }, (_, i) => `h${i}.com`).join('\n') })).allowHosts).toBeTruthy();
    expect(validateSources(docker({ allowHosts: '*.' })).allowHosts).toBeTruthy();
    expect(validateSources(docker({ network: "a'b" })).network).toBeTruthy();
  });
  it('checks catalog addresses', () => {
    for (const url of ['', 'consul:8500', 'http://h:1/path', 'http://u:p@h:1', 'ftp://h:1']) expect(validateSources(consul({ url })).url).toBeTruthy();
    expect(validateSources(consul({ catalogCa: '/etc/ca' })).catalogCa).toBeTruthy();
    expect(validateSources(consul({ url: 'https://c:8501' })).catalogCa).toBeTruthy();
    expect(validateSources(consul({ tokenFile: 'tok' })).tokenFile).toBeTruthy();
  });
  it('warns about the local socket only', () => {
    expect(usesLocalSocket(docker())).toBe(true);
    expect(usesLocalSocket(docker({ endpoint: 'tcp://h:1' }))).toBe(false);
    expect(usesLocalSocket(consul())).toBe(false);
  });
  it('rejects unit-unsafe words', () => {
    for (const w of ['', 'a b', 'a%b', 'a$b', 'a"b', 'a\nb']) expect(unitWord(w)).toBe(false);
    expect(unitWord('/var/run/docker.sock')).toBe(true);
  });
});

const managed = (over: Partial<SystemManaged> = {}): SystemManaged => ({ managed: true, panel_version: '1.0.0', installed_version: '1.0.0', update_source: null, sources: { kind: 'none' }, status: null, pending: false, local: null, can_manage: true, ...over });
const running = { state: 'running' as const, id: 'x', action: 'upgrade', step: 'restarting the gateway', started_at: 1 };
const done = (ok: boolean, finished_at = 10) => ({ state: 'done' as const, id: 'x', action: 'upgrade', ok, message: ok ? 'installed 1.1.0' : 'health check failed; rolled back', finished_at });

describe('progress', () => {
  it('finds the phase', () => {
    expect(phaseOf(managed())).toBe('idle');
    expect(phaseOf(managed({ pending: true }))).toBe('pending');
    expect(phaseOf(managed({ status: running, pending: false }))).toBe('running');
    expect(phaseOf(managed({ local: { state: 'downloading', version: '1.1.0', message: '', at: 1 }, pending: true }))).toBe('downloading');
    expect(phaseOf(managed({ local: { state: 'failed', version: '1.1.0', message: 'm', at: 1 } }))).toBe('idle');
  });
  it('polls only while something runs', () => {
    expect(isBusy(null)).toBe(false);
    expect(isBusy({ managed: false, panel_version: '1' } as SystemInfo)).toBe(false);
    expect(isBusy(managed({ status: done(true) }))).toBe(false);
    expect(isBusy(managed({ pending: true }))).toBe(true);
  });
  it('words the step', () => {
    expect(progressText(managed({ status: running }))).toBe('Update: restarting the gateway…');
    expect(progressText(managed({ local: { state: 'downloading', version: '1.1.0', message: '', at: 1 } }))).toContain('1.1.0');
    expect(progressText(managed())).toBe('');
  });
  it('reports the last result', () => {
    expect(lastResult(managed())).toBeNull();
    expect(lastResult(managed({ status: done(true) }))).toMatchObject({ ok: true, title: 'Update succeeded', at: 10 });
    expect(lastResult(managed({ status: done(false) }))).toMatchObject({ ok: false, message: 'health check failed; rolled back' });
    expect(lastResult(managed({ status: running }))).toBeNull();
  });
  it('prefers the newer of a failed download and a host result', () => {
    const failed = { state: 'failed' as const, version: '1.2.0', message: 'bad signature', at: 20 };
    expect(lastResult(managed({ status: done(true, 10), local: failed }))).toMatchObject({ ok: false, title: 'Update to 1.2.0 failed' });
    expect(lastResult(managed({ status: done(true, 30), local: failed }))).toMatchObject({ ok: true });
  });
  it('tones', () => {
    expect([statusTone(null), statusTone(running), statusTone(done(true)), statusTone(done(false))]).toEqual(['neutral', 'busy', 'ok', 'bad']);
  });
});

describe('watching', () => {
  it('treats failures as reconnecting until the cap', () => {
    expect(watchState(false, 0, 1000)).toBe('ok');
    expect(watchState(true, 0, 1000)).toBe('reconnecting');
    expect(watchState(true, 0, WATCH_CAP_MS)).toBe('reconnecting');
    expect(watchState(true, 0, WATCH_CAP_MS + 1)).toBe('gave-up');
    expect(watchState(false, 0, WATCH_CAP_MS + 1)).toBe('gave-up');
  });
  it('notices a new version', () => {
    const before = { installed: '1.0.0', panel: '1.0.0' };
    expect(versionChanged(before, managed())).toBe(false);
    expect(versionChanged(before, managed({ installed_version: '1.1.0' }))).toBe(true);
    expect(versionChanged(before, managed({ panel_version: '1.1.0' }))).toBe(true);
    expect(versionChanged(null, managed({ installed_version: '2' }))).toBe(false);
    expect(versionChanged(before, { managed: false, panel_version: '2' })).toBe(false);
  });
});
