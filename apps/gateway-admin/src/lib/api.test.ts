import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError, api, errorPagePreviewUrl, getCsrfToken, onReauth, onUnauthorized, parseError, request, setCsrfToken } from './api';

const json = (status: number, body: unknown) =>
  new Response(body === undefined ? null : JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

let fetchMock: ReturnType<typeof vi.fn>;
const init = (i = -1) => fetchMock.mock.calls.at(i)![1] as RequestInit & { headers: Record<string, string> };

beforeEach(() => {
  fetchMock = vi.fn();
  vi.stubGlobal('fetch', fetchMock);
  setCsrfToken(null);
  onReauth(null);
  onUnauthorized(null);
});
afterEach(() => vi.unstubAllGlobals());

describe('request', () => {
  it('uses same-origin credentials and the /api/v1 prefix', async () => {
    fetchMock.mockImplementation(async () => json(200, { needs_setup: false }));
    await api.authState();
    expect(fetchMock.mock.calls[0]![0]).toBe('/api/v1/auth/state');
    expect(init().credentials).toBe('same-origin');
  });

  it('sends the CSRF token on mutations and never on GET', async () => {
    setCsrfToken('tok');
    fetchMock.mockImplementation(async () => json(200, []));
    await api.users();
    expect(init().headers['X-CSRF-Token']).toBeUndefined();
    await api.createUser('a@example.com', 'a long enough password', 'viewer');
    expect(init().headers['X-CSRF-Token']).toBe('tok');
    expect(init().headers['Content-Type']).toBe('application/json');
    await api.revokeToken(3);
    expect(init().method).toBe('DELETE');
    expect(init().headers['X-CSRF-Token']).toBe('tok');
  });

  it('keeps the CSRF token from sign-in steps and /auth/me in memory', async () => {
    fetchMock.mockResolvedValueOnce(json(200, { next: 'mfa', csrf: 'c1' }));
    await api.login('a@example.com', 'pw');
    expect(getCsrfToken()).toBe('c1');
    fetchMock.mockResolvedValueOnce(json(200, { recovery_codes: ['x'], csrf: 'c2' }));
    await api.enrollConfirm('123456');
    expect(getCsrfToken()).toBe('c2');
    fetchMock.mockResolvedValueOnce(json(200, { user: {}, permissions: [], csrf: 'c3', reauth_until: null, recovery_codes_left: 0 }));
    await api.me();
    expect(getCsrfToken()).toBe('c3');
  });

  it('returns undefined for empty bodies (204)', async () => {
    fetchMock.mockImplementation(async () => new Response(null, { status: 204 }));
    await expect(api.deleteUser(1)).resolves.toBeUndefined();
  });

  it('reports an unreachable server as status 0', async () => {
    fetchMock.mockRejectedValue(new TypeError('network'));
    await expect(request('GET', '/x')).rejects.toMatchObject({ status: 0 });
  });

  it('asks for the password on [reauth] and retries once', async () => {
    setCsrfToken('t');
    const prompt = vi.fn().mockResolvedValue(true);
    onReauth(prompt);
    fetchMock.mockResolvedValueOnce(json(401, { error: 'confirm your password first [reauth]' })).mockResolvedValueOnce(json(201, { id: 1 }));
    await expect(api.createToken('n', ['read'], 30)).resolves.toEqual({ id: 1 });
    expect(prompt).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(init(1).headers['X-CSRF-Token']).toBe('t');
  });

  it('does not retry when the password prompt is cancelled, or twice', async () => {
    onReauth(vi.fn().mockResolvedValue(false));
    fetchMock.mockImplementation(async () => json(401, { error: 'confirm your password first [reauth]' }));
    await expect(api.deleteUser(2)).rejects.toMatchObject({ reason: 'reauth', message: 'confirm your password first' });
    expect(fetchMock).toHaveBeenCalledTimes(1);

    fetchMock.mockClear();
    onReauth(vi.fn().mockResolvedValue(true));
    await expect(api.deleteUser(2)).rejects.toMatchObject({ reason: 'reauth' });
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('the reauth request itself never triggers the prompt', async () => {
    const prompt = vi.fn();
    onReauth(prompt);
    fetchMock.mockImplementation(async () => json(401, { error: 'wrong password' }));
    await expect(api.reauth('x')).rejects.toMatchObject({ status: 401, message: 'wrong password' });
    expect(prompt).not.toHaveBeenCalled();
  });

  it('calls the unauthorized handler outside the sign-in flow only', async () => {
    const h = vi.fn();
    onUnauthorized(h);
    fetchMock.mockImplementation(async () => json(401, { error: 'sign in' }));
    await expect(api.users()).rejects.toBeInstanceOf(ApiError);
    expect(h).toHaveBeenCalledTimes(1);
    await expect(api.login('a@example.com', 'bad')).rejects.toBeInstanceOf(ApiError);
    expect(h).toHaveBeenCalledTimes(1);
  });

  it('builds the audit query', async () => {
    fetchMock.mockImplementation(async () => json(200, []));
    await api.audit(120, 50);
    expect(fetchMock.mock.calls[0]![0]).toBe('/api/v1/audit?limit=50&before=120');
  });
});

describe('downloads', () => {
  it('returns a Blob, encodes the name and retries after reauth', async () => {
    setCsrfToken('t');
    onReauth(vi.fn().mockResolvedValue(true));
    fetchMock
      .mockImplementationOnce(async () => json(401, { error: 'confirm your password first [reauth]' }))
      .mockImplementationOnce(async () => new Response('sealed', { status: 200 }));
    const b = await api.downloadBackup('a b.bak');
    expect(await b.text()).toBe('sealed');
    expect(fetchMock.mock.calls[1]![0]).toBe('/api/v1/backups/a%20b.bak');
    expect(init(1).headers['X-CSRF-Token']).toBeUndefined();
  });
});

describe('parseError', () => {
  it('reads {"error"} and strips the marker', () => {
    const e = parseError(403, { error: 'set up two-factor authentication first [enroll]' });
    expect(e.reason).toBe('enroll');
    expect(e.message).toBe('set up two-factor authentication first');
    expect(parseError(401, { error: 'enter your two-factor code [mfa]' }).reason).toBe('mfa');
  });
  it('falls back to text, status text, then a generic message', () => {
    expect(parseError(500, 'boom').message).toBe('boom');
    expect(parseError(502, undefined, 'Bad Gateway').message).toBe('Bad Gateway');
    expect(parseError(500, {}).message).toBe('request failed (500)');
  });
  it('keeps 409 and 422 messages intact', () => {
    expect(parseError(409, { error: 'conflict: base 3, now 4' })).toMatchObject({ status: 409, reason: null, message: 'conflict: base 3, now 4' });
  });
});

describe('configSchema', () => {
  it('is fetched once and kept, and a failure is not cached', async () => {
    fetchMock.mockImplementationOnce(async () => json(500, { error: 'boom' }));
    await expect(api.configSchema()).rejects.toBeInstanceOf(ApiError);
    fetchMock.mockImplementation(async () => json(200, { type: 'object' }));
    const a = await api.configSchema();
    const b = await api.configSchema();
    expect(a).toEqual({ type: 'object' });
    expect(b).toBe(a);
    expect(fetchMock.mock.calls.filter((c) => c[0] === '/api/v1/config/schema')).toHaveLength(2);
    expect(init().method).toBe('GET');
    expect(init().headers['X-CSRF-Token']).toBeUndefined();
  });
});

describe('basicAuthHash', () => {
  it('posts the password with the CSRF token and returns the hash', async () => {
    setCsrfToken('tok');
    fetchMock.mockImplementation(async () => json(200, { hash: '$2b$12$x' }));
    expect(await api.basicAuthHash('a long password')).toEqual({ hash: '$2b$12$x' });
    expect(fetchMock.mock.calls.at(-1)![0]).toBe('/api/v1/config/basic-auth-hash');
    expect(init().method).toBe('POST');
    expect(init().headers['X-CSRF-Token']).toBe('tok');
    expect(JSON.parse(init().body as string)).toEqual({ password: 'a long password' });
  });
});

describe('errorPagePreview', () => {
  it('posts the page with the CSRF token and names the frame address', async () => {
    setCsrfToken('tok');
    fetchMock.mockImplementation(async () => json(200, { id: 'abc', request_id: 'r1', expires_in: 120 }));
    expect(await api.errorPagePreview('<p>x</p>', 503, 'example.com')).toEqual({ id: 'abc', request_id: 'r1', expires_in: 120 });
    expect(fetchMock.mock.calls.at(-1)![0]).toBe('/api/v1/error-pages/preview');
    expect(init().method).toBe('POST');
    expect(init().headers['X-CSRF-Token']).toBe('tok');
    expect(JSON.parse(init().body as string)).toEqual({ html: '<p>x</p>', status: 503, host: 'example.com' });
    expect(errorPagePreviewUrl('abc')).toBe('/api/v1/error-pages/preview/abc');
    expect(errorPagePreviewUrl('a/b?c')).toBe('/api/v1/error-pages/preview/a%2Fb%3Fc');
  });
});

describe('Doctor diagnostics', () => {
  it('keeps domain, finding selector and confirmation in separate CSRF-protected requests', async () => {
    fetchMock.mockImplementation(async () => json(200, {}));
    setCsrfToken('session');
    const finding = { base: 3, id: 'CFG-004', subject: 'route www' };
    await api.doctorRun();
    await api.doctorRun('www.example.org');
    await api.doctorPreview(finding);
    await api.doctorApply(finding, 'proof');
    expect(fetchMock.mock.calls.map(([url]) => url)).toEqual(['run', 'run', 'preview', 'apply'].map((op) => '/api/v1/doctor/' + op));
    for (const i of [0, 1, 2, 3]) {
      expect(init(i).method).toBe('POST');
      expect(init(i).headers['X-CSRF-Token']).toBe('session');
    }
    expect(init(0).body).toBe('{}');
    expect(init(1).body).toBe(JSON.stringify({ domain: 'www.example.org' }));
    expect(init(2).body).toBe(JSON.stringify(finding));
    expect(init(3).body).toBe(JSON.stringify({ ...finding, digest: 'proof', confirm: true }));
  });

  it('surfaces stale previews without automatically retrying', async () => {
    fetchMock.mockResolvedValueOnce(json(409, { error: 'Changed' }));
    await expect(api.doctorApply({ base: 1, id: 'CFG-004', subject: 'route' }, 'old')).rejects.toMatchObject({ status: 409 });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});
