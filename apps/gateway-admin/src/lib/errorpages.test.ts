import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { brandingOf, brandingToSettings, dirProblem, errorPagesToForm, escapeHtml, fillPlaceholders, formToErrorPages, MAX_PAGE_BYTES, pageKeyProblem, PreviewSource, sampleFor, statusEntryProblem, utf8Bytes, validateErrorPages, type ErrorPagesForm } from './errorpages';
import { formToMiddlewares, middlewareSummary, middlewareToForm, validateMiddleware } from './middleware';

const form = (over: Partial<ErrorPagesForm> = {}): ErrorPagesForm => ({ on: true, status: [], pages: [], dir: '', intercept: false, ...over });

describe('keys and status entries', () => {
  it('accepts codes within 400-599 and the two classes as page keys', () => {
    for (const k of ['400', '404', '599', '4xx', '5xx']) expect(pageKeyProblem(k), k).toBeNull();
    for (const k of ['', '399', '600', '200', '4XX', '3xx', '40', '4040', ' 404', 'abc', '5xx ']) expect(pageKeyProblem(k), k).not.toBeNull();
  });
  it('accepts codes and ordered ranges as status entries', () => {
    for (const s of ['404', '500-599', '400-400', '400-599']) expect(statusEntryProblem(s), s).toBeNull();
    for (const s of ['599-500', '300', '600', '500-600', '399-404', '500-', '-500', '5xx', '500-550-599', '', ' 404']) expect(statusEntryProblem(s), s).not.toBeNull();
    expect(statusEntryProblem('599-500')).toMatch(/starts after/);
  });
  it('checks the directory', () => {
    expect(dirProblem('/srv/errors')).toBeNull();
    for (const d of ['srv/errors', '/srv/../etc', '/srv/./x', '/a/..', '/' + 'a'.repeat(1024), '/a\0b']) expect(dirProblem(d), d).not.toBeNull();
    // 1024 bytes exactly is fine; multi-byte characters count as bytes.
    expect(dirProblem('/' + 'a'.repeat(1023))).toBeNull();
    expect(dirProblem('/' + 'é'.repeat(512))).not.toBeNull();
  });
});

describe('validation', () => {
  it('is quiet when off and needs pages, a dir or intercept when on', () => {
    expect(validateErrorPages(form({ on: false }))).toEqual({});
    expect(validateErrorPages(form()).ep).toBeDefined();
    expect(validateErrorPages(form({ dir: '/srv/e' }))).toEqual({});
    expect(validateErrorPages(form({ pages: [{ key: '404', html: '<p>x</p>' }] }))).toEqual({});
    expect(validateErrorPages(form({ intercept: true, status: ['502'] }))).toEqual({});
  });
  it('needs status codes to intercept', () => {
    expect(validateErrorPages(form({ intercept: true })).ep_status).toMatch(/codes/);
    expect(validateErrorPages(form({ dir: '/x', status: ['599-500'] })).ep_status).toMatch(/599-500/);
    expect(validateErrorPages(form({ dir: '/x', status: Array.from({ length: 33 }, (_, i) => String(400 + i)) })).ep_status).toMatch(/32/);
  });
  it('checks each page: key, duplicates, empty', () => {
    const e = validateErrorPages(form({ pages: [{ key: '404', html: 'a' }, { key: '404', html: 'b' }, { key: '700', html: 'c' }, { key: '5xx', html: '  ' }, { key: '', html: '' }] }));
    expect(e['ep_page.0']).toBeUndefined();
    expect(e['ep_page.1']).toMatch(/twice/);
    expect(e['ep_page.2']).toMatch(/700/);
    expect(e['ep_page.3']).toMatch(/empty/);
    expect(e['ep_page.4']).toBeUndefined();
  });
  it('counts sizes in UTF-8 bytes', () => {
    expect(utf8Bytes('é€😀')).toBe(2 + 3 + 4);
    // 32768 two-byte characters are 64 KiB: allowed; one more is not.
    const ok = 'é'.repeat(MAX_PAGE_BYTES / 2);
    expect(validateErrorPages(form({ pages: [{ key: '404', html: ok }] }))).toEqual({});
    expect(validateErrorPages(form({ pages: [{ key: '404', html: ok + 'a' }] }))['ep_page.0']).toMatch(/65537 bytes/);
    // Nine pages of 64 KiB are more than 512 KiB in all.
    const pages = ['400', '401', '403', '404', '500', '502', '503', '504', '4xx'].map((key) => ({ key, html: 'a'.repeat(MAX_PAGE_BYTES) }));
    const e = validateErrorPages(form({ pages }));
    expect(e.ep_pages).toMatch(/512 KiB/);
    expect(validateErrorPages(form({ pages: pages.slice(0, 8) })).ep_pages).toBeUndefined();
  });
  it('checks the directory field', () => {
    expect(validateErrorPages(form({ dir: 'rel' })).ep_dir).toBeDefined();
  });
});

describe('document', () => {
  it('round-trips and omits empty fields', () => {
    const e = { status: ['404', '500-599'], pages: { '404': '<p>404</p>', '5xx': '<p>5xx</p>' }, dir: '/srv/errors', intercept_upstream: true };
    const f = errorPagesToForm(e);
    expect(f).toEqual({ on: true, status: ['404', '500-599'], pages: [{ key: '404', html: '<p>404</p>' }, { key: '5xx', html: '<p>5xx</p>' }], dir: '/srv/errors', intercept: true });
    expect(formToErrorPages(e, f)).toEqual(e);
    expect(formToErrorPages(null, form({ dir: ' /srv/e ' }))).toEqual({ dir: '/srv/e' });
    expect(formToErrorPages(e, form({ pages: [{ key: '404', html: 'x' }] }))).toEqual({ pages: { '404': 'x' } });
    expect(formToErrorPages(e, form({ on: false }))).toBeUndefined();
    expect(errorPagesToForm(null).on).toBe(false);
  });
  it('is part of the middlewares', () => {
    const mw = { errors: { pages: { '404': '<p>gone</p>' } } };
    const f = middlewareToForm(mw);
    expect(f.ep.pages).toEqual([{ key: '404', html: '<p>gone</p>' }]);
    expect(formToMiddlewares(mw, f)).toEqual(mw);
    expect(formToMiddlewares(mw, { ...f, ep: { ...f.ep, on: false } })).toBeUndefined();
    expect(middlewareSummary(mw)).toBe('error pages');
    expect(validateMiddleware({ ...f, ep: { ...f.ep, pages: [] } }).ep).toBeDefined();
    expect(middlewareToForm(null).ep.on).toBe(false);
  });
});

describe('preview', () => {
  it('fills placeholders with escaped values', () => {
    const html = '<h1>{{status}} {{reason}}</h1><p>{{request_id}} {{host}} {{other}}</p>';
    expect(fillPlaceholders(html, sampleFor('502'))).toBe('<h1>502 Bad Gateway</h1><p>a1b2c3d4 example.com {{other}}</p>');
    const out = fillPlaceholders('<p>{{host}}</p>', { status: 404, reason: 'Not "Found"', request_id: 'x&y', host: '<script>' });
    expect(out).toBe('<p>&lt;script&gt;</p>');
    expect(fillPlaceholders('{{reason}}{{request_id}}', { status: 404, reason: 'Not "Found"', request_id: "x&y'", host: '' })).toBe('Not &quot;Found&quot;x&amp;y&#39;');
    expect(escapeHtml(`<a href="x">'&'</a>`)).toBe('&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;');
  });
  it('picks sample codes by key', () => {
    expect(sampleFor('404')).toMatchObject({ status: 404, reason: 'Not Found' });
    expect(sampleFor('4xx')).toMatchObject({ status: 404 });
    expect(sampleFor('5xx')).toEqual({ status: 502, reason: 'Bad Gateway', request_id: 'a1b2c3d4', host: 'example.com' });
    expect(sampleFor('')).toMatchObject({ status: 502 });
    expect(sampleFor('599').reason).toBe('');
  });
});

describe('branding', () => {
  it('is on by default and omitted when on', () => {
    expect(brandingOf({})).toBe(true);
    expect(brandingOf({ error_pages: { branding: false } })).toBe(false);
    expect(brandingToSettings(undefined, true)).toBeUndefined();
    expect(brandingToSettings({ branding: false }, true)).toBeUndefined();
    expect(brandingToSettings(undefined, false)).toEqual({ branding: false });
  });
});

describe('PreviewSource', () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());
  const req = (html: string) => ({ html, status: 404, host: 'example.com' });

  it('asks once, after the wait, for the last change', async () => {
    const fetcher = vi.fn(async (r: { html: string }) => ({ id: `id-${r.html}`, request_id: 'r' }));
    const src = new PreviewSource(fetcher, 300);
    const got: string[] = [];
    src.request(req('a'), (p) => got.push(p.id), vi.fn());
    await vi.advanceTimersByTimeAsync(200);
    src.request(req('ab'), (p) => got.push(p.id), vi.fn());
    await vi.advanceTimersByTimeAsync(299);
    expect(fetcher).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    expect(fetcher).toHaveBeenCalledTimes(1);
    expect(fetcher).toHaveBeenCalledWith(req('ab'));
    expect(got).toEqual(['id-ab']);
  });

  it('drops an answer a newer request overtook, an answer after cancel, and reports an error once', async () => {
    let release: (v: { id: string; request_id: string }) => void = () => {};
    const slow = new Promise<{ id: string; request_id: string }>((r) => (release = r));
    const fetcher = vi.fn().mockReturnValueOnce(slow).mockRejectedValueOnce(new Error('page too big'));
    const src = new PreviewSource(fetcher, 10);
    const ok = vi.fn();
    const bad = vi.fn();
    src.request(req('a'), ok, bad);
    await vi.advanceTimersByTimeAsync(10);
    src.request(req('b'), ok, bad);
    await vi.advanceTimersByTimeAsync(10);
    release({ id: 'old', request_id: 'r' });
    await vi.runAllTimersAsync();
    expect(ok).not.toHaveBeenCalled();
    expect(bad).toHaveBeenCalledExactlyOnceWith('page too big');
    src.request(req('c'), ok, bad);
    src.cancel();
    await vi.runAllTimersAsync();
    expect(fetcher).toHaveBeenCalledTimes(2);
  });
});
