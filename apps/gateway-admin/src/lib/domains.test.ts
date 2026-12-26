import { describe, expect, it } from 'vitest';
import { LETSENCRYPT, LETSENCRYPT_STAGING } from './acme';
import type { CertInfo } from './certificates';
import { domainRequest, hasPages, inTheWay, panelRoutes, readiness, servedLine, siteUpstreams, type DomainForm, type Readiness } from './domains';

const base: DomainForm = { domain: ' Example.com. ', canonical: 'auto', https: true, redirectStatus: 308, place: { upstream: 'app' } };

describe('domainRequest', () => {
  it('sends the name as typed and an existing upstream', () => {
    expect(domainRequest(base)).toEqual({ domain: 'Example.com.', canonical: 'auto', https: true, redirect_status: 308, upstream: 'app' });
  });
  it('sends a new target instead of an upstream', () => {
    expect(domainRequest({ ...base, place: { target: ' 3000 ' } })).toMatchObject({ target: '3000' });
  });
  it('sends another website and what goes along to it', () => {
    const r = domainRequest({ ...base, place: { website: ' https://new.example ', keep: 'path' } });
    expect(r).toEqual({ domain: 'Example.com.', canonical: 'auto', https: true, redirect_status: 308, redirect_to: 'https://new.example', keep: 'path' });
    expect(domainRequest({ ...base, place: { website: 'https://new.example', keep: 'none' } })).toMatchObject({ keep: 'none' });
  });
  it('leaves what goes along to one page to the server', () => {
    const r = domainRequest({ ...base, place: { website: 'https://new.example/welcome', keep: 'path' } });
    expect(r).toMatchObject({ redirect_to: 'https://new.example/welcome' });
    expect(r).not.toHaveProperty('keep');
  });
  it('refuses a form without a place to go, a domain or a known status', () => {
    expect(typeof domainRequest({ ...base, place: { target: ' ' } })).toBe('string');
    expect(typeof domainRequest({ ...base, place: { website: '', keep: 'path' } })).toBe('string');
    expect(typeof domainRequest({ ...base, domain: ' ' })).toBe('string');
    expect(typeof domainRequest({ ...base, redirectStatus: 303 })).toBe('string');
  });
  it('turns certificates on only for whoever agreed to the terms', () => {
    const acme = { agreed: false, email: ' me@example.com ', staging: false };
    expect(domainRequest({ ...base, acme })).not.toHaveProperty('acme');
    expect(domainRequest({ ...base, acme: { ...acme, agreed: true } })).toMatchObject({ acme: { agree_to_terms: true, email: 'me@example.com', staging: false } });
    expect(domainRequest({ ...base, https: false, acme })).not.toHaveProperty('acme');
  });
});

describe('hasPages', () => {
  it('tells a website from one of its pages', () => {
    for (const site of ['new.example', ' https://new.example/ ', 'http://new.example:8080', 'HTTPS://New.example', '']) expect(hasPages(site), site).toBe(true);
    for (const page of ['new.example/welcome', 'https://new.example/a/', 'https://new.example/?lang=en', 'https://new.example#top']) expect(hasPages(page), page).toBe(false);
  });
  it('takes a ? or # with nothing after it for no part of the address', () => {
    for (const [typed, sent] of [['new.example?', 'new.example'], ['https://new.example/#', 'https://new.example/'], ['new.example/?#', 'new.example/']] as const) {
      expect(hasPages(typed), typed).toBe(true);
      // The server takes such an address for that of one page, where no path can be kept.
      expect(domainRequest({ ...base, place: { website: typed, keep: 'path' } }), typed).toMatchObject({ redirect_to: sent, keep: 'path' });
    }
    expect(domainRequest({ ...base, place: { website: 'new.example/a?b=1#', keep: 'path' } })).toMatchObject({ redirect_to: 'new.example/a?b=1#' });
    expect(hasPages('new.example??')).toBe(false);
  });
});

describe("the panel's own route", () => {
  const doc = {
    upstreams: [{ id: 'ployrix-admin-panel', tenant: 'system' }, { id: 'app', tenant: 't' }],
    routes: [{ id: 'ployrix-admin-panel', tenant: 'system' }],
  };
  it('is neither a place for a new domain nor a site', () => {
    expect(siteUpstreams(doc)).toEqual(['app']);
    expect(siteUpstreams(null)).toEqual([]);
    expect(panelRoutes({ routes: [...doc.routes, { id: 'shop', tenant: 't' }] })).toBe(1);
    expect(panelRoutes(null)).toBe(0);
  });
});

describe('readiness', () => {
  const cert = (hosts: string[], more: Partial<CertInfo> = {}): CertInfo => ({ name: 'c', source: 'acme', hosts, default: false, ...more });
  const issued = (names: string[], end = 2000) => ({ certificate: { names, issuer: 'x', not_before_unix: 0, not_after_unix: end, self_signed: false } });

  it('waits until every name has a certificate that still holds', () => {
    const names = ['example.com', 'www.example.com'];
    expect(readiness(names, [], 1000)).toEqual({ state: 'waiting', names });
    expect(readiness(names, [cert(names, { acme_state: 'pending' })], 1000)).toEqual({ state: 'waiting', names });
    // Served until the new one with both names is there.
    expect(readiness(names, [cert(names, issued(['example.com']))], 1000)).toEqual({ state: 'waiting', names: ['www.example.com'] });
    expect(readiness(names, [cert(names, issued(names, 900))], 1000)).toEqual({ state: 'waiting', names });
    expect(readiness(names, [cert(names, issued(names))], 1000)).toEqual({ state: 'ready', proven: true, distrusted: [] });
  });
  it('takes a wildcard for the names one level below it', () => {
    const wild = [cert(['*.example.com'], issued(['*.example.com']))];
    expect(readiness(['app.example.com'], wild, 1000).state).toBe('ready');
    expect(readiness(['example.com'], wild, 1000).state).toBe('waiting');
    expect(readiness(['a.b.example.com'], wild, 1000).state).toBe('waiting');
  });
  it('gives the reason of a refusal', () => {
    const refused = cert(['example.com'], { acme_state: 'failing', last_error: 'no A record', next_attempt_unix: 1500 });
    expect(readiness(['example.com'], [refused], 1000)).toEqual({ state: 'failing', names: ['example.com'], error: 'no A record', file: false, next: 1500 });
  });
  it('says which of the names has none', () => {
    const names = ['example.com', 'www.example.com'];
    const there = cert(['example.com'], { acme_state: 'valid', ...issued(['example.com']) });
    const www = (more: Partial<CertInfo>) => cert(['www.example.com'], more);
    const refused = { acme_state: 'failing' as const, last_error: 'order is Invalid after validation' };
    expect(readiness(names, [there, www({ acme_state: 'pending' })], 1000)).toEqual({ state: 'waiting', names: ['www.example.com'] });
    expect(readiness(names, [there, www(refused)], 1000)).toMatchObject({ state: 'failing', names: ['www.example.com'], error: 'order is Invalid after validation' });
    // One that is only on its way is not among those that were refused.
    expect(readiness(names, [cert(['example.com'], { acme_state: 'pending' }), www(refused)], 1000)).toMatchObject({ state: 'failing', names: ['www.example.com'] });
    // Two refused for one reason, and for a reason each.
    expect(readiness(names, [cert(['example.com'], refused), www(refused)], 1000)).toMatchObject({ names, error: 'order is Invalid after validation' });
    expect(readiness(names, [cert(['example.com'], { ...refused, last_error: 'no A record' }), www(refused)], 1000)).toMatchObject({ names, error: 'example.com: no A record\nwww.example.com: order is Invalid after validation' });
  });
  it('does not wait for a certificate from a file that is over, cannot be read or is for other names', () => {
    const file = (more: Partial<CertInfo>) => cert(['*.example.com'], { source: 'file', name: 'wild', ...more });
    const ask = (...certs: CertInfo[]) => readiness(['shop.example.com'], certs, 1000);
    expect(ask(file(issued(['*.example.com'], 900)))).toMatchObject({ state: 'failing', names: ['shop.example.com'], file: true, error: expect.stringMatching(/^Certificate wild expired on /) });
    expect(ask(file({ problem: '/etc/tls/wild.pem: Permission denied' }))).toMatchObject({ state: 'failing', file: true, error: '/etc/tls/wild.pem: Permission denied' });
    expect(ask(file(issued(['other.example.com'])))).toMatchObject({ state: 'failing', file: true, error: 'Certificate wild does not name shop.example.com.' });
    expect(ask(file(issued(['*.example.com'])))).toEqual({ state: 'ready', proven: false, distrusted: [] });
    // One the gateway gets by itself may still come.
    expect(ask(file(issued(['*.example.com'], 900)), cert(['shop.example.com'], { acme_state: 'pending' })).state).toBe('waiting');
    // A gateway built without automatic certificates cannot say what is in the file.
    expect(ask(file({}))).toEqual({ state: 'ready', proven: false, distrusted: [] });
  });
  it('judges the certificate that visitors get: one for exactly this name comes before a wildcard', () => {
    const ask = (...certs: CertInfo[]) => readiness(['shop.example.com'], certs, 1000);
    const wild = (end: number) => cert(['*.example.com'], { source: 'file', name: 'wild', ...issued(['*.example.com'], end) });
    const own = (more: Partial<CertInfo>) => cert(['shop.example.com'], { name: 'own', ...more });
    const over = issued(['shop.example.com'], 900);
    // The wildcard still holds, but nobody gets it.
    expect(ask(wild(2000), own({ source: 'file', ...over }))).toMatchObject({ state: 'failing', names: ['shop.example.com'], file: true, error: expect.stringMatching(/^Certificate own expired on /) });
    expect(ask(wild(2000), own({ acme_state: 'pending', ...over })).state).toBe('waiting');
    expect(ask(wild(2000), own({ acme_state: 'failing', last_error: 'no A record', ...over }))).toMatchObject({ state: 'failing', file: false, error: 'no A record' });
    // Nor does it matter that the wildcard is over.
    expect(ask(wild(900), own({ source: 'file', ...issued(['shop.example.com']) })).state).toBe('ready');
    // One that is not there yet serves nobody: the wildcard does until it comes.
    expect(ask(wild(2000), own({ acme_state: 'pending' })).state).toBe('ready');
    expect(ask(wild(900), own({ acme_state: 'failing', last_error: 'no A record' }))).toMatchObject({ state: 'failing', file: false, error: 'no A record' });
  });
  it('takes no certificate that is not valid yet', () => {
    const early = { certificate: { ...issued(['example.com']).certificate, not_before_unix: 1500 } };
    expect(readiness(['example.com'], [cert(['example.com'], { source: 'file', name: 'next', ...early })], 1000)).toMatchObject({ state: 'failing', file: true, error: expect.stringMatching(/^Certificate next is not valid before /) });
    expect(readiness(['example.com'], [cert(['example.com'], { acme_state: 'valid', ...early })], 1000).state).toBe('waiting');
    expect(readiness(['example.com'], [cert(['example.com'], { acme_state: 'valid', ...early })], 1500).state).toBe('ready');
  });
  it('says which certificates browsers do not trust', () => {
    const both = ['example.com', 'www.example.com'];
    const from = (name: string, more: Partial<CertInfo>, read: object = {}) => cert([name], { acme_state: 'valid', ...more, certificate: { ...issued([name]).certificate, ...read } });
    const ask = (...certs: CertInfo[]) => readiness(both, certs, 1000);
    const real = { acme_directory: LETSENCRYPT };
    const test = { acme_directory: LETSENCRYPT_STAGING };
    expect(ask(from('example.com', real), from('www.example.com', real))).toEqual({ state: 'ready', proven: true, distrusted: [] });
    expect(ask(from('example.com', test), from('www.example.com', test))).toMatchObject({ state: 'ready', distrusted: ['Browsers do not trust the certificate for example.com and www.example.com: it is a test certificate'] });
    // Where the directory is not known, and for one from a file, the issuer's name tells.
    expect(ask(from('example.com', real), from('www.example.com', {}, { issuer: "O=(STAGING) Let's Encrypt, CN=(STAGING) Ersatz Edamame E1" }))).toMatchObject({ distrusted: ['Browsers do not trust the certificate for www.example.com: it is a test certificate'] });
    const own = { source: 'file' as const, acme_state: undefined };
    expect(ask(from('example.com', own, { self_signed: true }), from('www.example.com', test))).toMatchObject({
      distrusted: ['Browsers do not trust the certificate for example.com: it is self-signed', 'Browsers do not trust the certificate for www.example.com: it is a test certificate'],
    });
  });
  it('waits for the certificate that replaces a test one', () => {
    const test = (more: Partial<CertInfo>) => [cert(['example.com'], { acme_directory: LETSENCRYPT_STAGING, ...issued(['example.com']), ...more })];
    expect(readiness(['example.com'], test({ acme_state: 'reorder_pending' }), 1000).state).toBe('waiting');
    expect(readiness(['example.com'], test({ acme_state: 'failing', last_error: 'too many certificates' }), 1000)).toMatchObject({ state: 'failing', error: 'too many certificates' });
    // A trusted one from elsewhere does until then.
    expect(readiness(['example.com'], test({ acme_state: 'reorder_pending', acme_directory: 'https://acme.example/dir' }), 1000).state).toBe('ready');
  });
  it('knows that a name leads here only where the issuer looked', () => {
    const names = ['example.com', 'www.example.com'];
    const auto = (name: string, host = name) => cert([host], { name, acme_state: 'valid', ...issued([host]) });
    const proven = (certs: CertInfo[], doc?: Record<string, unknown>) => readiness(names, certs, 1000, doc);
    const [apex, www] = [auto('example.com'), auto('www.example.com')];
    expect(proven([apex, www])).toMatchObject({ proven: true });
    // Nobody looks where a file comes from, and a record in DNS is no look at the server.
    expect(proven([apex, { ...www, source: 'file' }])).toMatchObject({ state: 'ready', proven: false });
    const by = (challenge: string) => ({ acme: { certificates: [{ name: 'example.com', hosts: ['example.com'] }, { name: 'www.example.com', hosts: ['www.example.com'], challenge }] } });
    expect(proven([apex, www], by('dns-01'))).toMatchObject({ state: 'ready', proven: false });
    expect(proven([apex, www], by('tls-alpn-01'))).toMatchObject({ proven: true });
    const wild = auto('wild', '*.example.com');
    expect(proven([apex, wild], { acme: { certificates: [{ name: 'wild', hosts: ['*.example.com'], challenge: 'dns-01' }] } })).toMatchObject({ state: 'ready', proven: false });
  });
});

describe('a domain that is served', () => {
  const both = ['example.com', 'www.example.com'];
  const ready = (more: object = {}): Readiness => ({ state: 'ready', proven: true, distrusted: [], ...more });
  const said = (plan: { names?: string[]; url?: string; local_only?: boolean }, now: Readiness, warnings: string[] = []) => {
    const p = { names: ['example.com'], url: 'https://example.com/', ...plan };
    return [servedLine(p, now, inTheWay(p, now, warnings)), ...inTheWay(p, now, warnings)];
  };

  it('can be visited where its issuer found it and nothing speaks against it', () => {
    expect(said({}, ready())).toEqual(['example.com has a certificate and can be visited.']);
    expect(said({ names: both, local_only: false }, ready())).toEqual(['example.com and www.example.com have a certificate and can be visited.']);
  });
  it('is only said to be served where something is in the way, or nobody looked', () => {
    const served = 'The gateway serves example.com now, with a certificate.';
    expect(said({}, ready(), ['example.com has no address in DNS yet'])).toEqual([served, 'example.com has no address in DNS yet']);
    expect(said({ names: both }, ready(), ['www.example.com has no address in DNS yet'])[0]).toBe('The gateway serves example.com and www.example.com now, with a certificate.');
    expect(said({}, ready({ proven: false }))).toEqual([served]);
    expect(said({}, ready({ distrusted: ['Browsers do not trust it'] }))).toEqual([served, 'Browsers do not trust it']);
    expect(said({ local_only: true }, ready())).toEqual([served, "HTTPS listens on this machine's own address only: nobody else reaches it unless something here passes it on"]);
  });
  it('needs no certificate by plain HTTP, and nobody looked there', () => {
    const plain = { url: 'http://example.com/' };
    expect(said(plain, ready({ proven: false }))).toEqual(['The gateway serves example.com now.']);
    expect(said({ ...plain, local_only: true }, ready({ proven: false }))[1]).toMatch(/^Plain HTTP listens on this machine's own address only/);
  });
  it('keeps what is in the way on the screen while a certificate is waited for', () => {
    const p = { url: 'https://example.com/', local_only: true };
    expect(inTheWay(p, { state: 'waiting', names: ['example.com'] }, ['no address'])).toHaveLength(2);
  });
});
