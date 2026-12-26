import { describe, expect, it } from 'vitest';
import { acmeCertToForm, acmeToForm, directoryChoice, dnsServerProblem, dnsSummary, emailProblem, emailToMailto, formToAcme, formToAcmeCert, LETSENCRYPT, LETSENCRYPT_STAGING, mailtoToEmail, validateAcme, validateAcmeCert } from './acme';
import type { Item } from './gwconfig';

const acme = { directory_url: LETSENCRYPT, agree_to_terms: true, contact: ['mailto:ops@example.com'], storage_dir: '/var/lib/gw/acme', renew_before_days: 20, dns_provider: { provider: 'cloudflare', api_token_file: '/etc/cf', zone: 'example.com', propagation_seconds: 20, propagation_check: { resolvers: ['1.1.1.1:53'], nameserver_port: 53, future: 1 } }, certificates: [{ name: 'main', hosts: ['example.com'] }], extra: true };

describe('contacts', () => {
  it('converts email and mailto', () => {
    expect(emailToMailto(' a@b.com ')).toBe('mailto:a@b.com');
    expect(mailtoToEmail('mailto:a@b.com')).toBe('a@b.com');
    expect(mailtoToEmail('a@b.com')).toBe('a@b.com');
  });
  it('checks emails like the server', () => {
    expect(emailProblem('ops@example.com')).toBeNull();
    expect(emailProblem('ops')).not.toBeNull();
    expect(emailProblem('@example.com')).not.toBeNull();
    expect(emailProblem('a@localhost')).not.toBeNull();
    expect(emailProblem('a@Example.com')).not.toBeNull();
    expect(emailProblem('a,b@example.com')).not.toBeNull();
  });
});

describe('directory', () => {
  it('recognises presets', () => {
    expect(directoryChoice(LETSENCRYPT)).toBe('letsencrypt');
    expect(directoryChoice(LETSENCRYPT_STAGING)).toBe('staging');
    expect(directoryChoice('https://ca.internal/dir')).toBe('custom');
  });
});

describe('settings form', () => {
  it('starts from sensible blanks', () => {
    const f = acmeToForm(null);
    expect(f).toMatchObject({ directory_choice: 'letsencrypt', agree: false, dns: 'none', renew_before_days: '' });
  });
  it('reads the document', () => {
    const f = acmeToForm(acme);
    expect(f).toMatchObject({ contacts: 'ops@example.com', dns: 'provider', renew_before_days: '20' });
    expect(f.provider).toMatchObject({ kind: 'cloudflare', api_token_file: '/etc/cf', zone: 'example.com', propagation_seconds: '20' });
    expect(f.provider_check).toMatchObject({ enabled: true, resolvers: '1.1.1.1:53', port: '53' });
  });
  it('round-trips and keeps unknown fields and the certificates', () => {
    const out = formToAcme(acme, acmeToForm(acme));
    expect(out).toEqual(acme);
  });
  it('creates a new section with an empty certificate list', () => {
    const f = { ...acmeToForm(null), agree: true, storage_dir: '/s', contacts: 'a@b.com\nc@d.org' };
    expect(formToAcme(null, f)).toEqual({ directory_url: LETSENCRYPT, agree_to_terms: true, contact: ['mailto:a@b.com', 'mailto:c@d.org'], storage_dir: '/s', certificates: [] });
  });
  it('switches the DNS method and drops the other', () => {
    const f = { ...acmeToForm(acme), dns: 'hook' as const, hook: { endpoint: 'https://dns.example.com/h', username: 'u', password_file: '/p', propagation_seconds: '' } };
    const out = formToAcme(acme, f);
    expect('dns_provider' in out).toBe(false);
    expect(out.dns_hook).toEqual({ endpoint: 'https://dns.example.com/h', username: 'u', password_file: '/p' });
    expect('dns_hook' in formToAcme(acme, { ...f, dns: 'none' })).toBe(false);
  });
  it('uses the staging URL and a custom one', () => {
    expect(formToAcme(null, { ...acmeToForm(null), directory_choice: 'staging' }).directory_url).toBe(LETSENCRYPT_STAGING);
    expect(formToAcme(null, { ...acmeToForm(null), directory_choice: 'custom', directory_url: ' https://ca/x ' }).directory_url).toBe('https://ca/x');
  });
  it('drops zone_id when the provider is not cloudflare', () => {
    const f = acmeToForm(acme);
    f.provider.zone_id = 'abc';
    f.provider.kind = 'hetzner';
    expect('zone_id' in (formToAcme(acme, f).dns_provider as object)).toBe(false);
  });
});

describe('validateAcme', () => {
  const ok = () => ({ ...acmeToForm(acme) });
  it('accepts a valid form', () => {
    expect(validateAcme(ok())).toEqual({});
  });
  it('requires terms, storage and valid contacts', () => {
    const f = { ...acmeToForm(null), contacts: 'nope' };
    const e = validateAcme(f);
    expect(e.agree).toBeDefined();
    expect(e.storage_dir).toBeDefined();
    expect(e.contacts).toBeDefined();
    expect(validateAcme({ ...f, contacts: 'a@b.com\nb@b.com\nc@b.com\nd@b.com\ne@b.com' }).contacts).toMatch(/At most 4/);
  });
  it('checks directory, renewal and paths', () => {
    const f = { ...ok(), directory_choice: 'custom' as const, directory_url: 'http://x', renew_before_days: '61', ca_bundle: 'rel' };
    const e = validateAcme(f);
    expect(Object.keys(e).sort()).toEqual(['ca_bundle', 'directory_url', 'renew']);
  });
  it('checks the DNS provider', () => {
    const f = ok();
    f.provider = { ...f.provider, api_token_file: 'rel', zone: 'Bad_Zone', api_url: 'http://example.com', propagation_seconds: '999' };
    const e = validateAcme(f);
    expect(e.token_file).toBeDefined();
    expect(e.zone).toBeDefined();
    expect(e.api_url).toBeDefined();
    expect(e.prop_seconds).toBeDefined();
    f.provider.api_url = 'http://127.0.0.1:9000';
    expect(validateAcme(f).api_url).toBeUndefined();
  });
  it('knows an own name server and acme-dns', () => {
    const f = ok();
    f.provider = { ...f.provider, kind: 'rfc2136', server: '', api_url: 'left over' };
    expect(validateAcme(f).server).toMatch(/Required/);
    for (const s of ['ns1.example.com', 'ns1.example.com:5353', '192.0.2.1', '192.0.2.1:54', '2001:db8::1', '[2001:db8::1]:54']) expect([s, dnsServerProblem(s)]).toEqual([s, null]);
    for (const s of ['ns1:0', 'ns1:x', 'ns1:', 'a b', 'https://ns1.example.com', '1.2.3', '[2001:db8::1', 'x:1:2']) expect([s, dnsServerProblem(s)]).not.toEqual([s, null]);
    f.provider.server = ' ns1.example.com ';
    expect(validateAcme(f).api_url).toBeUndefined();
    const own = formToAcme(acme, f).dns_provider as Item;
    expect(own).toMatchObject({ provider: 'rfc2136', server: 'ns1.example.com' });
    expect('api_url' in own).toBe(false);
    f.provider = { ...f.provider, kind: 'acme_dns', api_url: '', zone: 'example.com' };
    expect(validateAcme(f).api_url).toMatch(/Required/);
    f.provider.api_url = 'https://auth.example.org';
    expect(validateAcme(f).api_url).toBeUndefined();
    const dns = formToAcme(acme, f).dns_provider as Item;
    expect(dns).toMatchObject({ provider: 'acme_dns', api_url: 'https://auth.example.org' });
    expect('server' in dns || 'zone' in dns).toBe(false);
    expect(dnsSummary({ dns_provider: dns })).toMatch(/acme-dns/);
  });
  it('checks the propagation check lists', () => {
    const f = ok();
    f.provider_check = { enabled: true, resolvers: 'dns.google:53', nameservers: '', port: '0' };
    f.provider.propagation_seconds = '0';
    const e = validateAcme(f);
    expect(e.resolvers).toBeDefined();
    expect(e.port).toBeDefined();
    expect(e.prop_seconds).toBeDefined();
  });
  it('checks the DNS hook', () => {
    const f = { ...ok(), dns: 'hook' as const, hook: { endpoint: 'https://u:p@h/x', username: 'a:b', password_file: 'x', propagation_seconds: '' } };
    const e = validateAcme(f);
    expect(Object.keys(e).sort()).toEqual(['endpoint', 'password_file', 'username']);
  });
});

describe('managed certificates', () => {
  const ctx = { otherNames: ['a'], fileNames: ['f'], fileHosts: ['file.com'], otherHosts: ['other.com'], dnsConfigured: false, hasHttpListener: true, hasTlsListener: true, hasPeers: false };
  const form = (o = {}) => ({ name: 'n', hosts: ['x.com'], challenge: 'http-01' as const, ...o });
  it('accepts a valid certificate', () => {
    expect(validateAcmeCert(form(), ctx)).toEqual({ name: undefined });
  });
  it('checks names and host clashes', () => {
    expect(validateAcmeCert(form({ name: 'a' }), ctx).name).toBeDefined();
    expect(validateAcmeCert(form({ name: 'f' }), ctx).name).toBeDefined();
    expect(validateAcmeCert(form({ hosts: ['file.com'] }), ctx).hosts).toMatch(/another certificate/);
    expect(validateAcmeCert(form({ hosts: ['other.com'] }), ctx).hosts).toMatch(/another certificate/);
    expect(validateAcmeCert(form({ hosts: [] }), ctx).hosts).toBeDefined();
    expect(validateAcmeCert(form({ hosts: ['a.com', 'a.com'] }), ctx).hosts).toMatch(/twice/);
  });
  it('allows wildcards only with dns-01', () => {
    expect(validateAcmeCert(form({ hosts: ['*.x.com'] }), ctx).hosts).toMatch(/dns-01/);
    const dns = { ...ctx, dnsConfigured: true };
    expect(validateAcmeCert(form({ hosts: ['*.x.com'], challenge: 'dns-01' }), dns).hosts).toBeUndefined();
    expect(validateAcmeCert(form({ hosts: ['10.0.0.1'] }), ctx).hosts).toBeDefined();
  });
  it('needs the matching infrastructure', () => {
    expect(validateAcmeCert(form({ challenge: 'dns-01' }), ctx).challenge).toMatch(/provider or hook/);
    expect(validateAcmeCert(form(), { ...ctx, hasHttpListener: false }).challenge).toMatch(/http listener/);
    const tls = form({ challenge: 'tls-alpn-01' });
    expect(validateAcmeCert(tls, { ...ctx, hasHttpListener: false }).challenge).toBeUndefined();
    expect(validateAcmeCert(tls, { ...ctx, hasTlsListener: false }).challenge).toMatch(/https listener/);
    expect(validateAcmeCert(tls, { ...ctx, hasPeers: true }).challenge).toMatch(/several nodes/);
    expect(validateAcmeCert({ ...tls, hosts: ['*.x.com'] }, ctx).hosts).toMatch(/dns-01/);
  });
  it('converts forms and keeps unknown fields', () => {
    const item = { name: 'n', hosts: ['x.com'], challenge: 'dns-01', future: 1 };
    expect(acmeCertToForm(item)).toEqual({ name: 'n', hosts: ['x.com'], challenge: 'dns-01' });
    expect(formToAcmeCert(item, { name: 'n', hosts: ['y.com'], challenge: 'http-01' })).toEqual({ name: 'n', hosts: ['y.com'], challenge: 'http-01', future: 1 });
    expect(acmeCertToForm(null).challenge).toBe('http-01');
    expect(acmeCertToForm(null, 'tls-alpn-01').challenge).toBe('tls-alpn-01');
    // One that is there keeps its own, also the one it does not name.
    expect(acmeCertToForm({ name: 'n', challenge: 'tls-alpn-01' }).challenge).toBe('tls-alpn-01');
    expect(acmeCertToForm({ name: 'n' }, 'tls-alpn-01').challenge).toBe('http-01');
  });
  it('summarises DNS', () => {
    expect(dnsSummary(acme)).toBe('Provider Cloudflare');
    expect(dnsSummary({ dns_hook: { endpoint: 'https://h' } })).toBe('Hook https://h');
    expect(dnsSummary({})).toMatch(/no wildcards/);
  });
});
