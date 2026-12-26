import { describe, expect, it } from 'vitest';
import { LETSENCRYPT_STAGING } from './acme';
import { certificateState, directoryName, importRequest, keyHint, type CertInfo } from './certificates';

const now = 1_900_000_000;
const day = 86_400;
const cert = (end?: number, extra: Partial<CertInfo> = {}): CertInfo => ({
  name: 'c',
  source: 'file',
  hosts: ['a.example'],
  default: false,
  ...(end === undefined ? {} : { certificate: { names: ['a.example'], issuer: 'CN=R11', not_before_unix: 0, not_after_unix: end, self_signed: false } }),
  ...extra,
});

describe('issuing directory', () => {
  it('names Let\'s Encrypt staging and shows other directories as their URL', () => {
    expect(directoryName(LETSENCRYPT_STAGING)).toContain('staging');
    expect(directoryName('https://ca.example/dir')).toBe('https://ca.example/dir');
    expect(directoryName('')).toBe('');
  });
});

describe('certificate state', () => {
  it('puts problems first, then expiry', () => {
    expect(certificateState(cert(now + 90 * day), now)).toBe('ok');
    expect(certificateState(cert(now + 3 * day), now)).toBe('expiring');
    expect(certificateState(cert(now - 1), now)).toBe('expired');
    expect(certificateState(cert(now + 90 * day, { problem: 'unreadable' }), now)).toBe('problem');
    expect(certificateState(cert(now + 90 * day, { source: 'acme', acme_state: 'failing' }), now)).toBe('problem');
    expect(certificateState(cert(undefined, { source: 'acme', acme_state: 'pending' }), now)).toBe('pending');
    expect(certificateState(cert(now + 90 * day, { source: 'acme', acme_state: 'reorder_pending' }), now)).toBe('reorder pending');
    expect(certificateState(cert(now - 1, { source: 'acme', acme_state: 'reorder_pending' }), now)).toBe('expired');
    expect(certificateState(cert(), now)).toBe('unknown');
  });
});

describe('import request', () => {
  const pem = '-----BEGIN CERTIFICATE-----\nMII\n-----END CERTIFICATE-----';
  const key = '-----BEGIN PRIVATE KEY-----\nMII\n-----END PRIVATE KEY-----';
  it('builds the request with optional hosts and default', () => {
    expect(importRequest({ name: 'shop', certPem: pem, keyPem: key, hosts: '', isDefault: false })).toEqual({ name: 'shop', cert_pem: `${pem}\n`, key_pem: `${key}\n` });
    expect(importRequest({ name: 'shop', certPem: pem, keyPem: key, hosts: 'A.example, b.example\nc.example', isDefault: true })).toMatchObject({ hosts: ['a.example', 'b.example', 'c.example'], default: true });
  });
  it('says what is missing', () => {
    expect(importRequest({ name: '../x', certPem: pem, keyPem: key, hosts: '', isDefault: false })).toContain('Name');
    expect(importRequest({ name: 'x', certPem: 'nope', keyPem: key, hosts: '', isDefault: false })).toContain('certificate');
    expect(importRequest({ name: 'x', certPem: pem, keyPem: pem, hosts: '', isDefault: false })).toContain('private key');
    expect(importRequest({ name: 'x', certPem: pem + 'x'.repeat(70_000), keyPem: key, hosts: '', isDefault: false })).toContain('64 KiB');
  });
  it('says at the key field when the key left the page, and that a change needs it again', () => {
    expect(keyHint(false)).toBe('Sent once to the gateway over this session; it is never shown again.');
    expect(keyHint(true)).toBe('The gateway has the key now, and it is gone from this page. After a change, paste or choose it again.');
  });
});
