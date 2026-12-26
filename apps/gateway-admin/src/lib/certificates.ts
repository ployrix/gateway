// The gateway's certificate inventory (`GET /certificates`) and PEM imports
// (`POST /certificates/import`, a plan applied with `base` like the domain wizard).
import { DIRECTORIES } from './acme';
import type { ConfigPlan } from './domains';

export interface ParsedCertificate {
  names: string[];
  issuer: string;
  not_before_unix: number;
  not_after_unix: number;
  self_signed: boolean;
}

export interface CertInfo {
  name: string;
  source: 'file' | 'acme';
  hosts: string[];
  default: boolean;
  cert_path?: string;
  certificate?: ParsedCertificate;
  problem?: string;
  /** `reorder_pending`: issued by another ACME directory than the configured one, served until the new one is issued. */
  acme_state?: 'valid' | 'pending' | 'reorder_pending' | 'failing';
  /** The ACME directory the stored certificate was issued by. */
  acme_directory?: string;
  last_error?: string;
  next_attempt_unix?: number;
}

export interface ImportRequest {
  name: string;
  cert_pem: string;
  key_pem: string;
  hosts?: string[];
  default?: boolean;
}

export interface ImportPlan extends ConfigPlan {
  certificate: ParsedCertificate;
}

export type CertState = 'ok' | 'expiring' | 'expired' | 'reorder pending' | 'problem' | 'pending' | 'unknown';

/** One word for a certificate (same rules as the terminal's Certificates screen). */
export function certificateState(c: CertInfo, nowUnix: number): CertState {
  if (c.problem || c.acme_state === 'failing') return 'problem';
  const end = c.certificate?.not_after_unix;
  if (end === undefined) return c.acme_state === 'pending' ? 'pending' : 'unknown';
  if (end <= nowUnix) return 'expired';
  if (c.acme_state === 'reorder_pending') return 'reorder pending';
  return end - nowUnix < 14 * 86_400 ? 'expiring' : 'ok';
}

export const stateTone: Record<CertState, 'ok' | 'warn' | 'bad' | 'neutral'> = {
  ok: 'ok',
  expiring: 'warn',
  expired: 'bad',
  'reorder pending': 'warn',
  problem: 'bad',
  pending: 'neutral',
  unknown: 'neutral',
};

/** A known directory's name (Let's Encrypt production or staging), else the URL itself. */
export function directoryName(url: string): string {
  return DIRECTORIES.find((d) => d.url !== '' && d.url === url)?.label ?? url;
}

const NAME = /^[a-z0-9_-][a-z0-9._-]{0,63}$/;
export const MAX_PEM = 64 * 1024;

/** What is said at the field for the private key. `gone`: the gateway has it, and the page dropped it. */
export function keyHint(gone: boolean): string {
  return gone
    ? 'The gateway has the key now, and it is gone from this page. After a change, paste or choose it again.'
    : 'Sent once to the gateway over this session; it is never shown again.';
}

/** The request, or a message saying what is wrong. The server checks the pair itself. */
export function importRequest(f: { name: string; certPem: string; keyPem: string; hosts: string; isDefault: boolean }): ImportRequest | string {
  const name = f.name.trim();
  if (!NAME.test(name)) return 'Name: 1 to 64 of a-z, 0-9, "-", "_" and ".", not starting with ".".';
  const cert_pem = f.certPem.trim();
  const key_pem = f.keyPem.trim();
  if (!cert_pem.includes('-----BEGIN CERTIFICATE-----')) return 'Paste or choose the certificate (PEM, BEGIN CERTIFICATE).';
  if (!/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(key_pem)) return 'Paste or choose the private key (PEM, BEGIN … PRIVATE KEY).';
  if (cert_pem.length > MAX_PEM || key_pem.length > MAX_PEM) return 'Certificate and key are at most 64 KiB each.';
  const hosts = f.hosts.split(/[\s,]+/).map((h) => h.trim().toLowerCase()).filter(Boolean);
  const r: ImportRequest = { name, cert_pem: `${cert_pem}\n`, key_pem: `${key_pem}\n` };
  if (hosts.length) r.hosts = hosts;
  if (f.isDefault) r.default = true;
  return r;
}
