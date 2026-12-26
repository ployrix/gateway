// The domain wizard's request for `POST /domains/plan`. The plan itself
// (routes, redirects, certificate) is built by the server's engine, the same
// one the terminal and the CLI use; nothing here builds configuration.
import { LETSENCRYPT_STAGING } from './acme';
import type { CertInfo } from './certificates';
import { dateTime } from './format';
import { isObject, list, str, type Doc } from './gwconfig';

/** `auto`: the name as typed, and its www. twin leads to it. */
export type Canonical = 'auto' | 'www' | 'apex' | 'none';

/** What of a page's address goes along to another website: all of it (each page leads to the same one there), its query or nothing. */
export type Keep = 'path' | 'query' | 'none';

/** Where a domain leads: to an address (or a folder), an upstream that is there, or another website. */
export type Place = { target: string } | { upstream: string } | { website: string; keep: Keep };

export interface DomainForm {
  domain: string;
  canonical: Canonical;
  https: boolean;
  redirectStatus: number;
  place: Place;
  /** Set while automatic certificates are off: this domain turns them on. */
  acme?: { agreed: boolean; email: string; staging: boolean };
}

/** An account with Let's Encrypt, made with the first site that has HTTPS. */
export interface NewAcme { agree_to_terms: boolean; email: string; staging: boolean }

export interface DomainRequest {
  domain: string;
  canonical: Canonical;
  https: boolean;
  redirect_status: number;
  upstream?: string;
  target?: string;
  redirect_to?: string;
  keep?: Keep;
  acme?: NewAcme;
}

export interface DomainChange { path: string; op: 'added' | 'removed' | 'changed' }

/** A planned configuration, applied with the version it was made from. */
export interface ConfigPlan {
  version: number;
  document: Record<string, unknown>;
  notes: string[];
  changes: DomainChange[];
  valid: boolean;
  error: string | null;
  /** Why this account may not apply it. A domain that it may not add is refused without a plan. */
  refused?: string | null;
}

export interface DomainPlan extends ConfigPlan {
  /** What may keep visitors away: names without an address in DNS, a folder that cannot be read. */
  warnings: string[];
  /** The names it covers, the one that serves first. */
  names: string[];
  url: string;
  /** Whether its listeners are on this machine's own address only. */
  local_only?: boolean;
}

/** A plan with what it was asked with, to ask once more what DNS says. */
export interface PlannedDomain extends DomainPlan { request: DomainRequest }

export const statuses = [301, 302, 307, 308] as const;

/** The upstreams a new domain may lead to: all but the panel's own. */
export function siteUpstreams(doc: Doc | null): string[] {
  return list(doc ?? {}, 'upstreams').filter((u) => str(u, 'tenant') !== 'system').map((u) => str(u, 'id'));
}

/** How many routes are the panel's own. */
export function panelRoutes(doc: Doc | null): number {
  return list(doc ?? {}, 'routes').filter((r) => str(r, 'tenant') === 'system').length;
}

/** An address without a `?` or `#` that nothing follows: those would make it that of one page. */
const plainAddress = (website: string) => website.trim().replace(/^([^?#]*)\??#?$/, '$1');

/** Whether an address is a website, whose pages can be led to, and not that of one page. */
export function hasPages(website: string): boolean {
  return !/[/?#]./.test(plainAddress(website).replace(/^https?:\/\//i, ''));
}

/** The request, or a message saying what is missing. */
export function domainRequest(f: DomainForm): DomainRequest | string {
  const domain = f.domain.trim();
  if (!domain) return 'Enter a domain, for example example.com.';
  if (!(statuses as readonly number[]).includes(f.redirectStatus)) return 'Choose 301, 302, 307 or 308.';
  const r: DomainRequest = { domain, canonical: f.canonical, https: f.https, redirect_status: f.redirectStatus };
  if ('upstream' in f.place) {
    r.upstream = f.place.upstream;
  } else if ('target' in f.place) {
    r.target = f.place.target.trim();
    if (!r.target) return 'Enter the address of the application, for example 10.0.0.5:8080.';
  } else {
    r.redirect_to = plainAddress(f.place.website);
    if (!r.redirect_to) return 'Enter the address of the other website, for example https://example.com.';
    if (hasPages(r.redirect_to)) r.keep = f.place.keep;
  }
  // Without the agreement the server says whether it is needed: a certificate may be there already.
  if (f.https && f.acme?.agreed) r.acme = { agree_to_terms: true, email: f.acme.email.trim(), staging: f.acme.staging };
  return r;
}

export const opSign = { added: '+', removed: '−', changed: '~' } as const;

const covers = (pattern: string, name: string) => pattern === name || (pattern.startsWith('*.') && name.slice(name.indexOf('.')) === pattern.slice(1));

/** What is known of the certificates of a domain's names; `names` are those it is said of. */
export type Readiness =
  /** `proven`: whoever issued them found every name at this server. `distrusted`: what browsers hold against them. */
  | { state: 'ready'; proven: boolean; distrusted: string[] }
  | { state: 'waiting'; names: string[] }
  /** `file`: the certificate comes from a file, so the gateway does not get another one by itself. */
  | { state: 'failing'; names: string[]; error: string; file: boolean; next?: number };

/** What keeps a certificate that is there from serving a name; null when nothing does. */
function fault(c: CertInfo, name: string, nowUnix: number): string | null {
  const read = c.certificate;
  // A gateway built without automatic certificates does not look into the files.
  if (!read) return c.problem ?? null;
  if (read.not_after_unix <= nowUnix) return `Certificate ${c.name} expired on ${dateTime(read.not_after_unix)}.`;
  if (read.not_before_unix > nowUnix) return `Certificate ${c.name} is not valid before ${dateTime(read.not_before_unix)}.`;
  return read.names.some((n) => covers(n, name)) ? null : `Certificate ${c.name} does not name ${name}.`;
}

/** Why browsers do not trust a certificate, as far as it shows. */
function distrust(c: CertInfo): string | null {
  // The issuer's name tells it of one from a file, too.
  if (c.acme_directory === LETSENCRYPT_STAGING || c.certificate?.issuer.includes('(STAGING)')) return 'it is a test certificate';
  return c.certificate?.self_signed ? 'it is self-signed' : null;
}

/**
 * Whether the gateway has a certificate for every one of a domain's names yet. Judged is the one
 * that visitors get. `doc`: the configuration, which says how the issuers look at a name.
 */
export function readiness(names: string[], certs: CertInfo[], nowUnix: number, doc: Doc = {}): Readiness {
  const byDns = list(isObject(doc.acme) ? doc.acme : {}, 'certificates').filter((c) => str(c, 'challenge') === 'dns-01').map((c) => str(c, 'name'));
  const waiting: string[] = [];
  const failing: { name: string; error: string; file: boolean; next?: number }[] = [];
  const distrusted = new Map<string, string[]>();
  let proven = true;
  for (const name of names) {
    // The gateway takes one for exactly this name before a wildcard, also when it is over.
    const own = certs.filter((c) => c.hosts.includes(name));
    const mine = [...own, ...certs.filter((c) => !own.includes(c) && c.hosts.some((h) => covers(h, name)))];
    // One that it still has to get serves nobody: the next one does until then.
    const served = mine.find((c) => c.source === 'file' || c.certificate?.names.some((n) => covers(n, name)));
    if (served && fault(served, name, nowUnix) === null) {
      const why = distrust(served);
      // A test certificate that is about to be replaced is not the one that is waited for.
      if (!why || served.source === 'file' || served.acme_state === 'valid') {
        if (why) distrusted.set(why, [...(distrusted.get(why) ?? []), name]);
        // A file does not say where a name leads, and neither does a proof by a record in DNS.
        proven &&= served.source === 'acme' && !byDns.includes(served.name);
        continue;
      }
    }
    const first = mine[0];
    if (first?.source === 'file') failing.push({ name, error: fault(first, name, nowUnix) ?? '', file: true });
    else if (first?.acme_state === 'failing') failing.push({ name, error: first.last_error ?? 'The certificate was refused.', file: false, next: first.next_attempt_unix });
    else waiting.push(name);
  }
  // One from a file first: nothing but a person puts that right.
  const first = failing.find((f) => f.file) ?? failing[0];
  if (first) {
    const alike = failing.filter((f) => f.file === first.file);
    const error = alike.every((f) => f.error === first.error) ? first.error : alike.map((f) => `${f.name}: ${f.error}`).join('\n');
    return { state: 'failing', names: alike.map((f) => f.name), error, file: first.file, next: first.next };
  }
  if (waiting.length) return { state: 'waiting', names: waiting };
  return { state: 'ready', proven, distrusted: [...distrusted].map(([why, of]) => `Browsers do not trust the certificate for ${of.join(' and ')}: ${why}`) };
}

const https = (plan: Pick<DomainPlan, 'url'>) => plan.url.startsWith('https:');

/** What may keep visitors from a domain that was added, besides a certificate that is not there. */
export function inTheWay(plan: Pick<DomainPlan, 'url' | 'local_only'>, now: Readiness, warnings: string[]): string[] {
  const local = `${https(plan) ? 'HTTPS' : 'Plain HTTP'} listens on this machine's own address only: nobody else reaches it unless something here passes it on`;
  return [...(plan.local_only ? [local] : []), ...(now.state === 'ready' ? now.distrusted : []), ...warnings];
}

/**
 * What is true of a domain that the gateway serves. That it can be visited is said only where the
 * issuer of its certificates found it at this server and nothing is `inTheWay`.
 */
export function servedLine(plan: Pick<DomainPlan, 'names' | 'url'>, now: Readiness, doubts: string[]): string {
  const all = plan.names.join(' and ');
  if (!https(plan)) return `The gateway serves ${all} now.`;
  if (now.state === 'ready' && now.proven && !doubts.length) return `${all} ${plan.names.length === 1 ? 'has' : 'have'} a certificate and can be visited.`;
  return `The gateway serves ${all} now, with a certificate.`;
}
