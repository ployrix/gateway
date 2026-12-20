// The domain wizard's request for `POST /domains/plan`. The plan itself
// (routes, redirects, certificate) is built by the server's engine, the same
// one the terminal and the CLI use; nothing here builds configuration.

export type Canonical = 'www' | 'apex' | 'none';

export interface DomainForm {
  domain: string;
  canonical: Canonical;
  https: boolean;
  redirectStatus: number;
  /** An existing upstream, or '' to use `target`. */
  upstream: string;
  target: string;
}

export interface DomainRequest {
  domain: string;
  canonical: Canonical;
  https: boolean;
  redirect_status: number;
  upstream?: string;
  target?: string;
}

export interface DomainChange { path: string; op: 'added' | 'removed' | 'changed' }

export interface DomainPlan {
  version: number;
  document: Record<string, unknown>;
  notes: string[];
  changes: DomainChange[];
  valid: boolean;
  error: string | null;
}

export const statuses = [301, 302, 307, 308] as const;

/** The request, or a message saying what is missing. */
export function domainRequest(f: DomainForm): DomainRequest | string {
  const domain = f.domain.trim().replace(/\.$/, '').toLowerCase();
  if (!domain) return 'Enter a domain, for example example.com.';
  if (!(statuses as readonly number[]).includes(f.redirectStatus)) return 'Choose 301, 302, 307 or 308.';
  const upstream = f.upstream.trim();
  const target = f.target.trim();
  if (!!upstream === !!target) return 'Choose an upstream or enter a new address, not both.';
  const r: DomainRequest = { domain, canonical: f.canonical, https: f.https, redirect_status: f.redirectStatus };
  if (upstream) r.upstream = upstream;
  else r.target = target;
  return r;
}

export const opSign = { added: '+', removed: '−', changed: '~' } as const;
