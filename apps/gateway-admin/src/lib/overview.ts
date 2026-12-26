// What the Overview says needs attention, and why a certificate count is what it is. Only
// facts the gateway reports are used: nothing is inferred beyond the status and the document.
import { panelRoutes } from './domains';
import { daysUntil } from './format';
import { countHealth, type HealthCounts, targetHealth } from './health';
import type { GatewayDoc, GatewayStatus, TargetHealth } from './types';

export interface Attention {
  tone: 'bad' | 'warn';
  text: string;
  /** Where it is dealt with; absent when the explanation is on the Overview itself. */
  href?: string;
}

/** Targets in each state, over every upstream. */
export function targetCounts(s: GatewayStatus): HealthCounts {
  return countHealth(s.upstreams.flatMap((u) => u.targets.map(targetHealth)));
}

/** Upstreams that have at least one target in `state`. */
export function upstreamsIn(s: GatewayStatus, state: TargetHealth): string[] {
  return s.upstreams.filter((u) => u.targets.some((t) => targetHealth(t) === state)).map((u) => u.id);
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const names = (ids: string[]) => (ids.length <= 2 ? ids.join(' and ') : `${ids.slice(0, 2).join(', ')} and ${ids.length - 2} more`);

/** The problems an operator should act on, worst first. Unchecked targets are not one. */
export function attention(s: GatewayStatus, now = Date.now() / 1000): Attention[] {
  const out: Attention[] = [];
  const c = targetCounts(s);
  if (c.unhealthy) out.push({ tone: 'bad', text: `${plural(c.unhealthy, 'target')} unhealthy in ${names(upstreamsIn(s, 'unhealthy'))}`, href: '#/overview?health=unhealthy' });
  if (c.failing) out.push({ tone: 'bad', text: `${plural(c.failing, 'target')} failing requests in ${names(upstreamsIn(s, 'failing'))}`, href: '#/overview?health=failing' });
  const empty = s.upstreams.filter((u) => u.targets.length === 0).map((u) => u.id);
  if (empty.length) out.push({ tone: 'warn', text: `${plural(empty.length, 'upstream')} without targets: ${names(empty)}`, href: '#/config/upstreams' });
  if (s.last_rejected) out.push({ tone: 'warn', text: 'The last configuration sent was refused; the previous one keeps running', href: '#/config/versions' });
  if (s.certificate_problems?.length) out.push({ tone: 'warn', text: `${plural(s.certificate_problems.length, 'certificate file')} refused on reload`, href: '#/config/certificates' });
  for (const a of s.acme ?? []) {
    if (a.state === 'failing') out.push({ tone: 'bad', text: `Certificate ${a.name} cannot be issued`, href: '#/config/acme' });
    else if (a.state === 'valid' && a.not_after_unix !== undefined && daysUntil(a.not_after_unix, now) < 14) out.push({ tone: 'warn', text: `Certificate ${a.name} expires in ${plural(Math.max(0, daysUntil(a.not_after_unix, now)), 'day')}`, href: '#/config/acme' });
  }
  if (s.left_out?.length) out.push({ tone: 'warn', text: `${plural(s.left_out_total ?? s.left_out.length, 'part')} of the configuration cannot run in this build` });
  return out;
}

/**
 * Why the gateway has the certificates it has, when the document says so; null when there is
 * nothing to explain (some are loaded) or the document is not known.
 */
export function certificateNote(s: GatewayStatus, doc: GatewayDoc | null): { tone: 'neutral' | 'warn'; text: string } | null {
  if (s.certificates > 0 || (s.acme ?? []).some((a) => a.state === 'valid') || !doc) return null;
  const https = (doc.listeners ?? []).filter((l) => l.protocol === 'https');
  if (https.length === 0) return { tone: 'neutral', text: 'None needed yet: no listener serves HTTPS.' };
  const pending = (s.acme ?? []).filter((a) => a.state !== 'valid' && a.state !== 'failing');
  if (pending.length) return { tone: 'neutral', text: `${plural(pending.length, 'certificate')} being requested from the ACME authority.` };
  return { tone: 'warn', text: `${plural(https.length, 'HTTPS listener')} but no certificate is loaded.` };
}

/** Certificates the gateway serves: files plus managed (ACME) ones that are issued. */
export function certificateTotal(s: GatewayStatus): { total: number; files: number; managed: number } {
  const managed = (s.acme ?? []).filter((a) => a.state === 'valid').length;
  return { total: s.certificates + managed, files: s.certificates, managed };
}

/**
 * What a gateway serves before its first site: `nothing`, or only its own `panel`. Null once it
 * serves something else, which may be a TCP or UDP service. `doc` is null where the running
 * document is not known: the status counts HTTP routes only.
 */
export function beforeFirstSite(s: GatewayStatus, doc: GatewayDoc | null): 'nothing' | 'panel' | null {
  if (doc?.tcp_routes?.length || doc?.udp_routes?.length) return null;
  if (s.routes === 0) return 'nothing';
  return doc && s.routes === panelRoutes(doc) ? 'panel' : null;
}
