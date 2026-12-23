import type { GatewayStatus, TargetHealth, TargetStatus } from './types';

export type HealthTone = 'ok' | 'warn' | 'bad' | 'neutral';
export type HealthCounts = Record<TargetHealth, number>;

/** The order states are listed and sorted in. */
export const HEALTH_STATES: readonly TargetHealth[] = ['healthy', 'unhealthy', 'failing', 'unchecked'];

/** How a state is shown: `title` explains the ones a word does not. */
export const HEALTH_BADGE: Record<TargetHealth, { tone: HealthTone; text: string; title?: string }> = {
  healthy: { tone: 'ok', text: 'Healthy' },
  unhealthy: { tone: 'bad', text: 'Unhealthy' },
  failing: { tone: 'bad', text: 'Failing', title: 'Requests failed; the target is held out until it recovers' },
  unchecked: { tone: 'neutral', text: 'Unchecked', title: 'This upstream has no health check' },
};

/**
 * A target's state. Older gateways send only `healthy`; newer ones also send it as true
 * for targets nothing is known about, so `health` wins whenever it is present.
 */
export function targetHealth(t: Pick<TargetStatus, 'healthy' | 'health'>): TargetHealth {
  if (t.health && HEALTH_STATES.includes(t.health)) return t.health;
  return t.healthy ? 'healthy' : 'unhealthy';
}

/** How many of the given states are in each state. */
export function countHealth(states: Iterable<TargetHealth>): HealthCounts {
  const c: HealthCounts = { healthy: 0, unhealthy: 0, failing: 0, unchecked: 0 };
  for (const s of states) c[s]++;
  return c;
}

/** `2 healthy, 1 unchecked`: states with no target are left out; empty when there are no targets. */
export function healthSummary(c: HealthCounts): string {
  return HEALTH_STATES.filter((s) => c[s] > 0)
    .map((s) => `${c[s]} ${s}`)
    .join(', ');
}

/**
 * One tone for a group of targets: bad when every target is down, warn when some are,
 * ok when at least one is known healthy and none is down. Unchecked targets alone say
 * nothing, so they are neutral, never ok.
 */
export function healthTone(c: HealthCounts): HealthTone {
  const down = c.unhealthy + c.failing;
  const total = down + c.healthy + c.unchecked;
  if (total === 0) return 'neutral';
  if (down === total) return 'bad';
  if (down > 0) return 'warn';
  return c.healthy > 0 ? 'ok' : 'neutral';
}

/** A target as the gateway names it: lower case, https:// with its port and no slash at the end. */
function spelled(address: string): string {
  const a = address.trim().toLowerCase();
  if (!a.startsWith('https://')) return a;
  const rest = a.slice('https://'.length).replace(/\/$/, '');
  return `https://${/(^|[^:\]]|\]):\d+$/.test(rest) ? rest : `${rest}:443`}`;
}

/**
 * The live state of a configured target. A name stands for every address it resolved to: the
 * one in the worst state is shown, so a failing one is not hidden behind the others.
 */
export function liveTarget(status: Pick<GatewayStatus, 'upstreams'> | null, upstream: string, address: string): TargetStatus | null {
  const want = spelled(address);
  const name = want.replace(/^https:\/\//, '');
  const found = status?.upstreams.find((u) => u.id === upstream)?.targets.filter((t) => t.address === want || t.name?.toLowerCase() === name) ?? [];
  const rank = (t: TargetStatus) => ['unhealthy', 'failing', 'unchecked', 'healthy'].indexOf(targetHealth(t));
  return found.reduce<TargetStatus | null>((worst, t) => (worst && rank(worst) <= rank(t) ? worst : t), null);
}
