import type { NodeState, NodeStep } from './api';
import type { Tone } from '../components/StatusBadge.svelte';

/** How a node stands against the running version. */
export function nodeState(n: NodeState): { tone: Tone; text: string } {
  if (!n.reachable) return { tone: 'bad', text: 'Unreachable' };
  if (!n.in_sync) return { tone: 'warn', text: 'Drift' };
  if (n.ready === false) return { tone: 'warn', text: 'Not ready' };
  return { tone: 'ok', text: 'In sync' };
}

/** A node's site content against the running version; `null` when it needs none. */
export function contentState(n: NodeState): { tone: Tone; text: string; detail?: string } | null {
  const c = n.content;
  if (!c || c.needed === 0) return null;
  if (c.shared) return { tone: 'ok', text: 'Shared folder' };
  if (c.problem) return { tone: 'bad', text: 'Cannot sync', detail: c.problem };
  if (c.missing.length > 0) {
    const shown = c.missing.slice(0, 3).join(', ');
    const more = c.missing.length > 3 ? ` and ${c.missing.length - 3} more` : '';
    return { tone: 'warn', text: `Missing ${c.missing.length} of ${c.needed}`, detail: `${shown}${more}` };
  }
  return { tone: 'ok', text: `${c.present} ${c.present === 1 ? 'release' : 'releases'} in sync` };
}

/** Whether a node's rate limits and quotas count together with the other gateways'; `null` when there are none. */
export function limitsState(n: NodeState): { tone: Tone; text: string; detail?: string } | null {
  if (!n.limits) return null;
  if (n.limits.shared) return { tone: 'ok', text: 'Shared' };
  return { tone: 'warn', text: 'On its own', detail: n.limits.problem };
}

/** One line about a sync. */
export function syncSummary(steps: NodeStep[]): string {
  const count = (o: NodeStep['outcome']) => steps.filter((s) => s.outcome === o).length;
  const failed = steps.find((s) => s.outcome === 'failed');
  const parts = [`${count('applied')} updated`, `${count('in_sync')} already in sync`];
  if (failed) parts.push(`${failed.name} failed: ${failed.error ?? 'unknown error'}`);
  if (count('not_tried')) parts.push(`${count('not_tried')} not tried`);
  // Waiting: its releases are on their way, or it failed a moment ago.
  const waiting = steps.find((s) => s.outcome === 'waiting');
  if (waiting) parts.push(`${count('waiting')} waiting: ${waiting.error ?? 'tried again later'}`);
  // Held: nothing is sent while the running version has parts this build cannot serve.
  const held = steps.find((s) => s.outcome === 'held');
  if (held) parts.push(`${count('held')} held: ${held.error ?? 'the running version has parts this build cannot serve'}`);
  return parts.join(', ') + '.';
}

/** A remote node's certificate: days left, and whether it needs attention. */
export function certificate(n: NodeState, now = Date.now() / 1000): { text: string; tone: Tone } | null {
  if (n.cert_not_after == null) return null;
  const days = Math.floor((n.cert_not_after - now) / 86_400);
  if (n.cert_not_after <= now) return { text: 'Expired', tone: 'bad' };
  if (days < 30) return { text: `${days} days left`, tone: 'warn' };
  return { text: `${days} days left`, tone: 'ok' };
}

/** Remote node names become part of a certificate name: lowercase letters, digits and `-`. */
export function remoteNameProblem(name: string): string | null {
  if (!name) return 'Give the node a name.';
  if (name.length > 63 || !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(name)) return 'Lowercase letters, digits and -, up to 63 characters.';
  return null;
}

/** The node's admin API: host:port or [v6]:port. */
export function addressProblem(address: string): string | null {
  if (!/^(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]+):\d{1,5}$/.test(address)) return 'Use host:port, for example 10.0.0.12:9901.';
  const port = Number(address.slice(address.lastIndexOf(':') + 1));
  return port > 0 && port < 65536 ? null : 'The port must be 1-65535.';
}
