import type { RolloutRequest } from './api';

export interface Share {
  address: string;
  weight: number;
  /** Percent of new requests by weight (round robin). */
  percent: number;
}

/** Each target's share of an upstream's requests by weight. */
export function shares(targets: { address: string; weight?: number }[]): Share[] {
  const w = targets.map((t) => (t.weight && t.weight > 0 ? t.weight : 1));
  const total = w.reduce((a, b) => a + b, 0) || 1;
  return targets.map((t, i) => ({ address: t.address, weight: w[i]!, percent: (100 * w[i]!) / total }));
}

export const STEPS = [1, 5, 10, 25, 50] as const;

/** What is said at the field for new targets (the server checks who may name which). */
export function addHint(owner: boolean): string {
  const what = 'Addresses to add as canary, separated by spaces or commas, e.g. 10.0.0.9:8080.';
  return owner ? what : `${what} Only an owner can name a socket or an address on the gateway's own machine.`;
}

/** The rollout question, or what is wrong with the form. */
export function rolloutRequest(upstream: string, chosen: string[], added: string, percent: number): RolloutRequest | string {
  const extra = added
    .split(/[\s,]+/)
    .map((a) => a.trim())
    .filter(Boolean);
  const canary = [...new Set([...chosen, ...extra])];
  if (!canary.length) return 'Choose or add at least one canary target.';
  if (!Number.isInteger(percent) || percent < 0 || percent > 100) return 'The share is a whole percent from 0 to 100.';
  return { upstream, canary, percent };
}

export const percentText = (p: number): string => `${Number.isInteger(p) ? p : p.toFixed(1)}%`;
