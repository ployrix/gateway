// A route's limits (`routes[].limits`, crates/config `RouteLimits`): the protection
// profile, the in-flight limit with its queue, and the largest request body. Empty fields are not written, so the route
// takes them from its profile, then the global `limits.protection`.
import { merge, type Item } from './gwconfig';
import { PROFILE_VALUES, fieldToBytes, protectionOf, secondsToMs, sizeToField, msToSeconds, type Protection, type SizeField } from './settings';
import type { Errors } from './validation';

export interface RouteLimitsForm {
  protection: Protection | '';
  max_in_flight: string;
  max_queue: string;
  /** Seconds. */
  queue_timeout: string;
  max_body: SizeField;
}
export type RouteLimitsErrors = Errors<keyof RouteLimitsForm>;

const count = (v: unknown): string => (typeof v === 'number' ? String(v) : '');
function whole(s: string): number | undefined {
  const t = s.trim();
  if (t === '') return undefined;
  return /^\d+$/.test(t) ? Number(t) : Number.NaN;
}

export function routeLimitsToForm(l: unknown): RouteLimitsForm {
  const o = (l && typeof l === 'object' ? l : {}) as Item;
  return { protection: protectionOf(o.protection), max_in_flight: count(o.max_in_flight), max_queue: count(o.max_queue), queue_timeout: msToSeconds(o.queue_timeout_ms), max_body: sizeToField(o.max_request_body_bytes, 'MiB') };
}

/** The profile that applies to the route: its own, else the document's. */
export const effectiveProfile = (f: RouteLimitsForm, global: Protection | ''): Protection => f.protection || global || 'off';

export function validateRouteLimits(f: RouteLimitsForm, global: Protection | ''): RouteLimitsErrors {
  const e: Record<string, string> = {};
  const max = whole(f.max_in_flight);
  const queue = whole(f.max_queue);
  if (max !== undefined && (Number.isNaN(max) || max > 1_000_000)) e.max_in_flight = 'A whole number from 0 (off) to 1000000.';
  if (queue !== undefined && (Number.isNaN(queue) || queue > 1_000_000)) e.max_queue = 'A whole number from 0 to 1000000.';
  else if (queue !== undefined && queue > 0 && (max === 0 || (max === undefined && effectiveProfile(f, global) === 'off'))) {
    e.max_queue = 'Needs a limit (here or from a protection profile): a queue waits for a place under it.';
  }
  const t = secondsToMs(f.queue_timeout);
  if (t !== undefined && (Number.isNaN(t) || t < 1 || t > 600_000)) e.queue_timeout = 'Between 0.001 and 600 s.';
  const body = fieldToBytes(f.max_body);
  if (body !== undefined && (Number.isNaN(body) || body > 2 ** 40)) e.max_body = 'A size from 0 to 1 TiB, in whole bytes.';
  return e;
}

/** The `limits` object for the route, or `undefined` when nothing is set. Unknown fields stay. */
export function formToRouteLimits(original: unknown, f: RouteLimitsForm): Item | undefined {
  const o = original && typeof original === 'object' ? (original as Item) : null;
  const out = merge(o, {
    protection: f.protection === '' ? undefined : f.protection,
    max_in_flight: whole(f.max_in_flight),
    max_queue: whole(f.max_queue),
    queue_timeout_ms: secondsToMs(f.queue_timeout),
    max_request_body_bytes: fieldToBytes(f.max_body),
  });
  return Object.keys(out).length === 0 ? undefined : out;
}

/** Placeholders: what applies when a field is left empty. */
export function routeLimitPlaceholders(f: RouteLimitsForm, global: Protection | ''): { max_in_flight: string; max_queue: string } {
  const on = effectiveProfile(f, global) !== 'off';
  return on
    ? { max_in_flight: String(PROFILE_VALUES.route.max_in_flight), max_queue: String(PROFILE_VALUES.route.max_queue) }
    : { max_in_flight: 'off', max_queue: '0' };
}
