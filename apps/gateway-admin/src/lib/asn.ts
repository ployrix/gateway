// AS numbers: the number of the operator (a provider, a hosting company) an address's network belongs to.
import { splitList } from './validation';

export const MAX_ASNS = 1_024;

/** `AS64496`, `as64496` and `64496` are the same number. */
export const normalizeAsn = (s: string): string => s.trim().replace(/^as\s*(?=\d)/i, '');

export function asnProblem(s: string): string | null {
  const n = Number(normalizeAsn(s));
  return /^\d{1,10}$/.test(normalizeAsn(s)) && n >= 1 && n <= 4_294_967_295 ? null : 'is not an AS number (such as AS64496)';
}

export const asnsOf = (text: string): number[] => splitList(text).map((s) => Number(normalizeAsn(s)));

/** What is wrong with a list of numbers, or undefined. */
export function asnListProblem(text: string): string | undefined {
  const l = splitList(text);
  const bad = l.find((s) => asnProblem(s) !== null);
  if (bad !== undefined) return `'${bad}' ${asnProblem(bad)}.`;
  if (l.length > MAX_ASNS) return `At most ${MAX_ASNS} numbers.`;
  const n = asnsOf(text);
  const twice = n.find((x, i) => n.indexOf(x) !== i);
  return twice === undefined ? undefined : `AS${twice} is listed twice.`;
}

/** The stored numbers as the text of a field. */
export const asnText = (v: unknown): string => (Array.isArray(v) ? v.filter((x) => typeof x === 'number').map((n) => `AS${n}`).join('\n') : '');
