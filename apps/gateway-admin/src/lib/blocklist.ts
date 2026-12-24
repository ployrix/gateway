// The top-level `blocklist`: clients no route answers. Lists by name or address, own networks, and exceptions.
import { asnListProblem, asnsOf, asnText } from './asn';
import { relative } from './format';
import { merge, type Item } from './gwconfig';
import { ipProblem } from './middleware';
import { absolutePathProblem, splitList } from './validation';

/** The list the panel offers as a switch. */
export const SPAMHAUS = 'spamhaus-drop';
export const MAX_SOURCES = 16;
export const MAX_ADDRESSES = 4_096;

export interface BlocklistForm {
  spamhaus: boolean;
  /** Other lists, one per line: https:// addresses and files. */
  sources: string;
  addresses: string;
  asns: string;
  except: string;
}
export type BlocklistErrors = Partial<Record<keyof BlocklistForm, string>>;

/** What `GET /blocklist/status` answers. */
export interface BlocklistStatus {
  sources: { source: string; entries: number; skipped: number; updated_at: number | null; error: string | null }[];
}

const strs = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x) => typeof x === 'string') : []);

export function blocklistToForm(b: Item | null): BlocklistForm {
  const sources = strs(b?.sources);
  return {
    spamhaus: sources.includes(SPAMHAUS),
    sources: sources.filter((s) => s !== SPAMHAUS).join('\n'),
    addresses: strs(b?.addresses).join('\n'),
    asns: asnText(b?.asns),
    except: strs(b?.except).join('\n'),
  };
}

const lines = (s: string): string[] => s.split('\n').map((l) => l.trim()).filter((l) => l !== '');

/** The section, or `undefined` when it would block nobody (the gateway refuses an empty one). */
export function formToBlocklist(original: Item | null, f: BlocklistForm): Item | undefined {
  const sources = [...(f.spamhaus ? [SPAMHAUS] : []), ...lines(f.sources)];
  const addresses = splitList(f.addresses);
  const asns = asnsOf(f.asns);
  if (sources.length + addresses.length + asns.length === 0) return undefined;
  const some = <T>(l: T[]): T[] | undefined => (l.length ? l : undefined);
  return merge(original, { sources: some(sources), addresses: some(addresses), asns: some(asns), except: some(splitList(f.except)) });
}

function sourceProblem(s: string): string | null {
  if (s.startsWith('https://')) return /^https:\/\/[^\s@#\\"<>/?]+([/?][^\s#\\"<>]*)?$/.test(s) ? null : `'${s}' is not a valid https:// address.`;
  return absolutePathProblem(s) === null ? null : `'${s}': use an https:// address or the absolute path of a file.`;
}

function networksProblem(text: string): string | undefined {
  const l = splitList(text);
  if (l.length > MAX_ADDRESSES) return `At most ${MAX_ADDRESSES} entries.`;
  return l.map(ipProblem).find(Boolean) ?? undefined;
}

/** `asnDatabase`: the document names a database with AS numbers. */
export function validateBlocklist(f: BlocklistForm, ctx: { asnDatabase: boolean }): BlocklistErrors {
  const e: BlocklistErrors = {};
  const sources = lines(f.sources);
  const bad = sources.map(sourceProblem).find(Boolean);
  if (bad) e.sources = bad;
  else if (sources.length + Number(f.spamhaus) > MAX_SOURCES) e.sources = `At most ${MAX_SOURCES} lists.`;
  else if (new Set(sources).size !== sources.length || sources.includes(SPAMHAUS)) e.sources = 'A list is named twice.';
  for (const k of ['addresses', 'except'] as const) {
    const why = networksProblem(f[k]);
    if (why) e[k] = why;
  }
  const asns = asnListProblem(f.asns);
  if (asns) e.asns = asns;
  else if (splitList(f.asns).length && !ctx.asnDatabase) e.asns = 'Needs the network database: turn on automatic updates under "Country and network databases", or set its path there.';
  if (!e.except && f.except.trim() !== '' && formToBlocklist(null, f) === undefined) e.except = 'Exceptions need something to be excepted from.';
  return e;
}

export const sourceName = (s: string): string => (s === SPAMHAUS ? 'Spamhaus DROP' : s);

/** How a list is doing, in a line. */
export function sourceLine(s: BlocklistStatus['sources'][number], now?: number): string {
  if (s.updated_at == null) return s.error ? 'Not read yet; it blocks nobody.' : 'Waiting for the first download.';
  const skipped = s.skipped ? `, ${s.skipped.toLocaleString('en')} lines not understood` : '';
  return `${s.entries.toLocaleString('en')} networks${skipped}, updated ${relative(s.updated_at, now)}.`;
}
