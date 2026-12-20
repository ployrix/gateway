// Command palette ranking (the dashboard's, trimmed to this app's groups). Pure, unit-tested.
export type EntryGroup = 'Recent' | 'Go to' | 'Actions';

export interface Entry {
  id: string;
  group: EntryGroup;
  title: string;
  subtitle?: string;
  keywords?: string;
  href?: string;
  action?: string;
  icon?: string;
}

export interface Ranked {
  entry: Entry;
  score: number;
  matches: number[];
}

const SEP = /[\s\-_./:]/;

export function fuzzy(query: string, text: string): { score: number; matches: number[] } | null {
  const q = query.toLowerCase();
  const t = text.toLowerCase();
  if (!q) return { score: 0, matches: [] };
  const at = t.indexOf(q);
  if (at !== -1) {
    const wordStart = at === 0 || SEP.test(t[at - 1] ?? '');
    return { score: 100 + (at === 0 ? 50 : 0) + (wordStart ? 25 : 0) - at * 0.5 - (t.length - q.length) * 0.2, matches: Array.from({ length: q.length }, (_, i) => at + i) };
  }
  const matches: number[] = [];
  let score = 0;
  let run = 0;
  let from = 0;
  for (const ch of q) {
    const i = t.indexOf(ch, from);
    if (i === -1) return null;
    const wordStart = i === 0 || SEP.test(t[i - 1] ?? '');
    run = matches.length && matches[matches.length - 1] === i - 1 ? run + 1 : 0;
    score += 1 + (wordStart ? 8 : 0) + run * 3 - Math.min(i - from, 10) * 0.3;
    matches.push(i);
    from = i + 1;
  }
  return { score, matches };
}

const GROUP_ORDER: EntryGroup[] = ['Recent', 'Go to', 'Actions'];

/** Entries for `query`, best first; every word of the query must match somewhere. */
export function rank(query: string, entries: Entry[], limit = 40): Ranked[] {
  const words = query.trim().split(/\s+/).filter(Boolean);
  if (words.length === 0) return entries.slice(0, limit).map((entry) => ({ entry, score: 0, matches: [] }));
  const out: Ranked[] = [];
  for (const entry of entries) {
    let score = 0;
    const matches = new Set<number>();
    let ok = true;
    for (const w of words) {
      const inTitle = fuzzy(w, entry.title);
      const rest = `${entry.subtitle ?? ''} ${entry.keywords ?? ''}`;
      const inRest = rest.toLowerCase().includes(w.toLowerCase()) ? fuzzy(w, rest) : null;
      const best = Math.max(inTitle?.score ?? -1, (inRest?.score ?? -1) * 0.6);
      if (!inTitle && !inRest) {
        ok = false;
        break;
      }
      score += best;
      if (inTitle && inTitle.score >= (inRest?.score ?? -1) * 0.6) inTitle.matches.forEach((m) => matches.add(m));
    }
    if (ok) out.push({ entry, score, matches: [...matches].sort((a, b) => a - b) });
  }
  out.sort((a, b) => b.score - a.score || GROUP_ORDER.indexOf(a.entry.group) - GROUP_ORDER.indexOf(b.entry.group) || a.entry.title.localeCompare(b.entry.title));
  return out.slice(0, limit);
}

export function grouped(items: Ranked[], byScore: boolean): { group: EntryGroup; items: Ranked[] }[] {
  const order = byScore ? [...new Set(items.map((i) => i.entry.group))] : GROUP_ORDER;
  return order.map((group) => ({ group, items: items.filter((i) => i.entry.group === group) })).filter((g) => g.items.length);
}

export function pieces(title: string, matches: number[]): { text: string; hit: boolean }[] {
  const set = new Set(matches);
  const out: { text: string; hit: boolean }[] = [];
  for (let i = 0; i < title.length; i++) {
    const hit = set.has(i);
    const last = out[out.length - 1];
    if (last && last.hit === hit) last.text += title[i];
    else out.push({ text: title[i] ?? '', hit });
  }
  return out;
}

/** Ctrl+K or Cmd+K. */
export function isPaletteShortcut(e: Pick<KeyboardEvent, 'key' | 'metaKey' | 'ctrlKey' | 'altKey' | 'shiftKey'>): boolean {
  return e.key.toLowerCase() === 'k' && (e.metaKey || e.ctrlKey) && !e.altKey && !e.shiftKey;
}
