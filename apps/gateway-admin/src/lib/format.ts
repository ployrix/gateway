export const nowSecs = () => Math.floor(Date.now() / 1000);

export function dateTime(unix: number | null | undefined): string {
  if (unix == null) return '—';
  return new Date(unix * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' });
}

/** "3 min ago", "in 2 d". */
export function relative(unix: number | null | undefined, now = nowSecs()): string {
  if (unix == null) return '—';
  const d = unix - now;
  const a = Math.abs(d);
  const [n, u] = a < 60 ? [a, 's'] : a < 3600 ? [Math.floor(a / 60), 'min'] : a < 86400 ? [Math.floor(a / 3600), 'h'] : [Math.floor(a / 86400), 'd'];
  if (a < 5) return 'now';
  return d < 0 ? `${n} ${u} ago` : `in ${n} ${u}`;
}

/** Whole days until `unix` (negative when past). */
export const daysUntil = (unix: number, now = nowSecs()) => Math.floor((unix - now) / 86400);

export function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const u = ['KiB', 'MiB', 'GiB', 'TiB'];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${u[i]}`;
}

/** Pretty JSON of a document (what the editor shows). */
export const docText = (d: unknown) => (d == null ? '' : JSON.stringify(d, null, 2));

/** Reads the `token` of a `#/reset?token=...` style hash. */
export function parseHash(hash: string): { path: string[]; query: URLSearchParams } {
  const h = hash.replace(/^#\/?/, '');
  const [p = '', q = ''] = h.split('?');
  return { path: p.split('/').filter(Boolean), query: new URLSearchParams(q) };
}

/** Parses a whole number in [min, max]; null when it is empty, fractional or out of range. */
export function intInRange(v: unknown, min: number, max: number): number | null {
  const n = typeof v === 'number' ? v : Number(String(v ?? '').trim() === '' ? NaN : v);
  return Number.isInteger(n) && n >= min && n <= max ? n : null;
}
