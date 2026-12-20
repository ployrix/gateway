export type DiffOp = { op: 'same' | 'add' | 'del'; text: string };

/** Line diff (common prefix and suffix trimmed, then LCS). Huge inputs fall back to replace-all. */
export function diffLines(a: string, b: string): DiffOp[] {
  const x = a === '' ? [] : a.split('\n');
  const y = b === '' ? [] : b.split('\n');
  let s = 0;
  while (s < x.length && s < y.length && x[s] === y[s]) s++;
  let e = 0;
  while (e < x.length - s && e < y.length - s && x[x.length - 1 - e] === y[y.length - 1 - e]) e++;
  const xm = x.slice(s, x.length - e);
  const ym = y.slice(s, y.length - e);
  const out: DiffOp[] = x.slice(0, s).map((text) => ({ op: 'same', text }));
  if (xm.length * ym.length > 4_000_000) {
    for (const text of xm) out.push({ op: 'del', text });
    for (const text of ym) out.push({ op: 'add', text });
  } else {
    const n = xm.length;
    const m = ym.length;
    const w = m + 1;
    const t = new Uint32Array((n + 1) * w);
    for (let i = n - 1; i >= 0; i--)
      for (let j = m - 1; j >= 0; j--)
        t[i * w + j] = xm[i] === ym[j] ? t[(i + 1) * w + j + 1]! + 1 : Math.max(t[(i + 1) * w + j]!, t[i * w + j + 1]!);
    let i = 0;
    let j = 0;
    while (i < n && j < m) {
      if (xm[i] === ym[j]) {
        out.push({ op: 'same', text: xm[i]! });
        i++;
        j++;
      } else if (t[(i + 1) * w + j]! >= t[i * w + j + 1]!) out.push({ op: 'del', text: xm[i++]! });
      else out.push({ op: 'add', text: ym[j++]! });
    }
    while (i < n) out.push({ op: 'del', text: xm[i++]! });
    while (j < m) out.push({ op: 'add', text: ym[j++]! });
  }
  for (const text of x.slice(x.length - e)) out.push({ op: 'same', text });
  return out;
}

export type DiffRow = DiffOp | { op: 'skip'; count: number };

/** Keeps `context` unchanged lines around each change and folds the rest into skip rows. */
export function collapseDiff(ops: DiffOp[], context = 3): DiffRow[] {
  const keep = new Array<boolean>(ops.length).fill(false);
  ops.forEach((o, i) => {
    if (o.op === 'same') return;
    for (let k = Math.max(0, i - context); k <= Math.min(ops.length - 1, i + context); k++) keep[k] = true;
  });
  const rows: DiffRow[] = [];
  let skipped = 0;
  ops.forEach((o, i) => {
    if (keep[i]) {
      if (skipped) rows.push({ op: 'skip', count: skipped });
      skipped = 0;
      rows.push(o);
    } else skipped++;
  });
  if (skipped) rows.push({ op: 'skip', count: skipped });
  return rows;
}

export const changedLines = (ops: DiffOp[]) => ({
  added: ops.filter((o) => o.op === 'add').length,
  removed: ops.filter((o) => o.op === 'del').length,
});
