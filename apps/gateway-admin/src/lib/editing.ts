// Keyboard editing rules of the code editor as pure functions: each returns the text change
// and where the selection goes afterwards, or null to leave the key to the browser.
import { scanCursor } from './jsonpath';

export interface Edit {
  from: number;
  to: number;
  insert: string;
  /** Selection after the change, in the new text. */
  selStart: number;
  selEnd: number;
}

const INDENT = '  ';
const CLOSE: Record<string, string> = { '{': '}', '[': ']' };
const word = (c: string | undefined) => !!c && /[\w$]/.test(c);

const lineStartOf = (text: string, pos: number) => text.lastIndexOf('\n', pos - 1) + 1;
const leading = (text: string, pos: number) => /^[ \t]*/.exec(text.slice(lineStartOf(text, pos), pos))?.[0] ?? '';

/** Enter: keep the indent, go one level deeper after `{` or `[`, and open a block between a pair. */
export function onEnter(text: string, from: number, to: number): Edit {
  const indent = leading(text, from);
  const before = text[from - 1];
  const after = text[to];
  if (before === '{' || before === '[') {
    if (after === CLOSE[before]) {
      const insert = `\n${indent}${INDENT}\n${indent}`;
      const caret = from + 1 + indent.length + INDENT.length;
      return { from, to, insert, selStart: caret, selEnd: caret };
    }
    const insert = `\n${indent}${INDENT}`;
    return { from, to, insert, selStart: from + insert.length, selEnd: from + insert.length };
  }
  const insert = `\n${indent}`;
  return { from, to, insert, selStart: from + insert.length, selEnd: from + insert.length };
}

/** A typed character: auto-close brackets and quotes, wrap a selection, or step over a closer. */
export function onType(text: string, from: number, to: number, ch: string): Edit | null {
  const sel = from !== to;
  const next = text[to];
  if (ch === '{' || ch === '[') {
    if (sel) {
      const insert = ch + text.slice(from, to) + CLOSE[ch];
      return { from, to, insert, selStart: from + 1, selEnd: from + insert.length - 1 };
    }
    if (next !== undefined && word(next)) return null;
    if (scanCursor(text, from).inString) return null;
    return { from, to, insert: ch + (CLOSE[ch] as string), selStart: from + 1, selEnd: from + 1 };
  }
  if (ch === '}' || ch === ']') {
    return !sel && next === ch ? { from, to: from + 1, insert: ch, selStart: from + 1, selEnd: from + 1 } : null;
  }
  if (ch === '"') {
    if (sel) {
      const insert = `"${text.slice(from, to)}"`;
      return { from, to, insert, selStart: from + 1, selEnd: from + insert.length - 1 };
    }
    if (next === '"') return { from, to: from + 1, insert: '"', selStart: from + 1, selEnd: from + 1 };
    const prev = text[from - 1];
    if (word(prev) || prev === '\\' || prev === '"') return null;
    if (scanCursor(text, from).inString) return null;
    if (next !== undefined && word(next)) return null;
    return { from, to, insert: '""', selStart: from + 1, selEnd: from + 1 };
  }
  return null;
}

/** Backspace between an empty pair removes both. */
export function onBackspace(text: string, from: number, to: number): Edit | null {
  if (from !== to || from === 0) return null;
  const pair = `${text[from - 1] ?? ''}${text[from] ?? ''}`;
  if (pair === '{}' || pair === '[]' || pair === '""') return { from: from - 1, to: from + 1, insert: '', selStart: from - 1, selEnd: from - 1 };
  return null;
}

/** Tab / Shift+Tab: indent or outdent the selected lines (two spaces; a plain Tab inserts them at the caret). */
export function onTab(text: string, from: number, to: number, outdent: boolean): Edit | null {
  if (!outdent && from === to) return { from, to, insert: INDENT, selStart: from + INDENT.length, selEnd: from + INDENT.length };
  const start = lineStartOf(text, from);
  // A selection ending at the very start of a line does not include that line.
  const last = to > from && text[to - 1] === '\n' ? to - 1 : to;
  const endIdx = text.indexOf('\n', last);
  const end = endIdx === -1 ? text.length : endIdx;
  const lines = text.slice(start, end).split('\n');
  let firstDelta = 0;
  let total = 0;
  const out = lines.map((l, i) => {
    let next: string;
    let delta: number;
    if (outdent) {
      const m = /^ {1,2}|^\t/.exec(l);
      const n = m ? m[0].length : 0;
      next = l.slice(n);
      delta = -n;
    } else {
      next = l.length ? INDENT + l : l;
      delta = l.length ? INDENT.length : 0;
    }
    if (i === 0) firstDelta = delta;
    total += delta;
    return next;
  });
  const insert = out.join('\n');
  // Keep the caret inside its line even when the leading spaces it sat in were removed.
  const selStart = Math.max(start, from + firstDelta);
  return { from: start, to: end, insert, selStart, selEnd: Math.max(selStart, to + total) };
}

/** Applies an edit to a string (what the browser does for the real textarea). */
export function applyEdit(text: string, e: Edit): { text: string; selStart: number; selEnd: number } {
  return { text: text.slice(0, e.from) + e.insert + text.slice(e.to), selStart: e.selStart, selEnd: e.selEnd };
}

/** 1-based line and column of an offset. */
export function lineCol(text: string, offset: number): { line: number; column: number } {
  const before = text.slice(0, offset);
  const nl = before.lastIndexOf('\n');
  return { line: before.split('\n').length, column: offset - nl };
}
