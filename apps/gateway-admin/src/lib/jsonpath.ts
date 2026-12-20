// A tolerant JSON scanner: where is the cursor in a document that may be incomplete or
// invalid while it is being typed? Pure; used by the completion engine and its tests.

export type Seg = string | number;

export interface Cursor {
  /** Path of the innermost object or array the cursor is in. */
  path: Seg[];
  container: 'object' | 'array' | null;
  /** `key`: a property name is expected or being typed; `value`: a value is. */
  position: 'key' | 'value' | 'none';
  /** In an object, the key whose value is at the cursor (value position only). */
  key: string | null;
  /** What was typed of the current token (without the opening quote). */
  prefix: string;
  inString: boolean;
  /** The range of the current token (with its quotes), which a completion replaces. */
  from: number;
  to: number;
  /** Keys the enclosing object already has. */
  siblings: string[];
  /** String-valued properties already present in the enclosing object (the `type` tag). */
  literals: Record<string, string>;
  /** In key position inside a string: the key is already followed by a colon. */
  keyHasColon: boolean;
}

interface Frame {
  kind: 'obj' | 'arr';
  keys: string[];
  key: string | null;
  index: number;
  expect: 'key' | 'colon' | 'value' | 'comma';
  literals: Record<string, string>;
}

const frame = (kind: 'obj' | 'arr'): Frame => ({ kind, keys: [], key: null, index: 0, expect: kind === 'obj' ? 'key' : 'value', literals: {} });

/** Index of the closing quote of the string starting at `i`, or -1 when it is not closed on this line. */
function stringEnd(text: string, i: number): number {
  for (let j = i + 1; j < text.length; j++) {
    const c = text[j];
    if (c === '\\') j++;
    else if (c === '"') return j;
    else if (c === '\n') return -1;
  }
  return -1;
}

function unquote(raw: string): string {
  try {
    const v: unknown = JSON.parse(raw);
    return typeof v === 'string' ? v : raw.slice(1, -1);
  } catch {
    return raw.slice(1, -1);
  }
}

const BARE = /[^\s,\]}:"[{]/;

export function scanCursor(text: string, offset: number): Cursor {
  const stack: Frame[] = [];
  const top = () => stack[stack.length - 1];
  const done = (c: Partial<Cursor> & Pick<Cursor, 'position'>): Cursor => {
    const f = top();
    return {
      path: stack.slice(0, -1).map((x) => (x.kind === 'obj' ? (x.key ?? '') : x.index)),
      container: f ? (f.kind === 'obj' ? 'object' : 'array') : null,
      key: f?.kind === 'obj' && c.position === 'value' ? f.key : null,
      prefix: '',
      inString: false,
      from: offset,
      to: offset,
      siblings: f?.kind === 'obj' ? [...f.keys] : [],
      literals: f ? { ...f.literals } : {},
      keyHasColon: false,
      ...c,
    };
  };
  const valueDone = () => {
    const f = top();
    if (f) f.expect = 'comma';
  };
  let i = 0;
  while (i < offset) {
    const ch = text[i] as string;
    if (ch === '"') {
      const j = stringEnd(text, i);
      const f = top();
      if (j !== -1 && j + 1 <= offset) {
        const content = unquote(text.slice(i, j + 1));
        if (f?.kind === 'obj' && f.expect === 'key') {
          f.key = content;
          f.keys.push(content);
          f.expect = 'colon';
        } else if (f && f.expect === 'value') {
          if (f.kind === 'obj' && f.key !== null) f.literals[f.key] = content;
          f.expect = 'comma';
        }
        i = j + 1;
        continue;
      }
      // The cursor is inside this string.
      const to = j === -1 ? offset : j + 1;
      const position = f?.expect === 'key' ? 'key' : f?.expect === 'value' ? 'value' : 'none';
      let k = to;
      while (k < text.length && /[ \t]/.test(text[k] as string)) k++;
      return done({ position, prefix: text.slice(i + 1, offset), inString: true, from: i, to, keyHasColon: text[k] === ':' });
    }
    if (ch === '{' || ch === '[') {
      stack.push(frame(ch === '{' ? 'obj' : 'arr'));
    } else if (ch === '}' || ch === ']') {
      stack.pop();
      valueDone();
    } else if (ch === ':') {
      const f = top();
      if (f?.kind === 'obj' && f.expect === 'colon') f.expect = 'value';
    } else if (ch === ',') {
      const f = top();
      if (f?.kind === 'obj') {
        f.expect = 'key';
        f.key = null;
      } else if (f) {
        f.expect = 'value';
        f.index++;
      }
    } else if (BARE.test(ch)) {
      let k = i;
      while (k < text.length && BARE.test(text[k] as string)) k++;
      const f = top();
      if (k >= offset) {
        const position = f?.expect === 'value' ? 'value' : f?.expect === 'key' ? 'key' : 'none';
        return done({ position, prefix: text.slice(i, offset), from: i, to: k });
      }
      if (f?.expect === 'value') f.expect = 'comma';
      i = k;
      continue;
    }
    i++;
  }
  const f = top();
  const position = f?.expect === 'key' ? 'key' : f?.expect === 'value' ? 'value' : 'none';
  return done({ position });
}

export interface SyntaxProblem {
  line: number;
  column: number;
  message: string;
}

/** A small strict JSON checker that knows where it failed (engines differ in what they report). */
function firstError(text: string): { pos: number; message: string } | null {
  let i = 0;
  const ws = () => {
    while (i < text.length && /[ \t\r\n]/.test(text[i] as string)) i++;
  };
  const fail = (message: string): never => {
    throw { pos: i, message };
  };
  const str = () => {
    i++;
    while (i < text.length) {
      const c = text[i] as string;
      if (c === '"') return void i++;
      if (c === '\n') fail('Unterminated string');
      if (c === '\\') {
        i++;
        if (!/["\\/bfnrtu]/.test(text[i] ?? '')) fail('Bad escape in string');
      }
      i++;
    }
    fail('Unterminated string');
  };
  const value = (depth: number): void => {
    ws();
    if (depth > 64) fail('Nested too deeply');
    const c = text[i];
    if (c === '{') {
      i++;
      ws();
      if (text[i] === '}') return void i++;
      for (;;) {
        ws();
        if (text[i] !== '"') fail('Expected a property name in double quotes');
        str();
        ws();
        if (text[i] !== ':') fail("Expected ':'");
        i++;
        value(depth + 1);
        ws();
        if (text[i] === ',') {
          i++;
          continue;
        }
        if (text[i] === '}') return void i++;
        fail("Expected ',' or '}'");
      }
    } else if (c === '[') {
      i++;
      ws();
      if (text[i] === ']') return void i++;
      for (;;) {
        value(depth + 1);
        ws();
        if (text[i] === ',') {
          i++;
          continue;
        }
        if (text[i] === ']') return void i++;
        fail("Expected ',' or ']'");
      }
    } else if (c === '"') str();
    else {
      const m = /^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/.exec(text.slice(i));
      if (!m) fail(c === undefined ? 'Unexpected end of the document' : `Unexpected '${c}'`);
      else i += m[0].length;
    }
  };
  try {
    value(0);
    ws();
    if (i < text.length) fail('Unexpected text after the document');
    return null;
  } catch (e) {
    if (e && typeof e === 'object' && 'pos' in e) return e as { pos: number; message: string };
    throw e;
  }
}

/** `null` when `text` is valid JSON; otherwise the problem with a 1-based line and column. */
export function syntaxError(text: string): SyntaxProblem | null {
  const e = firstError(text);
  if (!e) return null;
  const before = text.slice(0, Math.min(e.pos, text.length));
  return { line: before.split('\n').length, column: e.pos - (before.lastIndexOf('\n') + 1) + 1, message: e.message };
}

/** The offset of the start of a 1-based `line`. */
export function lineStart(text: string, line: number): number {
  let at = 0;
  for (let n = 1; n < line; n++) {
    const next = text.indexOf('\n', at);
    if (next === -1) return text.length;
    at = next + 1;
  }
  return at;
}

/**
 * The segments of a gateway validation path such as `routes[0].middlewares.compress`
 * (`[n]` for array items, dots between names). An empty path is the document itself.
 */
export function parsePath(p: string): Seg[] {
  const out: Seg[] = [];
  for (const part of p.split('.')) {
    const m = /^([^[\]]*)((?:\[\d+\])*)$/.exec(part);
    if (!m) {
      out.push(part);
      continue;
    }
    if (m[1]) out.push(m[1]);
    for (const n of (m[2] ?? '').matchAll(/\[(\d+)\]/g)) out.push(Number(n[1]));
  }
  return out;
}

/**
 * Where the value at `path` starts in valid JSON `text` (1-based line and column). When the
 * path goes deeper than the document (a missing key), the deepest part that exists is
 * returned; `null` only when `text` is not valid JSON.
 */
export function locatePath(text: string, path: Seg[]): { line: number; column: number } | null {
  if (syntaxError(text)) return null;
  let i = 0;
  const ws = () => {
    while (i < text.length && /\s/.test(text[i] ?? '')) i++;
  };
  const skipString = () => {
    const end = stringEnd(text, i);
    i = end === -1 ? text.length : end + 1;
  };
  /** Skips one value starting at `i` (valid JSON). */
  const skipValue = () => {
    ws();
    const c = text[i];
    if (c === '"') return skipString();
    if (c === '{' || c === '[') {
      let depth = 0;
      while (i < text.length) {
        const d = text[i];
        if (d === '"') {
          skipString();
          continue;
        }
        if (d === '{' || d === '[') depth++;
        else if (d === '}' || d === ']') {
          depth--;
          if (depth === 0) {
            i++;
            return;
          }
        }
        i++;
      }
      return;
    }
    while (i < text.length && !/[\s,\]}]/.test(text[i] ?? '')) i++;
  };
  let found = (ws(), i);
  for (const seg of path) {
    ws();
    const open = text[i];
    let hit = false;
    if (open === '{' && typeof seg === 'string') {
      i++;
      for (;;) {
        ws();
        if (text[i] === '}') break;
        const keyAt = i;
        const end = stringEnd(text, i);
        const key = unquote(text.slice(i, end + 1));
        i = end + 1;
        ws();
        i++; // the colon
        ws();
        if (key === seg) {
          found = keyAt;
          hit = true;
          break;
        }
        skipValue();
        ws();
        if (text[i] === ',') i++;
      }
    } else if (open === '[' && typeof seg === 'number') {
      i++;
      for (let n = 0; ; n++) {
        ws();
        if (text[i] === ']') break;
        if (n === seg) {
          found = i;
          hit = true;
          break;
        }
        skipValue();
        ws();
        if (text[i] === ',') i++;
      }
    }
    if (!hit) break;
  }
  const before = text.slice(0, found);
  return { line: before.split('\n').length, column: found - (before.lastIndexOf('\n') + 1) + 1 };
}
