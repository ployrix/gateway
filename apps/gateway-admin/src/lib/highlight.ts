// Line-based JSON and HTML highlighting for the code editor. Tokens are plain text plus a class,
// rendered as spans (never as HTML), so nothing typed into the editor can inject markup.

/**
 * `c` is the class suffix: k(ey), s(tring), n(umber or literal), p(unctuation), c(omment).
 * In HTML: tag names are k, attribute values and placeholders s, attribute names n.
 */
export interface Token {
  t: string;
  c?: 'k' | 's' | 'n' | 'p' | 'c';
}

const NUMBER = /^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/;
const WORD = /^(?:true|false|null)/;

function push(out: Token[], t: string, c?: Token['c']) {
  if (!t) return;
  const last = out[out.length - 1];
  if (last && last.c === c) last.t += t;
  else out.push(c ? { t, c } : { t });
}

function jsonLine(line: string): Token[] {
  const out: Token[] = [];
  let i = 0;
  while (i < line.length) {
    const ch = line[i] as string;
    if (ch === '"') {
      let j = i + 1;
      while (j < line.length && line[j] !== '"') j += line[j] === '\\' ? 2 : 1;
      const end = Math.min(j + 1, line.length);
      const after = line.slice(end).trimStart();
      push(out, line.slice(i, end), after.startsWith(':') ? 'k' : 's');
      i = end;
    } else if ('{}[],:'.includes(ch)) {
      push(out, ch, 'p');
      i++;
    } else {
      const rest = line.slice(i);
      const m = NUMBER.exec(rest) ?? WORD.exec(rest);
      if (m) {
        push(out, m[0], 'n');
        i += m[0].length;
      } else {
        push(out, ch);
        i++;
      }
    }
  }
  return out;
}

/** One token list per line of `code`. */
export function highlightJson(code: string): Token[][] {
  return code.split('\n').map(jsonLine);
}

/**
 * One token list per line of an HTML document. A small scanner, not a parser: comments, tags
 * with their attributes (spanning lines too) and `{{placeholders}}` in the text; anything it
 * does not recognise stays plain text.
 */
export function highlightHtml(code: string): Token[][] {
  const flat: Token[] = [];
  let i = 0;
  const n = code.length;
  while (i < n) {
    if (code.startsWith('<!--', i)) {
      const end = code.indexOf('-->', i + 4);
      const stop = end < 0 ? n : end + 3;
      push(flat, code.slice(i, stop), 'c');
      i = stop;
    } else if (code[i] === '<' && /[A-Za-z/!?]/.test(code[i + 1] ?? '')) {
      const open = code[i + 1] === '/' ? 2 : 1;
      push(flat, code.slice(i, i + open), 'p');
      i += open;
      const name = /^[!?]?[A-Za-z][\w:-]*/.exec(code.slice(i))?.[0] ?? '';
      push(flat, name, 'k');
      i += name.length;
      // Attributes up to the closing `>`.
      while (i < n && code[i] !== '>') {
        const ch = code[i] as string;
        if (ch === '"' || ch === "'") {
          const end = code.indexOf(ch, i + 1);
          const stop = end < 0 ? n : end + 1;
          push(flat, code.slice(i, stop), 's');
          i = stop;
        } else if (ch === '=' || ch === '/') {
          push(flat, ch, 'p');
          i++;
        } else if (/\s/.test(ch)) {
          push(flat, ch);
          i++;
        } else {
          const attr = /^[^\s=>/"']+/.exec(code.slice(i))?.[0] ?? ch;
          push(flat, attr, code[i - 1] === '=' ? 's' : 'n');
          i += attr.length;
        }
      }
      if (i < n) {
        push(flat, '>', 'p');
        i++;
      }
    } else if (code.startsWith('{{', i)) {
      const end = code.indexOf('}}', i + 2);
      if (end > 0 && /^\w+$/.test(code.slice(i + 2, end))) {
        push(flat, code.slice(i, end + 2), 's');
        i = end + 2;
      } else {
        push(flat, '{{');
        i += 2;
      }
    } else {
      push(flat, code[i] as string);
      i++;
    }
  }
  // Tokens that span lines are cut at each newline.
  const lines: Token[][] = [[]];
  for (const tok of flat) {
    tok.t.split('\n').forEach((part, k) => {
      if (k > 0) lines.push([]);
      push(lines[lines.length - 1] as Token[], part, tok.c);
    });
  }
  return lines;
}
