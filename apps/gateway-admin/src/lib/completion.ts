// Schema-driven completion for the JSON editor. Pure: the schema is the JSON Schema (draft-07,
// as schemars writes it) of the gateway document; `doc` is the last document that parsed.
import { scanCursor, type Seg } from './jsonpath';

export interface Schema {
  $ref?: string;
  type?: string | string[];
  description?: string;
  default?: unknown;
  enum?: unknown[];
  const?: unknown;
  oneOf?: Schema[];
  anyOf?: Schema[];
  allOf?: Schema[];
  properties?: Record<string, Schema>;
  required?: string[];
  items?: Schema | Schema[];
  additionalProperties?: boolean | Schema;
  definitions?: Record<string, Schema>;
  $defs?: Record<string, Schema>;
  title?: string;
}

export interface Completion {
  /** What the popup shows and what typing filters on. */
  label: string;
  /** Text that replaces the current token. */
  insert: string;
  /** Where the caret goes inside `insert`. */
  cursor: number;
  kind: 'key' | 'value' | 'reference';
  detail?: string;
  doc?: string;
  required?: boolean;
}

export interface CompletionResult {
  from: number;
  to: number;
  items: Completion[];
}

const NONE: CompletionResult = { from: 0, to: 0, items: [] };

export function deref(root: Schema, s: Schema, depth = 0): Schema {
  if (!s.$ref || depth > 10) return s;
  const m = /^#\/(definitions|\$defs)\/(.+)$/.exec(s.$ref);
  const target = m ? (root[m[1] === 'definitions' ? 'definitions' : '$defs']?.[decodeURIComponent(m[2] as string)]) : undefined;
  if (!target) return s;
  const { $ref: _ref, ...rest } = s;
  return deref(root, { ...target, ...rest }, depth + 1);
}

/** Concrete schemas behind a `$ref`, `oneOf`, `anyOf` or `allOf` (the null branch of an Option is dropped). */
export function expand(root: Schema, s: Schema, depth = 0): Schema[] {
  const d = deref(root, s);
  if (depth > 8) return [d];
  const alts = [...(d.oneOf ?? []), ...(d.anyOf ?? [])];
  const { oneOf: _o, anyOf: _a, allOf, ...base } = d;
  if (alts.length > 0) {
    return alts
      .filter((a) => a.type !== 'null')
      .flatMap((a) => expand(root, { ...a, description: a.description ?? base.description }, depth + 1));
  }
  if (allOf && allOf.length > 0) {
    return allOf.flatMap((a) => expand(root, { ...a, description: base.description ?? a.description, default: base.default ?? a.default }, depth + 1));
  }
  return [d];
}

const enumValues = (s: Schema): unknown[] => (s.enum ? s.enum : s.const !== undefined ? [s.const] : []);

/** Variants of a tagged union whose tag properties match `literals`; all of them when none does. */
export function pick(variants: Schema[], literals: Record<string, unknown>): Schema[] {
  const tags = Object.entries(literals).filter(([, v]) => typeof v === 'string');
  if (tags.length === 0) return variants;
  const chosen = variants.filter((v) =>
    tags.some(([k, val]) => {
      const p = v.properties?.[k];
      if (!p) return false;
      const e = expand({}, p).flatMap(enumValues);
      return e.length === 1 && e[0] === val;
    }),
  );
  return chosen.length > 0 ? chosen : variants;
}

function literalsOf(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

/** The schemas that describe the value at `path`; `doc` picks tagged variants on the way. */
export function schemaAt(root: Schema, path: readonly Seg[], doc: unknown): Schema[] {
  let cur = expand(root, root);
  let val: unknown = doc;
  for (const seg of path) {
    const chosen = pick(cur, literalsOf(val));
    const next: Schema[] = [];
    for (const c of chosen) {
      if (typeof seg === 'string') {
        const p = c.properties?.[seg];
        if (p) next.push(...expand(root, p));
        else if (c.additionalProperties && typeof c.additionalProperties === 'object') next.push(...expand(root, c.additionalProperties));
      } else {
        const it = Array.isArray(c.items) ? c.items[seg] : c.items;
        if (it) next.push(...expand(root, it));
      }
    }
    cur = next;
    val = val && typeof val === 'object' ? (val as Record<string | number, unknown>)[seg] : undefined;
  }
  return cur;
}

export interface Prop {
  name: string;
  schema: Schema;
  required: boolean;
}

/** Properties of the (picked) variants, tag property first, then required, then by name. */
export function propertiesOf(variants: Schema[]): Prop[] {
  const map = new Map<string, Prop>();
  for (const v of variants) {
    for (const [name, schema] of Object.entries(v.properties ?? {})) {
      const required = v.required?.includes(name) ?? false;
      const prev = map.get(name);
      if (!prev) map.set(name, { name, schema, required });
      else if (required) prev.required = true;
    }
  }
  return [...map.values()].sort((a, b) => Number(b.name === 'type') - Number(a.name === 'type') || Number(b.required) - Number(a.required) || a.name.localeCompare(b.name));
}

function typeLabel(root: Schema, s: Schema): string {
  const ex = expand(root, s);
  const first = ex[0];
  if (!first) return '';
  const en = ex.flatMap(enumValues);
  if (en.length > 1 || (en.length === 1 && ex.length > 1)) return 'enum';
  if (en.length === 1) return 'enum';
  const t = Array.isArray(first.type) ? first.type.filter((x) => x !== 'null')[0] : first.type;
  if (t === 'array') {
    const it = Array.isArray(first.items) ? first.items[0] : first.items;
    return it ? `array of ${typeLabel(root, it) || 'items'}` : 'array';
  }
  if (ex.length > 1 && ex.every((e) => e.type === 'object' || e.properties)) return 'object (one of several)';
  return t ?? (first.properties ? 'object' : '');
}

const quote = (v: unknown) => JSON.stringify(v);

/** What to write for a new value of this schema, and where the caret goes. */
export function valueSnippet(root: Schema, s: Schema): { text: string; cursor: number } {
  const ex = expand(root, s);
  const first = ex[0] ?? s;
  const en = ex.flatMap(enumValues);
  const def = s.default ?? first.default;
  if (en.length > 0 && def === undefined) {
    const t = quote(en[0]);
    return { text: t, cursor: typeof en[0] === 'string' ? t.length - 1 : t.length };
  }
  if (def !== undefined) {
    const t = quote(def);
    return { text: t, cursor: typeof def === 'string' ? t.length - 1 : t.length };
  }
  const t = Array.isArray(first.type) ? first.type.find((x) => x !== 'null') : first.type;
  if (t === 'array') return { text: '[]', cursor: 1 };
  if (t === 'object' || first.properties || ex.length > 1) return { text: '{}', cursor: 1 };
  if (t === 'boolean') return { text: 'false', cursor: 5 };
  if (t === 'integer' || t === 'number') return { text: '0', cursor: 1 };
  return { text: '""', cursor: 1 };
}

interface DocLike {
  [k: string]: unknown;
}
const list = (doc: unknown, key: string): DocLike[] => {
  const v = doc && typeof doc === 'object' ? (doc as DocLike)[key] : undefined;
  return Array.isArray(v) ? (v.filter((x) => x && typeof x === 'object') as DocLike[]) : [];
};
const strings = (items: DocLike[], field: string): string[] => [...new Set(items.map((i) => i[field]).filter((x): x is string => typeof x === 'string' && x !== ''))];

/** Names defined elsewhere in the document that this position refers to. */
export function referencesFor(doc: unknown, key: string | null, parentKey: string | null): { values: string[]; detail: string } | null {
  if (key === 'upstream' || key === 'fallback') return { values: strings(list(doc, 'upstreams'), 'id'), detail: 'upstream in this document' };
  if (parentKey === 'listeners') return { values: strings(list(doc, 'listeners'), 'name'), detail: 'listener in this document' };
  if (key === 'tenant') return { values: [...new Set([...strings(list(doc, 'routes'), 'tenant'), ...strings(list(doc, 'upstreams'), 'tenant'), ...strings(list(doc, 'tcp_routes'), 'tenant'), ...strings(list(doc, 'udp_routes'), 'tenant')])], detail: 'tenant used in this document' };
  return null;
}

const matches = (label: string, prefix: string) => !prefix || label.toLowerCase().includes(prefix.toLowerCase());
const starts = (label: string, prefix: string) => label.toLowerCase().startsWith(prefix.toLowerCase());

function rank(items: Completion[], prefix: string): Completion[] {
  const kept = items.filter((i) => matches(i.label, prefix));
  if (!prefix) return kept;
  return [...kept].sort((a, b) => Number(starts(b.label, prefix)) - Number(starts(a.label, prefix)));
}

export function complete(input: { text: string; offset: number; schema: Schema; doc: unknown }): CompletionResult {
  const { text, offset, schema, doc } = input;
  const cur = scanCursor(text, offset);
  if (cur.position === 'none' || cur.container === null) return NONE;
  const containerSchemas = schemaAt(schema, cur.path, doc);
  const items: Completion[] = [];

  if (cur.position === 'key') {
    if (cur.container !== 'object') return NONE;
    const props = propertiesOf(pick(containerSchemas, cur.literals));
    // Another property follows the cursor: the new one needs a comma after it.
    const comma = !cur.keyHasColon && /^\s*"/.test(text.slice(cur.to)) ? ',' : '';
    for (const p of props) {
      if (cur.siblings.includes(p.name)) continue;
      const snip = valueSnippet(schema, p.schema);
      const head = `${quote(p.name)}`;
      const insert = cur.keyHasColon ? head : `${head}: ${snip.text}${comma}`;
      items.push({
        label: p.name,
        insert,
        cursor: cur.keyHasColon ? head.length : head.length + 2 + snip.cursor,
        kind: 'key',
        detail: `${typeLabel(schema, p.schema)}${p.required ? ', required' : ''}`.replace(/^, /, ''),
        doc: deref(schema, p.schema).description ?? expand(schema, p.schema)[0]?.description,
        required: p.required,
      });
    }
    return { from: cur.from, to: cur.to, items: rank(items, cur.prefix) };
  }

  // Value position: what the schema allows here, then names the document defines elsewhere.
  const parentKey = cur.container === 'array' ? (typeof cur.path[cur.path.length - 1] === 'string' ? (cur.path[cur.path.length - 1] as string) : null) : null;
  const targetPath: Seg[] = cur.container === 'object' ? [...cur.path, cur.key ?? ''] : [...cur.path, 0];
  const targets = cur.container === 'object' && cur.key === null ? [] : schemaAt(schema, targetPath, doc);
  const seen = new Set<string>();
  const add = (c: Completion) => {
    if (!seen.has(c.insert)) {
      seen.add(c.insert);
      items.push(c);
    }
  };
  const desc = (s: Schema) => s.description;
  for (const t of targets) {
    for (const v of enumValues(t)) {
      const text2 = quote(v);
      add({ label: String(v), insert: text2, cursor: text2.length, kind: 'value', detail: 'enum', doc: desc(t) });
    }
    const types = Array.isArray(t.type) ? t.type : t.type ? [t.type] : [];
    if (types.includes('boolean')) {
      for (const b of ['true', 'false']) add({ label: b, insert: b, cursor: b.length, kind: 'value', detail: 'boolean', doc: desc(t) });
    }
    // A tagged object: offer a starting object for the variant.
    const tag = t.properties?.type;
    const tagValues = tag ? expand(schema, tag).flatMap(enumValues) : [];
    if (tagValues.length === 1 && types.includes('object')) {
      const text2 = `{ "type": ${quote(tagValues[0])} }`;
      add({ label: `{ type: ${String(tagValues[0])} }`, insert: text2, cursor: text2.length - 2, kind: 'value', detail: 'object', doc: desc(t) });
    } else if (types.includes('object') || t.properties) {
      add({ label: '{}', insert: '{}', cursor: 1, kind: 'value', detail: 'object', doc: desc(t) });
    }
    if (types.includes('array')) add({ label: '[]', insert: '[]', cursor: 1, kind: 'value', detail: 'array', doc: desc(t) });
  }
  const refs = referencesFor(doc, cur.container === 'object' ? cur.key : null, parentKey);
  if (refs) {
    for (const r of refs.values) {
      const text2 = quote(r);
      add({ label: r, insert: text2, cursor: text2.length, kind: 'reference', detail: refs.detail });
    }
  }
  return { from: cur.from, to: cur.to, items: rank(items, cur.prefix) };
}
