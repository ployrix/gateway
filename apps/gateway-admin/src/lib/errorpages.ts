// A route's own error pages (`middlewares.errors`) and the top-level `error_pages` setting as
// form state, with the gateway's own checks (crates/config, `ErrorPages`, `error_page_key`,
// `error_status_range`). Empty fields are left out of the document, as the gateway writes it.
import { isObject, merge, str, strs, type Item } from './gwconfig';

export const MAX_STATUS_ENTRIES = 32;
export const MAX_PAGE_BYTES = 64 * 1024;
export const MAX_PAGES_BYTES = 512 * 1024;
export const MAX_DIR_BYTES = 1024;

/** Keys offered when adding a page. */
export const PAGE_KEY_SUGGESTIONS = ['404', '403', '429', '500', '502', '503', '504', '4xx', '5xx'] as const;
export const STATUS_SUGGESTIONS = ['404', '500-599', '502', '503', '504', '400-499'] as const;

export interface PageRow {
  key: string;
  html: string;
}

export interface ErrorPagesForm {
  on: boolean;
  status: string[];
  pages: PageRow[];
  dir: string;
  intercept: boolean;
}

const encoder = new TextEncoder();
/** Length in UTF-8 bytes, as the gateway counts it. */
export const utf8Bytes = (s: string): number => encoder.encode(s).length;

function code(s: string): number | null {
  if (!/^\d{3}$/.test(s)) return null;
  const n = Number(s);
  return n >= 400 && n <= 599 ? n : null;
}

/** The codes a page key covers, or null when it is not a key. */
export function pageKeyRange(key: string): [number, number] | null {
  if (key === '4xx') return [400, 499];
  if (key === '5xx') return [500, 599];
  const c = code(key);
  return c === null ? null : [c, c];
}

/** Why a page key would be refused (the phrase after the key), or null. */
export function pageKeyProblem(key: string): string | null {
  if (key === '') return 'is empty';
  return pageKeyRange(key) ? null : 'is not a code within 400-599 or 4xx / 5xx';
}

/** Why a status entry ("404", "500-599") would be refused (the phrase after it), or null. */
export function statusEntryProblem(entry: string): string | null {
  const parts = entry.split('-');
  if (parts.length === 1) return code(entry) === null ? 'is not a code within 400-599' : null;
  if (parts.length !== 2) return 'is not a code or a range such as 500-599';
  const [a, b] = parts.map(code);
  if (a == null || b == null) return 'is not a range within 400-599 such as 500-599';
  return a <= b ? null : 'starts after it ends';
}

/** Why a pages directory would be refused, or null. */
export function dirProblem(dir: string): string | null {
  if (!dir.startsWith('/')) return 'Must be an absolute path.';
  if (utf8Bytes(dir) > MAX_DIR_BYTES) return `At most ${MAX_DIR_BYTES} bytes.`;
  if (dir.includes('\0')) return 'Must not contain NUL.';
  if (dir.split('/').some((c) => c === '.' || c === '..')) return "Must not contain '.' or '..'.";
  return null;
}

export function errorPagesToForm(e: Item | null): ErrorPagesForm {
  const pages = isObject(e?.pages) ? Object.entries(e.pages).map(([key, v]) => ({ key, html: typeof v === 'string' ? v : '' })) : [];
  return { on: e !== null, status: strs(e ?? {}, 'status'), pages, dir: str(e ?? {}, 'dir'), intercept: e?.intercept_upstream === true };
}

/** The `errors` object (fields the form does not know are kept), or undefined when off. */
export function formToErrorPages(original: Item | null, f: ErrorPagesForm): Item | undefined {
  if (!f.on) return undefined;
  const pages = f.pages.filter((p) => p.key.trim() !== '');
  const status = f.status.map((s) => s.trim()).filter(Boolean);
  return merge(original, {
    status: status.length ? status : undefined,
    pages: pages.length ? Object.fromEntries(pages.map((p) => [p.key.trim(), p.html])) : undefined,
    dir: f.dir.trim() || undefined,
    intercept_upstream: f.intercept ? true : undefined,
  });
}

/** Errors by field: `ep`, `ep_status`, `ep_pages`, `ep_page.<i>`, `ep_dir`. */
export function validateErrorPages(f: ErrorPagesForm): Record<string, string> {
  const e: Record<string, string> = {};
  if (!f.on) return e;
  const pages = f.pages.filter((p) => p.key.trim() !== '' || p.html !== '');
  const dir = f.dir.trim();
  if (pages.length === 0 && dir === '' && !f.intercept) e.ep = 'Add a page, a directory or replace the app’s error responses.';
  if (f.status.length > MAX_STATUS_ENTRIES) e.ep_status = `At most ${MAX_STATUS_ENTRIES} entries.`;
  else {
    const bad = f.status.find((s) => statusEntryProblem(s) !== null);
    if (bad !== undefined) e.ep_status = `"${bad}" ${statusEntryProblem(bad)}.`;
    else if (f.intercept && f.status.length === 0) e.ep_status = 'List the codes to replace, e.g. 500-599.';
  }
  const seen = new Set<string>();
  let total = 0;
  f.pages.forEach((p, i) => {
    const key = p.key.trim();
    if (key === '' && p.html === '') return;
    const bytes = utf8Bytes(p.html);
    total += bytes;
    const keyWhy = pageKeyProblem(key);
    if (keyWhy) e[`ep_page.${i}`] = `"${key}" ${keyWhy}.`;
    else if (seen.has(key)) e[`ep_page.${i}`] = `"${key}" is listed twice.`;
    else if (p.html.trim() === '') e[`ep_page.${i}`] = 'The page is empty.';
    else if (bytes > MAX_PAGE_BYTES) e[`ep_page.${i}`] = `${bytes} bytes; at most ${MAX_PAGE_BYTES} (64 KiB).`;
    else if (p.html.includes('\0')) e[`ep_page.${i}`] = 'The page contains NUL.';
    seen.add(key);
  });
  if (total > MAX_PAGES_BYTES) e.ep_pages = `${total} bytes in all; at most ${MAX_PAGES_BYTES} (512 KiB) per route.`;
  if (dir !== '') {
    const why = dirProblem(dir);
    if (why) e.ep_dir = why;
  }
  return e;
}

// ---- preview --------------------------------------------------------------------------------

export const REASONS: Record<number, string> = {
  400: 'Bad Request', 401: 'Unauthorized', 402: 'Payment Required', 403: 'Forbidden', 404: 'Not Found', 405: 'Method Not Allowed', 406: 'Not Acceptable', 407: 'Proxy Authentication Required', 408: 'Request Timeout', 409: 'Conflict', 410: 'Gone', 411: 'Length Required', 412: 'Precondition Failed', 413: 'Content Too Large', 414: 'URI Too Long', 415: 'Unsupported Media Type', 416: 'Range Not Satisfiable', 417: 'Expectation Failed', 418: "I'm a teapot", 421: 'Misdirected Request', 422: 'Unprocessable Content', 423: 'Locked', 424: 'Failed Dependency', 425: 'Too Early', 426: 'Upgrade Required', 428: 'Precondition Required', 429: 'Too Many Requests', 431: 'Request Header Fields Too Large', 451: 'Unavailable For Legal Reasons',
  500: 'Internal Server Error', 501: 'Not Implemented', 502: 'Bad Gateway', 503: 'Service Unavailable', 504: 'Gateway Timeout', 505: 'HTTP Version Not Supported', 506: 'Variant Also Negotiates', 507: 'Insufficient Storage', 508: 'Loop Detected', 510: 'Not Extended', 511: 'Network Authentication Required',
};

export interface Sample {
  status: number;
  reason: string;
  request_id: string;
  host: string;
}

/** Sample values for the preview of a page key: its own code, 404 for 4xx, 502 otherwise. */
export function sampleFor(key: string): Sample {
  const r = pageKeyRange(key);
  const status = r && r[0] === r[1] ? r[0] : key === '4xx' ? 404 : 502;
  return { status, reason: REASONS[status] ?? '', request_id: 'a1b2c3d4', host: 'example.com' };
}

export function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] as string);
}

/** The page with `{{status}}`, `{{reason}}`, `{{request_id}}` and `{{host}}` filled in, HTML-escaped. */
export function fillPlaceholders(html: string, v: Sample): string {
  const values: Record<string, string> = { status: String(v.status), reason: v.reason, request_id: v.request_id, host: v.host };
  return html.replace(/\{\{(status|reason|request_id|host)\}\}/g, (_, name: string) => escapeHtml(values[name] ?? ''));
}

// ---- top-level setting ---------------------------------------------------------------------

export const brandingOf = (doc: Item): boolean => !(isObject(doc.error_pages) && doc.error_pages.branding === false);

/** The `error_pages` object for a branding choice: undefined for the default (on). */
export function brandingToSettings(original: unknown, branding: boolean): Item | undefined {
  const out = merge(isObject(original) ? original : null, { branding: branding ? undefined : false });
  return Object.keys(out).length ? out : undefined;
}

// ---- preview requests -----------------------------------------------------------------------

export interface PreviewRequest {
  html: string;
  status: number;
  host: string;
}

export interface PreviewReply {
  id: string;
  request_id: string;
}

/**
 * Asks for a preview a short while after the last change. An answer that a newer request
 * overtook is dropped, and so is one for a request that was cancelled.
 */
export class PreviewSource {
  private timer: ReturnType<typeof setTimeout> | undefined;
  private seq = 0;

  constructor(
    private readonly fetcher: (r: PreviewRequest) => Promise<PreviewReply>,
    private readonly wait = 400,
  ) {}

  request(r: PreviewRequest, onReply: (p: PreviewReply) => void, onError: (message: string) => void): void {
    clearTimeout(this.timer);
    const mine = ++this.seq;
    this.timer = setTimeout(() => {
      this.fetcher(r).then(
        (p) => mine === this.seq && onReply(p),
        (e: unknown) => mine === this.seq && onError(e instanceof Error ? e.message : String(e)),
      );
    }, this.wait);
  }

  cancel(): void {
    clearTimeout(this.timer);
    this.seq++;
  }
}
