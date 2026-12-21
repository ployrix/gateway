import { api, ApiError, errorMessage } from './api';
import type { Schema } from './completion';
import { docText } from './format';
import { parseDoc, pretty, summarize, type Doc } from './gwconfig';
import { syntaxError, type SyntaxProblem } from './jsonpath';
import { isStaleBase } from './versions';

/** A validation error at a path of the document (`routes[0].hosts`; empty for the whole document). */
export type CheckError = { path: string; message: string };
/** `hint`: what the gateway suggests doing about a rejected document. */
export type Check = { state: 'idle' | 'checking' | 'ok' | 'bad'; message: string; errors?: CheckError[]; hint?: string };

/**
 * The configuration being edited: one text shared by the JSON editor and every form, so
 * switching tabs never loses an edit. Forms change the text through `setDoc`.
 */
export class ConfigDraft {
  base = $state<number | null>(null);
  savedText = $state('');
  text = $state('');
  loading = $state(true);
  loadError = $state('');
  conflict = $state(false);
  applyError = $state('');
  busy = $state(false);
  check = $state<Check>({ state: 'idle', message: '' });
  schema = $state.raw<Schema | null>(null);
  schemaError = $state('');

  doc = $derived(parseDoc(this.text));
  saved = $derived(parseDoc(this.savedText));
  /** Why the text cannot be used by the forms; null when it is a JSON object. */
  problem = $derived<SyntaxProblem | null>(this.text.trim() === '' && this.savedText === '' ? null : (syntaxError(this.text) ?? (this.doc ? null : { line: 1, column: 1, message: 'The document must be a JSON object.' })));
  usable = $derived(this.problem === null && this.doc !== null);
  dirty = $derived(this.text !== this.savedText);
  changes = $derived(summarize(this.saved, this.doc));

  private timer: ReturnType<typeof setTimeout> | undefined;
  private seq = 0;

  async load() {
    this.loading = true;
    this.loadError = '';
    try {
      const c = await api.config();
      this.base = c.version;
      this.savedText = docText(c.document);
      this.text = this.savedText;
      this.conflict = false;
      this.applyError = '';
      this.check = { state: 'idle', message: '' };
    } catch (e) {
      this.loadError = errorMessage(e);
    } finally {
      this.loading = false;
    }
  }

  async loadSchema() {
    try {
      this.schema = await api.configSchema();
      this.schemaError = '';
    } catch (e) {
      this.schemaError = errorMessage(e);
    }
  }

  /** A form's edit: the whole document is written back, other settings untouched. */
  setDoc(d: Doc) {
    this.text = pretty(d);
  }

  discard() {
    this.text = this.savedText;
    this.applyError = '';
  }

  /** Checks the text with the gateway shortly after the last keystroke. */
  scheduleCheck() {
    clearTimeout(this.timer);
    const seq = ++this.seq;
    if (!this.dirty || !this.usable) {
      this.check = { state: 'idle', message: '' };
      return;
    }
    this.check = { state: 'checking', message: 'Checking…' };
    const doc = this.doc;
    this.timer = setTimeout(async () => {
      try {
        const r = await api.validate(doc);
        if (seq !== this.seq) return;
        this.check = r.valid
          ? { state: 'ok', message: 'The gateway accepts this configuration.' }
          : { state: 'bad', message: r.error ?? 'The gateway rejects this configuration.', errors: r.errors ?? [], ...(r.hint ? { hint: r.hint } : {}) };
      } catch (e) {
        if (seq === this.seq) this.check = { state: 'bad', message: `Could not check: ${errorMessage(e)}` };
      }
    }, 500);
  }

  /** Applies the draft as a new version. Returns the version, or null when it failed (see `conflict` and `applyError`). */
  async apply(note: string): Promise<number | null> {
    if (!this.doc) return null;
    this.busy = true;
    this.applyError = '';
    try {
      const r = await api.apply(this.doc, this.base, note);
      await this.load();
      return r.version;
    } catch (e) {
      if (e instanceof ApiError && isStaleBase(e)) this.conflict = true;
      else this.applyError = errorMessage(e);
      return null;
    } finally {
      this.busy = false;
    }
  }

  dispose() {
    clearTimeout(this.timer);
    this.seq++;
  }
}
