import { api, ApiError, errorMessage } from './api';
import { toast } from './dialogs.svelte';
import type { ConfigPlan } from './domains';
import type { ConfigDraft } from './draft.svelte';

/**
 * What a form would change, asked of the server before anything is applied. What is applied is
 * what was previewed: a changed field makes the plan old, and an answer that comes after the
 * change is dropped.
 */
export class Preview<P extends ConfigPlan> {
  /** The plan for the fields as they are; null until the server made a valid one. */
  plan = $state.raw<P | null>(null);
  /** What is in the way: of the plan, or of applying the one that is shown. */
  problem = $state('');
  /** Whether something was entered: whoever leaves the dialog is asked first, with a plan or without. */
  touched = $state(false);
  /** Whether the dialog is gone. The one that is open by then is another, and not to be closed. */
  left = false;
  private doing = $state<'nothing' | 'asking' | 'applying'>('nothing');
  private seq = 0;

  /** `gone` is the `onDestroy` of the dialog. */
  constructor(gone: (leave: () => void) => void) {
    gone(() => (this.left = true));
  }

  get busy(): boolean {
    return this.doing !== 'nothing';
  }

  /** Whether the plan is on its way to the gateway. Nothing takes it back, so the dialog stays until the answer. */
  get applying(): boolean {
    return this.doing === 'applying';
  }

  /** Whether the plan can be applied. One that needs an owner is only shown to everyone else. */
  get ready(): boolean {
    return this.plan !== null && !this.plan.refused && !this.busy;
  }

  /** A field was changed. What is being applied already stays as it is. */
  changed(): void {
    if (this.applying) return;
    this.touched = true;
    this.seq++;
    this.plan = null;
    this.problem = '';
    this.doing = 'nothing';
  }

  /** Asks for the plan, or says what the form lacks. */
  async ask(question: string | (() => Promise<P>)): Promise<void> {
    if (this.busy) return;
    this.changed();
    if (typeof question === 'string') {
      this.problem = question;
      return;
    }
    const my = this.seq;
    this.doing = 'asking';
    try {
      const plan = await question();
      if (my !== this.seq) return;
      if (plan.valid) {
        this.plan = plan;
        this.problem = plan.refused ?? '';
      } else this.problem = plan.error ?? 'The result is not a valid configuration.';
    } catch (e) {
      if (my === this.seq) this.problem = errorMessage(e);
    } finally {
      if (my === this.seq) this.doing = 'nothing';
    }
  }

  /**
   * Applies the plan as a new version and loads it into `draft`, then calls `done` with its number.
   * Where that fails the plan is gone (see `problem`).
   */
  async apply(note: string, draft: Pick<ConfigDraft, 'dirty' | 'load'>, done: (version: number) => void): Promise<void> {
    if (!this.plan || !this.ready) return;
    this.doing = 'applying';
    try {
      const { version } = await api.apply(this.plan.document as never, this.plan.version, note);
      // What was edited since the dialog was left stays; applying it says that it is behind.
      if (!draft.dirty) await draft.load();
      done(version);
    } catch (e) {
      this.problem = errorMessage(e);
      this.plan = null;
      if (this.left) {
        // Without an answer nobody knows here what came of it.
        const refused = e instanceof ApiError && e.status >= 400 && e.status < 500;
        toast(refused ? `Not applied (${note}): ${this.problem}` : `Perhaps not applied (${note}): ${this.problem}. History and rollback shows it.`, 'error');
      }
    } finally {
      this.doing = 'nothing';
    }
  }
}
