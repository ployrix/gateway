import { afterEach, describe, expect, it, vi } from 'vitest';
import { api, ApiError } from './api';
import { toasts } from './dialogs.svelte';
import type { ConfigPlan } from './domains';
import { Preview } from './preview.svelte';

const plan = (what: string, more: Partial<ConfigPlan> = {}): ConfigPlan => ({ version: 7, document: { what }, notes: [], changes: [], valid: true, error: null, ...more });

/** An answer that comes when the test says so. */
function later<T>() {
  let come!: (v: T) => void;
  let fail!: (e: unknown) => void;
  const answer = new Promise<T>((resolve, reject) => {
    come = resolve;
    fail = reject;
  });
  return { answer, come, fail };
}

/** The configuration behind a dialog; `dirty`: edited since the dialog was left. */
const draft = (dirty = false) => ({ dirty, load: vi.fn(async () => {}) });

/** The preview of a dialog, and what happens when that is gone. */
function dialog() {
  let leave = () => {};
  const p = new Preview<ConfigPlan>((gone) => (leave = gone));
  return { p, leave: () => leave() };
}

afterEach(() => {
  vi.restoreAllMocks();
  toasts.items = [];
});

describe('asking for a plan', () => {
  it('shows the plan of a valid configuration, and why another cannot be applied', async () => {
    const p = new Preview<ConfigPlan>(() => {});
    await p.ask(async () => plan('a'));
    expect(p.plan?.document).toEqual({ what: 'a' });
    expect(p.problem).toBe('');
    await p.ask(async () => plan('b', { valid: false, error: 'routes[0]: no such upstream' }));
    expect(p.plan).toBeNull();
    expect(p.problem).toBe('routes[0]: no such upstream');
    await p.ask(async () => Promise.reject(new Error('cannot reach the admin server')));
    expect(p.plan).toBeNull();
    expect(p.problem).toBe('cannot reach the admin server');
    expect(p.busy).toBe(false);
  });

  it('says what the form lacks instead of asking', async () => {
    const p = new Preview<ConfigPlan>(() => {});
    await p.ask(async () => plan('a'));
    await p.ask('Give the document root.');
    expect(p.problem).toBe('Give the document root.');
    expect(p.plan).toBeNull();
    expect(p.busy).toBe(false);
  });

  it('shows a plan that this account may not apply, and says why', async () => {
    const p = new Preview<ConfigPlan>(() => {});
    await p.ask(async () => plan('a', { refused: 'target 127.0.0.1:80: only an owner may send traffic to this machine' }));
    expect(p.plan?.document).toEqual({ what: 'a' });
    expect(p.problem).toBe('target 127.0.0.1:80: only an owner may send traffic to this machine');
    expect(p.ready).toBe(false);
    await p.ask(async () => plan('b', { refused: null }));
    expect(p.problem).toBe('');
    expect(p.ready).toBe(true);
  });

  it('drops the plan when a field changes', async () => {
    const p = new Preview<ConfigPlan>(() => {});
    await p.ask(async () => plan('a'));
    p.changed();
    expect(p.plan).toBeNull();
    await p.ask('Give the document root.');
    p.changed();
    expect(p.problem).toBe('');
  });

  it('never shows an answer for fields that have changed since', async () => {
    const p = new Preview<ConfigPlan>(() => {});
    const [old, refused, now] = [later<ConfigPlan>(), later<ConfigPlan>(), later<ConfigPlan>()];
    const first = p.ask(() => old.answer);
    expect(p.busy).toBe(true);
    p.changed();
    // It can be asked again at once.
    expect(p.busy).toBe(false);
    const second = p.ask(() => refused.answer);
    p.changed();
    const third = p.ask(() => now.answer);
    old.come(plan('old'));
    refused.fail(new Error('too late'));
    await Promise.all([first, second]);
    expect(p.plan).toBeNull();
    expect(p.problem).toBe('');
    expect(p.busy).toBe(true);
    now.come(plan('now'));
    await third;
    expect(p.plan?.document).toEqual({ what: 'now' });
    expect(p.busy).toBe(false);
  });

  it('knows that something was entered, also after a correction took the plan away', async () => {
    const { p } = dialog();
    expect(p.touched).toBe(false);
    p.changed();
    expect(p.touched).toBe(true);
    const { p: asked } = dialog();
    await asked.ask(async () => plan('a'));
    asked.changed();
    expect(asked.plan).toBeNull();
    expect(asked.touched).toBe(true);
    const { p: lacking } = dialog();
    await lacking.ask('Give the document root.');
    expect(lacking.touched).toBe(true);
  });

  it('asks once while it waits for the answer', async () => {
    const p = new Preview<ConfigPlan>(() => {});
    const wait = later<ConfigPlan>();
    const question = vi.fn(() => wait.answer);
    const first = p.ask(question);
    await p.ask(question);
    wait.come(plan('a'));
    await first;
    expect(question).toHaveBeenCalledTimes(1);
    expect(p.plan).not.toBeNull();
  });
});

describe('applying a plan', () => {
  it('sends the document that was previewed with the version it was made from', async () => {
    const put = vi.spyOn(api, 'apply').mockResolvedValue({ version: 8 });
    const p = new Preview<ConfigPlan>(() => {});
    await p.ask(async () => plan('a'));
    const done = vi.fn();
    await p.apply('app static on shop', draft(), done);
    expect(put).toHaveBeenCalledExactlyOnceWith({ what: 'a' }, 7, 'app static on shop');
    expect(done).toHaveBeenCalledExactlyOnceWith(8);
    expect(p.busy).toBe(false);
  });

  it('applies nothing without a plan for the fields as they are, or against a refusal', async () => {
    const put = vi.spyOn(api, 'apply').mockResolvedValue({ version: 8 });
    const p = new Preview<ConfigPlan>(() => {});
    const done = vi.fn();
    await p.apply('', draft(), done);
    await p.ask(async () => plan('a'));
    p.changed();
    await p.apply('', draft(), done);
    await p.ask(async () => plan('a', { refused: 'only an owner may' }));
    await p.apply('', draft(), done);
    expect(put).not.toHaveBeenCalled();
    expect(done).not.toHaveBeenCalled();
  });

  it('applies once, and a field changed meanwhile does not take the plan away', async () => {
    const sent = later<{ version: number }>();
    const put = vi.spyOn(api, 'apply').mockReturnValue(sent.answer);
    const p = new Preview<ConfigPlan>(() => {});
    await p.ask(async () => plan('a'));
    const done = vi.fn();
    const first = p.apply('', draft(), done);
    await p.apply('', draft(), done);
    p.changed();
    expect(p.plan).not.toBeNull();
    expect(p.busy).toBe(true);
    sent.come({ version: 8 });
    await first;
    expect(put).toHaveBeenCalledTimes(1);
    expect(done).toHaveBeenCalledTimes(1);
  });

  it('needs a new plan after a refusal', async () => {
    vi.spyOn(api, 'apply').mockRejectedValue(new Error('the configuration is version 8, not 7'));
    const p = new Preview<ConfigPlan>(() => {});
    await p.ask(async () => plan('a'));
    const done = vi.fn();
    await p.apply('', draft(), done);
    expect(p.plan).toBeNull();
    expect(p.problem).toBe('the configuration is version 8, not 7');
    expect(p.busy).toBe(false);
    expect(done).not.toHaveBeenCalled();
  });

  it('says while the plan is on its way, which nothing takes back', async () => {
    const sent = later<{ version: number }>();
    vi.spyOn(api, 'apply').mockReturnValue(sent.answer);
    const { p } = dialog();
    const wait = later<ConfigPlan>();
    const asked = p.ask(() => wait.answer);
    expect(p.applying).toBe(false);
    wait.come(plan('a'));
    await asked;
    const applied = p.apply('', draft(), vi.fn());
    expect(p.applying).toBe(true);
    sent.come({ version: 8 });
    await applied;
    expect(p.applying).toBe(false);
  });

  it('loads the new version before it is done', async () => {
    vi.spyOn(api, 'apply').mockResolvedValue({ version: 8 });
    const { p } = dialog();
    await p.ask(async () => plan('a'));
    const d = draft();
    await p.apply('', d, () => expect(d.load).toHaveBeenCalledTimes(1));
    expect(p.problem).toBe('');
    expect(d.load).toHaveBeenCalledTimes(1);
  });

  it('knows when its dialog is gone, and leaves what was edited since', async () => {
    const sent = later<{ version: number }>();
    vi.spyOn(api, 'apply').mockReturnValue(sent.answer);
    const { p, leave } = dialog();
    await p.ask(async () => plan('a'));
    const d = draft();
    let left: boolean | undefined;
    const applied = p.apply('app static on docs', d, () => (left = p.left));
    expect(p.left).toBe(false);
    leave();
    d.dirty = true;
    sent.come({ version: 8 });
    await applied;
    expect(left).toBe(true);
    expect(d.load).not.toHaveBeenCalled();
    expect(toasts.items).toEqual([]);
  });

  it('says what was not applied where the dialog cannot say it any more', async () => {
    const sent = later<{ version: number }>();
    vi.spyOn(api, 'apply').mockReturnValue(sent.answer);
    const { p, leave } = dialog();
    await p.ask(async () => plan('a'));
    const applied = p.apply('app static on docs', draft(), vi.fn());
    leave();
    sent.fail(new ApiError(409, 'the configuration is version 8, not 7'));
    await applied;
    expect(toasts.items).toMatchObject([{ kind: 'error', message: 'Not applied (app static on docs): the configuration is version 8, not 7' }]);
    // A dialog that is still there says it itself.
    const { p: open } = dialog();
    await open.ask(async () => plan('a'));
    vi.spyOn(api, 'apply').mockRejectedValue(new Error('no'));
    await open.apply('', draft(), vi.fn());
    expect(open.problem).toBe('no');
    expect(toasts.items).toHaveLength(1);
  });

  it('does not claim to know what came of it when the connection broke', async () => {
    for (const [status, message] of [[0, 'cannot reach the admin server'], [502, 'the gateway did not answer within 15 s']] as const) {
      toasts.items = [];
      const sent = later<{ version: number }>();
      vi.spyOn(api, 'apply').mockReturnValue(sent.answer);
      const { p, leave } = dialog();
      await p.ask(async () => plan('a'));
      const applied = p.apply('domain example.com', draft(), vi.fn());
      leave();
      sent.fail(new ApiError(status, message));
      await applied;
      expect(toasts.items).toMatchObject([{ kind: 'error', message: `Perhaps not applied (domain example.com): ${message}. History and rollback shows it.` }]);
    }
  });
});

describe('the dialogs that show a plan', () => {
  const pages = import.meta.glob<string>('../pages/config/*.svelte', { query: '?raw', import: 'default', eager: true });
  const dialogs = Object.entries(pages).filter(([, code]) => code.includes('new Preview<'));

  it('stay while it is applied, and ask before what was entered is lost', () => {
    expect(dialogs).toHaveLength(6);
    for (const [file, code] of dialogs) expect(code, file).toMatch(/<Modal bind:open[^>]* dirty=\{[^}]*preview\.touched\} dismissable=\{!preview\.applying\}/);
  });

  it('leave the keyboard on the button that was pressed', () => {
    // A button that is switched off loses the focus, and the keyboard starts again at the top.
    for (const [file, code] of dialogs) expect(code, file).not.toMatch(/ disabled=\{!?preview\.(busy|ready)/);
  });
});
