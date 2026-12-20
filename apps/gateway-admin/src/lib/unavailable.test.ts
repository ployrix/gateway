import { describe, expect, it, vi } from 'vitest';
import { ApiError } from './api';
import { answering503Text, removedText, unavailableNotice } from './unavailable';
import { RemoveUnavailable, type RemoveDeps } from './unavailable.svelte';
import type { LeftOutPart, RemoveUnavailableResult } from './types';

const parts: LeftOutPart[] = [
  { path: 'ai', what: 'AI gateway settings' },
  { path: 'routes[2].action', what: "route 'chat'" },
];

describe('the banner for parts this build cannot serve', () => {
  it('is absent when the gateway serves everything stored', () => {
    expect(unavailableNotice({}, true)).toBeNull();
    expect(unavailableNotice({ left_out: [], left_out_total: 0 }, true)).toBeNull();
    expect(unavailableNotice(null, true)).toBeNull();
  });

  it('says how many parts are left out and what that means', () => {
    const n = unavailableNotice({ left_out: parts, left_out_total: 2 }, true)!;
    expect(n.count).toBe(2);
    expect(n.text).toBe('2 parts of the stored configuration are not served: this build has no AI gateway, or the trusted proxies trust nearly every peer (that listener trusts none). Routes that need the AI gateway answer 503, and every configuration change is refused until they are removed.');
    expect(n.named).toEqual(['AI gateway settings', "route 'chat'"]);
    expect(n.more).toBe(0);
  });

  it('reads right for a single part', () => {
    const n = unavailableNotice({ left_out: [parts[0]!], left_out_total: 1 }, true)!;
    expect(n.text).toBe('1 part of the stored configuration is not served: this build has no AI gateway, or the trusted proxies trust nearly every peer (that listener trusts none). Routes that need the AI gateway answer 503, and every configuration change is refused until it is removed.');
  });

  it('counts the total, not only the parts the gateway lists', () => {
    const many = Array.from({ length: 50 }, (_, i) => ({ path: `routes[${i}].action`, what: `route 'r${i}'` }));
    const n = unavailableNotice({ left_out: many, left_out_total: 64 }, true)!;
    expect(n.count).toBe(64);
    expect(n.named).toEqual(["route 'r0'", "route 'r1'", "route 'r2'"]);
    expect(n.more).toBe(61);
  });

  it('offers removal only to accounts that may change the configuration', () => {
    expect(unavailableNotice({ left_out: parts, left_out_total: 2 }, true)!.canRemove).toBe(true);
    const viewer = unavailableNotice({ left_out: parts, left_out_total: 2 }, false)!;
    expect(viewer.canRemove).toBe(false);
    expect(viewer.count).toBe(2);
  });

  it('says that routes stay and answer 503 instead of being deleted', () => {
    expect(answering503Text([])).toBe('');
    expect(answering503Text(['llm'])).toBe("Route 'llm' will answer 503; delete it yourself if you want its requests to go to another route.");
    expect(answering503Text(['a', 'b'])).toBe("Routes 'a', 'b' will answer 503; delete them yourself if you want their requests to go to another route.");
  });

  it('words the success message by count', () => {
    expect(removedText(parts, 9)).toBe('Removed 2 unavailable parts (configuration version 9).');
    expect(removedText([parts[0]!], 9)).toBe('Removed 1 unavailable part (configuration version 9).');
  });
});

describe('removing the unavailable parts', () => {
  function deps(over: Partial<RemoveDeps> = {}) {
    return {
      call: vi.fn(async (body: { dry_run: true } | { base: number }): Promise<RemoveUnavailableResult> =>
        'dry_run' in body ? { version: 7, removed: parts, applied: false } : { version: 8, removed: parts, applied: true }),
      refresh: vi.fn(async () => {}),
      notify: vi.fn(),
      ...over,
    };
  }

  it('lists every part from a dry run before anything changes', async () => {
    const d = deps();
    const flow = new RemoveUnavailable(d);
    await flow.start();
    expect(d.call).toHaveBeenCalledTimes(1);
    expect(d.call).toHaveBeenCalledWith({ dry_run: true });
    expect(flow.open).toBe(true);
    expect(flow.phase).toBe('ready');
    expect(flow.plan?.removed).toEqual(parts);
    expect(flow.canConfirm).toBe(true);
    expect(d.refresh).not.toHaveBeenCalled();
  });

  it('confirming posts the version the dry run saw, then reloads and says so', async () => {
    const d = deps();
    const flow = new RemoveUnavailable(d);
    await flow.start();
    expect(await flow.confirm()).toBe(true);
    expect(d.call).toHaveBeenLastCalledWith({ base: 7 });
    expect(d.notify).toHaveBeenCalledWith('Removed 2 unavailable parts (configuration version 8).');
    expect(d.refresh).toHaveBeenCalledTimes(1);
    expect(flow.open).toBe(false);
  });

  it('shows a failed dry run in the dialog and cannot be confirmed', async () => {
    const d = deps({ call: vi.fn(async () => Promise.reject(new ApiError(403, 'this account cannot change the configuration'))) });
    const flow = new RemoveUnavailable(d);
    await flow.start();
    expect(flow.open).toBe(true);
    expect(flow.error).toBe('this account cannot change the configuration');
    expect(flow.canConfirm).toBe(false);
    expect(await flow.confirm()).toBe(false);
    expect(d.call).toHaveBeenCalledTimes(1);
  });

  it('shows a failed removal in the dialog and keeps the list', async () => {
    const call = vi.fn(async (body: { dry_run: true } | { base: number }): Promise<RemoveUnavailableResult> => {
      if ('dry_run' in body) return { version: 7, removed: parts, applied: false };
      throw new ApiError(500, 'the gateway did not take the new version');
    });
    const d = deps({ call });
    const flow = new RemoveUnavailable(d);
    await flow.start();
    expect(await flow.confirm()).toBe(false);
    expect(flow.open).toBe(true);
    expect(flow.error).toBe('the gateway did not take the new version');
    expect(flow.plan?.removed).toEqual(parts);
    expect(flow.canConfirm).toBe(true);
    expect(d.notify).not.toHaveBeenCalled();
    expect(d.refresh).not.toHaveBeenCalled();
  });

  it('lists again when the configuration changed under the dry run', async () => {
    let version = 7;
    const call = vi.fn(async (body: { dry_run: true } | { base: number }): Promise<RemoveUnavailableResult> => {
      if ('dry_run' in body) return { version, removed: parts, applied: false };
      if (body.base !== 9) {
        version = 9;
        throw new ApiError(409, 'configuration changed');
      }
      return { version: 10, removed: parts, applied: true };
    });
    const flow = new RemoveUnavailable(deps({ call }));
    await flow.start();
    expect(await flow.confirm()).toBe(false);
    expect(flow.error).toContain('configuration changed');
    expect(flow.plan?.version).toBe(9);
    expect(await flow.confirm()).toBe(true);
    expect(call).toHaveBeenLastCalledWith({ base: 9 });
  });

  it('has nothing to confirm when the dry run finds nothing', async () => {
    const flow = new RemoveUnavailable(deps({ call: vi.fn(async () => ({ version: 7, removed: [], applied: false })) }));
    await flow.start();
    expect(flow.canConfirm).toBe(false);
  });
});
