import { describe, expect, it } from 'vitest';
import { effectiveProfile, formToRouteLimits, routeLimitPlaceholders, routeLimitsToForm, validateRouteLimits } from './routeLimits';

describe('route limits', () => {
  it('reads and writes the document, keeping unknown fields and dropping empty ones', () => {
    const stored = { protection: 'standard', max_in_flight: 50, queue_timeout_ms: 500, future: 1 };
    const f = routeLimitsToForm(stored);
    expect(f).toEqual({ protection: 'standard', max_in_flight: '50', max_queue: '', queue_timeout: '0.5', max_body: { value: '', unit: 'MiB' } });
    expect(formToRouteLimits(stored, { ...f, max_queue: '10' })).toEqual({ ...stored, max_queue: 10 });
    expect(formToRouteLimits(stored, { ...f, protection: '', max_in_flight: '' })).toEqual({ queue_timeout_ms: 500, future: 1 });
    expect(formToRouteLimits(null, routeLimitsToForm(null))).toBeUndefined();
    expect(formToRouteLimits(undefined, { ...routeLimitsToForm(null), protection: 'off' })).toEqual({ protection: 'off' });
  });
  it('lets a queue lean on a profile, its own or the global one', () => {
    const q = { ...routeLimitsToForm(null), max_queue: '5' };
    expect(validateRouteLimits(q, '').max_queue).toMatch(/Needs a limit/);
    expect(validateRouteLimits(q, 'standard').max_queue).toBeUndefined();
    expect(validateRouteLimits({ ...q, protection: 'adaptive' }, '').max_queue).toBeUndefined();
    // The route's own "off" beats the global profile; an explicit 0 has no queue.
    expect(validateRouteLimits({ ...q, protection: 'off' }, 'standard').max_queue).toMatch(/Needs a limit/);
    expect(validateRouteLimits({ ...q, max_in_flight: '0' }, 'standard').max_queue).toMatch(/Needs a limit/);
  });
  it('refuses values the gateway refuses', () => {
    const f = { ...routeLimitsToForm(null), max_in_flight: '1000001', max_queue: 'x', queue_timeout: '601' };
    const e = validateRouteLimits(f, '');
    expect(Object.keys(e).sort()).toEqual(['max_in_flight', 'max_queue', 'queue_timeout']);
  });
  it('has the largest request body of the route', () => {
    const f = routeLimitsToForm({ max_request_body_bytes: 50 * 1024 * 1024 });
    expect(f.max_body).toEqual({ value: '50', unit: 'MiB' });
    expect(formToRouteLimits(null, { ...f, max_body: { value: '1', unit: 'GiB' } })).toEqual({ max_request_body_bytes: 1024 ** 3 });
    // None at all is a limit too.
    expect(formToRouteLimits(null, { ...f, max_body: { value: '0', unit: 'MiB' } })).toEqual({ max_request_body_bytes: 0 });
    for (const value of ['x', '-1', '2000000']) expect(validateRouteLimits({ ...f, max_body: { value, unit: 'MiB' } }, '').max_body, value).toBeTruthy();
    expect(validateRouteLimits(f, '').max_body).toBeUndefined();
  });
  it('shows what an empty field means', () => {
    const f = routeLimitsToForm(null);
    expect(effectiveProfile(f, '')).toBe('off');
    expect(routeLimitPlaceholders(f, '')).toEqual({ max_in_flight: 'off', max_queue: '0' });
    expect(routeLimitPlaceholders(f, 'standard')).toEqual({ max_in_flight: '2048', max_queue: '256' });
    expect(routeLimitPlaceholders({ ...f, protection: 'off' }, 'adaptive').max_in_flight).toBe('off');
  });
});
