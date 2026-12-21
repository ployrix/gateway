import { describe, expect, it } from 'vitest';
import { otherRows } from './rows';

describe('otherRows', () => {
  const rows = [{ index: 0, id: 'api' }, { index: 1, id: 'web' }];
  it('leaves out the edited entry even when it is a copy (a $state proxy is not the same object)', () => {
    const editing = structuredClone(rows[0]!);
    expect(editing).not.toBe(rows[0]);
    expect(otherRows(rows, editing).map((r) => r.id)).toEqual(['web']);
  });
  it('keeps every entry when nothing is edited (a new entry)', () => {
    expect(otherRows(rows, null).map((r) => r.id)).toEqual(['api', 'web']);
  });
});
