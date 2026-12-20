import { describe, expect, it } from 'vitest';
import { nextSort, pageOf, searchRows, sortRows, type Column } from './table';

interface R {
  name: string;
  n: number | null;
}
const rows: R[] = [{ name: 'web10', n: 3 }, { name: 'web2', n: null }, { name: 'api', n: 7 }];
const cols: Column<R>[] = [{ id: 'name', label: 'Name', sort: (r) => r.name }, { id: 'n', label: 'N', sort: (r) => r.n }, { id: 'x', label: 'X' }];

describe('table', () => {
  it('cycles a header through ascending, descending and off', () => {
    expect(nextSort(null, 'name')).toEqual({ id: 'name', dir: 'asc' });
    expect(nextSort({ id: 'name', dir: 'asc' }, 'name')).toEqual({ id: 'name', dir: 'desc' });
    expect(nextSort({ id: 'name', dir: 'desc' }, 'name')).toBeNull();
    expect(nextSort({ id: 'name', dir: 'desc' }, 'n')).toEqual({ id: 'n', dir: 'asc' });
  });

  it('sorts names naturally and keeps empty values last', () => {
    expect(sortRows(rows, cols, { id: 'name', dir: 'asc' }).map((r) => r.name)).toEqual(['api', 'web2', 'web10']);
    expect(sortRows(rows, cols, { id: 'n', dir: 'asc' }).map((r) => r.n)).toEqual([3, 7, null]);
    expect(sortRows(rows, cols, { id: 'n', dir: 'desc' }).map((r) => r.n)).toEqual([7, 3, null]);
    // A column that cannot be sorted leaves the order alone.
    expect(sortRows(rows, cols, { id: 'x', dir: 'asc' })).toEqual(rows);
    expect(sortRows(rows, cols, null)).toEqual(rows);
  });

  it('searches for every word', () => {
    const text = (r: R) => `${r.name} ${r.n ?? ''}`;
    expect(searchRows(rows, 'WEB 3', text).map((r) => r.name)).toEqual(['web10']);
    expect(searchRows(rows, '  ', text)).toHaveLength(3);
  });

  it('pages rows and clamps the page', () => {
    const many = Array.from({ length: 23 }, (_, i) => i);
    expect(pageOf(many, 1, 10)).toMatchObject({ page: 1, pages: 3, from: 1, to: 10, total: 23 });
    expect(pageOf(many, 9, 10)).toMatchObject({ page: 3, from: 21, to: 23 });
    expect(pageOf([], 1, 10)).toMatchObject({ page: 1, pages: 1, from: 0, to: 0, total: 0 });
  });
});
