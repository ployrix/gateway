// Sorting, searching and paging for DataTable. Pure, unit-tested.

export interface Column<T> {
  id: string;
  label: string;
  /** Present: the column can be sorted by this value. */
  sort?: (row: T) => string | number | null | undefined;
  /** Can be hidden from the column menu (identifying columns cannot). */
  hideable?: boolean;
  /** Right-aligned (numbers, times). */
  end?: boolean;
  /** Tailwind classes for the cell, e.g. `hidden md:table-cell`. */
  class?: string;
}

export interface SortState {
  id: string;
  dir: 'asc' | 'desc';
}

/** Clicking a header: ascending, then descending, then back to the given order. */
export function nextSort(cur: SortState | null, id: string): SortState | null {
  if (cur?.id !== id) return { id, dir: 'asc' };
  return cur.dir === 'asc' ? { id, dir: 'desc' } : null;
}

/** Sorted copy; empty values last in either direction; ties keep their order. */
export function sortRows<T>(rows: readonly T[], columns: readonly Column<T>[], sort: SortState | null): T[] {
  const by = sort && columns.find((c) => c.id === sort.id)?.sort;
  if (!sort || !by) return [...rows];
  const sign = sort.dir === 'asc' ? 1 : -1;
  return rows
    .map((row, i) => ({ row, i, v: by(row) }))
    .sort((a, b) => {
      const ea = a.v === null || a.v === undefined || a.v === '';
      const eb = b.v === null || b.v === undefined || b.v === '';
      if (ea || eb) return ea === eb ? a.i - b.i : ea ? 1 : -1;
      const c = typeof a.v === 'number' && typeof b.v === 'number' ? a.v - b.v : String(a.v).localeCompare(String(b.v), undefined, { numeric: true, sensitivity: 'base' });
      return c ? c * sign : a.i - b.i;
    })
    .map((x) => x.row);
}

/** Rows whose text contains every word of the query. */
export function searchRows<T>(rows: readonly T[], query: string, text: (row: T) => string): T[] {
  const words = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (words.length === 0) return [...rows];
  return rows.filter((r) => {
    const t = text(r).toLowerCase();
    return words.every((w) => t.includes(w));
  });
}

export interface PageInfo<T> {
  rows: T[];
  page: number;
  pages: number;
  from: number;
  to: number;
  total: number;
}

/** One page of rows; a page past the end falls back to the last one. */
export function pageOf<T>(rows: readonly T[], page: number, size: number): PageInfo<T> {
  const total = rows.length;
  const pages = Math.max(1, Math.ceil(total / size));
  const p = Math.min(Math.max(1, page), pages);
  const start = (p - 1) * size;
  const slice = rows.slice(start, start + size);
  return { rows: slice, page: p, pages, from: total ? start + 1 : 0, to: start + slice.length, total };
}
