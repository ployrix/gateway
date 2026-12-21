/** A list entry with its place in the document's array. */
export interface Indexed {
  index: number;
}

/**
 * The entries other than the one being edited. Compared by place, not identity: a row kept in
 * `$state` is a proxy of the row it was copied from, so `r !== editing` holds for every row and
 * an edited entry would collide with its own id.
 */
export function otherRows<T extends Indexed>(rows: readonly T[], editing: Indexed | null | undefined): T[] {
  return editing ? rows.filter((r) => r.index !== editing.index) : [...rows];
}
