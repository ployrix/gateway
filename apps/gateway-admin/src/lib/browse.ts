// The folder picker (`GET /browse/roots`, `GET /browse`): names under folders the server
// allow-lists with --browse-root. The server decides what is shown; this only navigates.

export interface BrowseRoot { root: number; path: string }

export interface BrowseEntry { name: string; kind: 'dir' | 'file' | 'link'; size?: number }

export interface Listing {
  root: number;
  path: string;
  absolute: string;
  entries: BrowseEntry[];
  omitted: number;
  truncated: boolean;
}

/** The path one level up, or null at the root. */
export function parent(path: string): string | null {
  if (!path) return null;
  const i = path.lastIndexOf('/');
  return i < 0 ? '' : path.slice(0, i);
}

export const child = (path: string, name: string) => (path ? `${path}/${name}` : name);

/** Breadcrumb steps: [label, path] from the root. */
export function crumbs(path: string): [string, string][] {
  const out: [string, string][] = [];
  let at = '';
  for (const p of path.split('/').filter(Boolean)) {
    at = child(at, p);
    out.push([p, at]);
  }
  return out;
}
