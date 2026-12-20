// Theme preference. Light is the product default; 'dark' or 'system' (follow the
// OS) are opt-in and stored in localStorage.
export type ThemePref = 'system' | 'light' | 'dark';
const KEY = 'ployrix.theme';

export function readTheme(storage: Pick<Storage, 'getItem'> | undefined = safeStorage()): ThemePref {
  try {
    const v = storage?.getItem(KEY);
    return v === 'dark' || v === 'system' ? v : 'light';
  } catch {
    return 'light';
  }
}

export function writeTheme(pref: ThemePref, storage: Pick<Storage, 'setItem' | 'removeItem'> | undefined = safeStorage()): void {
  try {
    if (pref === 'light') storage?.removeItem(KEY);
    else storage?.setItem(KEY, pref);
  } catch {
    // storage blocked (private mode / policy): preference lasts for this page only
  }
}

export function applyTheme(pref: ThemePref, root: HTMLElement = document.documentElement): void {
  root.dataset.theme = pref;
}

function safeStorage(): Storage | undefined {
  try {
    return globalThis.localStorage;
  } catch {
    return undefined;
  }
}
