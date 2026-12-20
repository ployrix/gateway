import type { Plugin } from 'vite';

/** Build only: writes build-meta/bundled-packages.json (npm packages in the bundle). */
export function bundledPackages(): Plugin;
