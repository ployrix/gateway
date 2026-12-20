import { defineConfig } from 'vitest/config';
import tailwindcss from '@tailwindcss/vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';
// Build only: lists the npm packages in the bundle for the release SBOM (build-tools/).
import { bundledPackages } from './build-tools/bundled-packages.mjs';

export default defineConfig(({ mode }) => ({
  // Vitest runs in Node; compile runes for the browser there too.
  plugins: [
    tailwindcss(),
    svelte({ dynamicCompileOptions: () => (mode === 'test' ? { generate: 'client' } : undefined) }),
    bundledPackages(),
  ],
  server: {
    host: true,
    proxy: { '/api': { target: 'http://127.0.0.1:9443', changeOrigin: false } },
  },
  build: {
    target: 'es2022',
    outDir: 'dist',
    assetsDir: 'assets',
    emptyOutDir: true,
    sourcemap: false,
    modulePreload: { polyfill: false },
  },
  test: {
    environment: 'node',
    include: ['src/**/*.test.ts'],
    alias: [{ find: /^svelte$/, replacement: decodeURIComponent(new URL('./node_modules/svelte/src/index-client.js', import.meta.url).pathname) }],
    server: { deps: { inline: [/svelte/] } },
  },
}));
