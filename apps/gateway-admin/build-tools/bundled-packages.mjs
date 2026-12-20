// @ts-check
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, join, resolve } from 'node:path';

/**
 * Build only: records the npm packages whose code or files end up in the bundle (modules with
 * rendered code, and emitted assets such as fonts), with version and licence, in
 * `build-meta/bundled-packages.json` for release SBOM generation.
 * Written outside `dist/`, so it is never embedded in the binary.
 */
export function bundledPackages() {
  let root = '.';
  return {
    name: 'ployrix-bundled-packages',
    apply: /** @type {const} */ ('build'),
    /** @param {{ root: string }} c */
    configResolved(c) {
      root = c.root;
    },
    /**
     * @param {unknown} _options
     * @param {Record<string, any>} bundle
     */
    generateBundle(_options, bundle) {
      /** @type {Set<string>} */
      const files = new Set();
      for (const item of Object.values(bundle)) {
        if (item.type === 'chunk') {
          for (const [id, m] of Object.entries(/** @type {Record<string, { renderedLength: number }>} */ (item.modules))) {
            if (m.renderedLength > 0) files.add(id);
          }
        } else {
          for (const f of item.originalFileNames ?? []) files.add(f);
        }
      }
      /** @type {Map<string, { name: string, version: string, license: string }>} */
      const found = new Map();
      for (const raw of files) {
        const id = raw.replace(/^\0/, '').split('?')[0] ?? '';
        const at = id.lastIndexOf('node_modules/');
        if (at < 0) continue;
        const [first = '', second = ''] = id.slice(at + 'node_modules/'.length).split('/');
        const name = first.startsWith('@') ? `${first}/${second}` : first;
        const base = id.slice(0, at) + 'node_modules/' + name;
        const dir = isAbsolute(base) ? base : resolve(root, base);
        const manifest = join(dir, 'package.json');
        if (!existsSync(manifest)) continue;
        /** @type {{ name?: string, version?: string, license?: string }} */
        const pkg = JSON.parse(readFileSync(manifest, 'utf8'));
        if (!pkg.name || !pkg.version) continue;
        found.set(`${pkg.name}@${pkg.version}`, { name: pkg.name, version: pkg.version, license: pkg.license ?? '' });
      }
      const packages = [...found.values()].sort((a, b) => (a.name + a.version < b.name + b.version ? -1 : 1));
      const out = join(root, 'build-meta', 'bundled-packages.json');
      mkdirSync(dirname(out), { recursive: true });
      writeFileSync(out, JSON.stringify({ packages }, null, 2) + '\n');
    },
  };
}
