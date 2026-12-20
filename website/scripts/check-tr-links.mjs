// Fails when a Turkish page links to an English docs page: every page has a
// Turkish counterpart, so a link from src/content/docs/tr/ must go to
// /tr/... . Starlight's link checker (in `astro build`) accepts a link to
// the English page as valid, so this check is separate. Run by `pnpm build`.
import { readdirSync, readFileSync, existsSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

const docs = new URL('../src/content/docs/', import.meta.url).pathname;
const tr = join(docs, 'tr');

/** Every .md and .mdx file below `dir`. */
function pages(dir) {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return pages(p);
    return /\.mdx?$/.test(name) ? [p] : [];
  });
}

/** Whether `path` (`/configure/routing/`) is a page of the English docs. */
function englishPage(path) {
  const p = path.replace(/^\/+|\/+$/g, '');
  if (p === 'tr' || p.startsWith('tr/')) return false;
  const base = p === '' ? join(docs, 'index') : join(docs, p);
  return ['.md', '.mdx', '/index.md', '/index.mdx'].some((ext) => existsSync(base + ext));
}

// Markdown links and images `](/path#frag)`, reference definitions
// `[x]: /path`, frontmatter `link: /path` and `href="/path"` in MDX.
const patterns = [
  /\]\((\/[^)\s#]*)/g,
  /^\s*\[[^\]]+\]:\s*(\/[^\s#]*)/gm,
  /^\s*link:\s*['"]?(\/[^\s'"#]*)/gm,
  /href=["'{]?(\/[^\s"'}#]*)/g,
];

const found = [];
for (const file of pages(tr)) {
  const text = readFileSync(file, 'utf8');
  for (const re of patterns) {
    for (const m of text.matchAll(re)) {
      if (englishPage(m[1])) {
        const line = text.slice(0, m.index).split('\n').length;
        found.push(`${relative(docs, file)}:${line}: links to the English page ${m[1]}; use /tr${m[1]}`);
      }
    }
  }
}
if (found.length > 0) {
  console.error(found.join('\n'));
  console.error(`${found.length} link(s) from Turkish pages to English pages`);
  process.exit(1);
}
console.log('Turkish pages link only to Turkish pages');
