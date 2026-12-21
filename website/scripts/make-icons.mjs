// Builds the site's icons and social card from the official Gateway product
// icon (src/assets/brand/gateway-icon.png, 600 x 600) into public/:
//   favicon.ico           16, 32 and 48 px
//   favicon-32.png, favicon-192.png
//   apple-touch-icon.png  180 x 180, opaque background
//   og.png                1200 x 630 social card
//
// Run with `pnpm make-icons` after the mark or the wording changes, and
// commit the results. sharp is not a direct dependency: it is resolved
// through Astro, which depends on it at the version in pnpm-lock.yaml.
// The card's text uses the system's sans-serif font, so the PNG is only
// byte-identical when regenerated on the same machine.

import { createRequire } from 'node:module';
import { readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const sharp = createRequire(require.resolve('astro/package.json'))('sharp');

const site = new URL('..', import.meta.url);
const mark = fileURLToPath(new URL('src/assets/brand/gateway-icon.png', site));
const out = (name) => fileURLToPath(new URL(`public/${name}`, site));

const BACKGROUND = '#18181b';
const TITLE = 'Ployrix Gateway';
const TAGLINE = ['A reverse proxy and web host', 'in one static Rust binary.'];

const source = await readFile(mark);
const png = (size) =>
  sharp(source).resize(size, size, { fit: 'contain', background: { r: 0, g: 0, b: 0, alpha: 0 } }).png({ compressionLevel: 9 }).toBuffer();

// favicon-32.png and favicon-192.png.
await writeFile(out('favicon-32.png'), await png(32));
await writeFile(out('favicon-192.png'), await png(192));

// favicon.ico: PNG-compressed entries (supported by every current browser).
const sizes = [16, 32, 48];
const images = await Promise.all(sizes.map(png));
const header = Buffer.alloc(6 + 16 * sizes.length);
header.writeUInt16LE(0, 0); // reserved
header.writeUInt16LE(1, 2); // type: icon
header.writeUInt16LE(sizes.length, 4);
let offset = header.length;
sizes.forEach((size, i) => {
  const entry = 6 + 16 * i;
  header.writeUInt8(size, entry); // width
  header.writeUInt8(size, entry + 1); // height
  header.writeUInt8(0, entry + 2); // palette colours
  header.writeUInt8(0, entry + 3); // reserved
  header.writeUInt16LE(1, entry + 4); // colour planes
  header.writeUInt16LE(32, entry + 6); // bits per pixel
  header.writeUInt32LE(images[i].length, entry + 8);
  header.writeUInt32LE(offset, entry + 12);
  offset += images[i].length;
});
await writeFile(out('favicon.ico'), Buffer.concat([header, ...images]));

// apple-touch-icon.png: iOS fills transparency with black, so draw our own background.
await sharp({ create: { width: 180, height: 180, channels: 3, background: BACKGROUND } })
  .composite([{ input: await png(140), left: 20, top: 20 }])
  .removeAlpha()
  .png({ compressionLevel: 9 })
  .toFile(out('apple-touch-icon.png'));

// og.png: 1200 x 630 social card.
const escape = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const text = Buffer.from(`<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630">
  <text x="420" y="280" font-family="Helvetica Neue, Helvetica, Arial, sans-serif" font-size="76" font-weight="700" fill="#fafafa">${escape(TITLE)}</text>
  <text x="420" y="360" font-family="Helvetica Neue, Helvetica, Arial, sans-serif" font-size="34" fill="#d4d4d8">${escape(TAGLINE[0])}</text>
  <text x="420" y="404" font-family="Helvetica Neue, Helvetica, Arial, sans-serif" font-size="34" fill="#d4d4d8">${escape(TAGLINE[1])}</text>
  <text x="420" y="470" font-family="Helvetica Neue, Helvetica, Arial, sans-serif" font-size="26" fill="#ea580c">gateway.ployrix.com</text>
  <rect x="0" y="618" width="1200" height="12" fill="#ea580c"/>
</svg>`);
await sharp({ create: { width: 1200, height: 630, channels: 3, background: BACKGROUND } })
  .composite([
    { input: await png(240), left: 120, top: 195 },
    { input: text, left: 0, top: 0 },
  ])
  .removeAlpha()
  .png({ compressionLevel: 9 })
  .toFile(out('og.png'));

console.log('wrote public/favicon.ico, favicon-32.png, favicon-192.png, apple-touch-icon.png, og.png');
