---
title: Translating the documentation
description: How to add a language to this site, how fallback works and the rules for translators.
---

This page is for you if you read the gateway's documentation in another language and want to help translate it. You do not need to know Rust. At the end you can add a language, translate pages one at a time and check the result. This site is built with [Starlight](https://starlight.astro.build/). English is the default language and lives at the site root. Turkish (`tr`) is the first translation. Other languages follow the same path.

You do not have to translate everything. Pages you do not translate fall back to English.

## Work in the website folder

All files are in `website/`. You need Node.js and pnpm.

```bash
cd website
pnpm install --frozen-lockfile
pnpm dev        # live preview at http://localhost:4321
pnpm build      # full build, checks internal links
```

Set `ASTRO_TELEMETRY_DISABLED=1` in your shell to be sure Astro telemetry is off. The scripts set it already.

## Add a language

Use the language's code, for example `de`.

1. **Add the locale** in `astro.config.mjs`, in `locales`:

   ```js
   locales: {
     root: { label: 'English', lang: 'en' },
     tr: { label: 'Türkçe', lang: 'tr' },
     de: { label: 'Deutsch', lang: 'de' },
   },
   ```

2. **Create the folder** `src/content/docs/de/`.
3. **Copy a page** from English into it with the same file name and path. For `src/content/docs/start/quick-start.md` the copy is `src/content/docs/de/start/quick-start.md`.
4. **Translate** the `title` and `description` in the front matter and the text of the page.
5. **Translate the sidebar labels** in `astro.config.mjs`. Add a `translations` entry to each group:

   ```js
   { label: 'Start', translations: { tr: 'Başlangıç', de: 'Start' }, items: [ ... ] }
   ```

6. **Translate the interface texts** (search box, "On this page", and so on). Copy `src/content/i18n/tr.json` to `src/content/i18n/de.json` and translate the values. Keep the keys.
7. **Run** `pnpm dev` and look at `/de/`. Then run `pnpm build`. The build must finish with no errors and no broken links.

Send a pull request. Say which pages you translated.

## How fallback works

Starlight looks for the page in the language folder first. If it is not there, it shows the English page at the translated address (for example `/tr/start/concepts/` shows the English text) with a notice that the content is not available in the language yet. The notice text is the `i18n.untranslatedContent` key in `src/content/i18n/<code>.json`.

This is why you can translate one page at a time. Keep the same file name as the English page so Starlight can match them.

## Translated pages today

Every page of the site has a Turkish copy in `src/content/docs/tr/`, with the same path as the English page. When you change an English page, change its Turkish copy in the same pull request. Fallback still applies to a new language, and to a new page until its translation exists.

## Rules for translators

Keep it short and plain, like the English. One idea per paragraph.

**Do not translate:**

- commands and their output (`ployrix-gateway --check-config`),
- flags (`--state-dir`),
- configuration keys and values (`trusted_proxies`, `"protocol": "https"`),
- file paths and URLs,
- code blocks, except comments you add yourself,
- environment variables and header names,
- the product name, **Ployrix Gateway**.

**Do translate:** page titles, descriptions, headings and the text around code.

**Also:**

- Keep links working. Link to the page in your language (`/tr/install/`) if it exists. Linking to the English path is fine too: it shows the page or its fallback. Turkish pages are the exception: every page has a Turkish copy, so a Turkish page links only to `/tr/...` pages, with the anchors of the Turkish headings. `pnpm build` runs `scripts/check-tr-links.mjs` first and fails on a link from a Turkish page to an English one.
- Keep file names, paths, field names and JSON as they are. Translate only the words around them.
- Where English has a technical term that has no common translation (listener, upstream, route), keep the English word and add a short explanation in your language the first time it appears.
- Do not translate error messages that the program prints. Show them as they are, and explain them in your language.
- Quote a front-matter `description` that contains a colon.
- Keep Markdown structure: the same headings order, lists and admonitions (`:::tip`). The text after `:::tip` in brackets is the title, translate it.
- Do not add facts that are not in the English page. If the English page is wrong, fix English first.
- Use the same word for the same thing in the whole translation. Keep a short word list in your pull request description if it helps.
- No analytics, no external fonts, no scripts from other sites.
- Run `pnpm build` before you send the pull request.

## Fixing English

Every page has an "Edit page" link that opens the file on GitHub (`https://github.com/ployrix/gateway`). Facts such as commands, flags, config keys, defaults and ports must match the code or the reference documents in `docs/`.
