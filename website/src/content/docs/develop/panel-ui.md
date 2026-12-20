---
title: Admin panel development
description: Work on the Svelte admin panel in apps/gateway-admin.
---

The panel is the web interface of the gateway ([The admin panel](/manage/admin-panel/)). This page is for people who change it. It is a Svelte 5 and TypeScript app built with Vite. It lives in `apps/gateway-admin`. At the end you can run it while you edit, run its checks and embed it in the binary. You need Node.js 24 and pnpm 10.

## Run it

Start the panel backend (the admin program) on its default address `127.0.0.1:9443`, then in another terminal:

```bash
cd apps/gateway-admin
pnpm install --frozen-lockfile
pnpm dev
```

Vite serves the app and proxies `/api` to `http://127.0.0.1:9443`.

## Checks

```bash
pnpm lint
pnpm typecheck
pnpm test
pnpm build
```

All four must pass. `pnpm build` writes `apps/gateway-admin/dist`.

## Embed it in the binary

The admin crate embeds `apps/gateway-admin/dist` when it exists. Build the panel first, then the crate:

```bash
pnpm build
cd ../.. && cargo build -p ployrix-gateway-admin
```

Without a built panel the admin API works and `/` says so.

The panel is a client of the management API: every route it uses goes through the same authorization, validation and audit as the CLI.

## Where things are

| Folder | Holds |
|---|---|
| `src/pages/` | One file or folder per page of the panel (Overview, Config, Security, Settings and the module pages). |
| `src/components/` | Shared pieces such as tabs, tables and icons. |
| `src/lib/` | The API client, the navigation list (`nav.ts`), permission types and helpers, with tests next to them. |

A page that needs a permission says so in `src/lib/nav.ts`. The server checks the permission again: hiding a link is not security.
