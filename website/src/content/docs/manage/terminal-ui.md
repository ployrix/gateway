---
title: The terminal UI
description: Manage a gateway from a full-screen terminal with ployrix-gateway manage, with every screen and key.
---

`ployrix-gateway manage` opens a full-screen interface in your terminal. You see routes, upstreams, certificates and history, and change them with the keyboard. It uses the same management API as the web panel, so authorization, validation and the audit log are the same. At the end you can find a route, change it with a preview, and undo it.

## Start it

On the server itself, in panel mode and in terminal mode alike, no token is needed:

```bash
sudo ployrix-gateway manage
```

This connects to root's socket, `/run/ployrix-gateway-admin/root.sock`, which admits only root.

A token is for remote use. From another computer, use an API token ([how to get one](/guides/cli-token/)):

```bash
export PLOYRIX_GATEWAY_TOKEN_FILE=~/.config/ployrix/gateway.token   # mode 600
ployrix-gateway manage
ployrix-gateway manage --url https://gw-admin.example.com --ca-file ca.pem
```

Plain HTTP is refused unless the address is loopback.

## Screens

Press the number key to jump to a screen, or go through them with the arrow keys `←` `→`. `Tab` moves the keys to the sidebar and back.

| Key | Screen | What it shows |
|---|---|---|
| `1` | Overview | State of the gateway and the most important numbers. |
| `2` | Routes | Every route: hosts, paths, action. |
| `3` | Upstreams | Upstreams, their targets and health. |
| `4` | Certificates | Certificates, source, state and days left. |
| `5` | Middleware | Middleware sets and where they are used. |
| `6` | Security | Accounts, tokens and security posture. |
| `7` | Cache | What the cache answered, and purge. |
| `8` | History | Configuration versions, and rollback. |
| `9` | Diagnostics | Doctor findings, with a fix to preview. |
| `0` | Settings | The panel's version, update state and modules. |

Six more screens are reached with `Tab` or the command palette: Containers, Traffic, Topology, Nodes, Sites and Inspector.

## Keys that work everywhere

| Key | Action |
|---|---|
| `?` or `F1` | Show every key of the screen. |
| `←` `→` | Switch screens. |
| `Tab` | To the sidebar and back. |
| `1`-`9`, `0` | Jump to a screen. |
| `↑` `↓` or `j` `k` | Select a row. |
| `PgUp` `PgDn` | Move a page. |
| `Home` `End` or `g` `G` | First and last row. |
| `Enter` | Act on the selected row. |
| `/` | Filter rows. `Esc` clears the filter. |
| `<` `>` `S` | Change the sort column and direction. |
| `:` or `Ctrl-P` | Command palette. |
| `r` | Refresh. |
| `Z` | Undo the last change (after a preview, press `y`). |
| `E` | Edit the selected item in your `$EDITOR`. |
| `M` | Turn the mouse on or off, so you can select text. |
| `q` or `Ctrl-C` | Quit. |

## Keys of single screens

| Screen | Keys |
|---|---|
| Routes | `Enter` or `e` edit, `n` new, `a` add a domain, `m` middleware, `o` order of middlewares, `p` application preset, `d` delete |
| Upstreams | `Enter` or `e` edit, `n` new, `c` canary, `d` delete |
| Certificates | `i` import, `n` renew |
| Middleware | `m` add or change one middleware of the selected route, `a` apply a set to routes, `x` delete a set |
| Cache | `p` purge |
| History | `R` roll back to the selected version |
| Diagnostics | `Enter` or `f` fix: preview the change a finding proposes |
| Containers | `Enter` or `a` add a route for a container, `l` labels |
| Nodes | `s` sync, `i` invite, `x` remove |
| Sites | `Enter` or `s` serve a release, `c` new site, `u` upload, `x` delete |
| Inspector | `Enter` or `i` ask which route a request takes |

In forms: `Tab` or `↑` `↓` move between fields, `←` `→` choose a value, `Ctrl-O` picks a folder, `Enter` shows the preview, `Esc` cancels.

## Changes are previewed

Every change shows what will change before it is applied: added values in green, removed in red, changed in amber. The bottom line names the keys: `y` applies, `Esc` leads back to what you typed, and `n` drops the change. Any other key does nothing, so a stray one neither applies nor drops it. The change is applied against the version you read, so if someone else changed the configuration meanwhile, nothing changes and you read again.

## Try it

1. Press `2` to see the routes. Press `/` and type part of a host name to filter.
2. Select a route and press `e`. Change a value and press `Enter`.
3. Read the preview. Press `y` to apply, `Esc` to change something, or `n` to drop it.
4. Press `8` for History. The new version is on top. Press `Z` right after a change to undo it, or select an older version and press `R`.

## Colors and display

Set `PLOYRIX_GATEWAY_THEME=light` for a light background. With `NO_COLOR` set, no colors are used. If the terminal stays garbled after `kill -9`, run `reset`.

Full reference: [MANAGE.md](https://github.com/ployrix/gateway/blob/main/docs/admin/MANAGE.md).
