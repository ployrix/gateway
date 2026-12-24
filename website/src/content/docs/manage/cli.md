---
title: Command line (CLI)
description: Every command group of the ployrix-gateway and ployrix-gateway-admin programs, how to connect, and the exit codes for scripts.
---

The command line does everything the admin panel does, from a terminal or a script: change routes, apply a configuration, renew a certificate, purge the cache. Use it for automation and for servers without a browser. At the end you can run a command against your gateway and read its exit code.

For a step-by-step setup of a token, see [Use the CLI with an API token](/guides/cli-token/).

## The programs

| Program | What it is |
|---|---|
| `ployrix-gateway` | The proxy. It also hands management words to the programs next to it. |
| `ployrix-gateway-admin` | The panel (`serve`), commands that run on the panel's host, and the management client. |
| `ployrix-gateway-installer` | Install, upgrade, repair, uninstall and the terminal UI. |

`ployrix-gateway <word> ...` runs the sibling program for these words. `setup`, `manage`, `update` and `uninstall` go to the installer. `status`, `config`, `route`, `upstream`, `topology`, `domain`, `app`, `middleware`, `container`, `certificate`, `site`, `cache`, `rollout`, `migrate`, `node`, `security`, `settings`, `diagnostics`, `traffic`, `doctor`, `backup` and `user` go to the admin program. Every program prints its usage with `--help`.

## Connect

The management commands talk to the management API (the panel's, or root's socket on the server in panel and terminal mode). Over root's socket, as root, they need no token; elsewhere they need an API token.

| Option | Meaning | Default |
|---|---|---|
| `--token-file <file>` | File with the token. Use mode `600`. | `$PLOYRIX_GATEWAY_TOKEN_FILE`, else `$PLOYRIX_GATEWAY_TOKEN` |
| `--url <address>` | The panel's address. Plain `http://` is accepted for loopback only. | `$PLOYRIX_GATEWAY_URL`, else `http://127.0.0.1:9443` |
| `--ca-file <file>` | A private certificate authority for the panel's certificate. | none |
| `--json` | Machine-readable output. | text |

The token is never taken from an argument, because arguments show up in process lists. On a server installed in terminal mode, `sudo ployrix-gateway route list` needs no token: it uses root's socket.

```bash
export PLOYRIX_GATEWAY_TOKEN_FILE=~/.config/ployrix/gateway.token   # mode 600
ployrix-gateway status
```

## Command groups

| Group | Example |
|---|---|
| Status | `ployrix-gateway status` |
| Configuration | `ployrix-gateway config apply gateway.json --dry-run` |
| Routes | `ployrix-gateway route list` |
| Explain a request | `ployrix-gateway route explain example.com /api/users` |
| Retries and mirroring | `ployrix-gateway route retries site --attempts 3 --statuses 502,503` |
| Upstreams | `ployrix-gateway upstream list` |
| Topology | `ployrix-gateway topology` |
| Domains | `ployrix-gateway domain add example.com --target 127.0.0.1:8080 --tenant me` |
| Applications | `ployrix-gateway app setup site wordpress` |
| Middleware sets | `ployrix-gateway middleware list` |
| Certificates | `ployrix-gateway certificate list` |
| Static sites | `ployrix-gateway site list` |
| Cache | `ployrix-gateway cache stats --tenant me` |
| Canary | `ployrix-gateway rollout set app 10 --canary 10.0.0.9:8080` |
| Containers | `ployrix-gateway container list` |
| Doctor | `ployrix-gateway diagnostics run --domain example.com` |
| Traffic | `ployrix-gateway traffic routes` |
| Live requests | `ployrix-gateway traffic requests --refused` |
| Nodes | `ployrix-gateway node list` |
| Import | `ployrix-gateway migrate nginx nginx.conf --dry-run` |
| Security | `ployrix-gateway security posture` |
| Settings | `ployrix-gateway settings show` |

Some groups have more subcommands:

- `config`: `validate <file>`, `diff <file>`, `apply <file> [--dry-run] [--note <text>] [--base <version>]`, `export [--output <file>]`, `history` (with each version's state: applied, refused or not applied), `show <version>`, `rollback <version> [--yes]`, `remove-unavailable [--dry-run] [--yes]` (after an upgrade to a build without the AI gateway: lists, then removes, the parts this build cannot serve, so edits work again; each `ai` route stays and answers 503, delete it yourself if its requests should go to another route).
- `route`: `list`, `show`, `put <route> <file>`, `delete <route> --yes`, `explain <host> <path>`.
- `certificate`: `list`, `import`, `renew <name>`, `prune`.
- `site`: `list`, `upload`, `serve`, `delete`.
- `domain`: `add <name> (--upstream <id> | --target <host:port>) [--canonical www|apex|none] [--no-https] [--status 301|302|307|308] [--tenant <t>] [--dry-run]`. With HTTPS (the default) the configuration needs an `https` listener on port 443 and an `acme` section first; without them it stops with `no HTTPS listener; add one (port 443) first`, then `certificates are not set up: configure ACME (Certificates) first`. A panel installed without a panel host name has neither. An `acme` certificate entry that already lists the domain is reused (a missing name is added to it). With an API token, a `--target` on this machine and the `acme` section are owner-only: an owner's token needs the `settings` scope (and `certificates` for HTTPS) besides `config_write`. Without `certificates` the command stops with `this needs the Certificates permission` (and `config apply` of the `acme` section with ``changing `acme` needs the Certificates permission``); without `settings` it gets the owner message, `... only an owner may ...` followed by ``This API token belongs to an owner but lacks the `settings` scope: an owner's token acts as the owner only with `settings`; use one that has it, or sign in``. A repeat prints `nothing to change` and records no version; `--dry-run` runs the real run's checks, permissions included. See [Redirect www and HTTP](/guides/redirects/#with-the-command-line).
- `cache`: `purge`, `stats`.
- `backup`: `create`, `list`, `verify`, `restore` (see [Backup and restore](/manage/backup/)).

Commands that change something print the difference first. Add `--dry-run` to apply nothing. The full table is in [CLI.md](https://github.com/ployrix/gateway/blob/main/docs/admin/CLI.md).

## Which token scope a command needs

A token carries scopes: `read`, `config_write`, `certificates`, `users`, `settings`, `backups`, `audit` and `requests`. A command that needs a scope the token does not have exits with `6` and says so. `security posture` and `security tokens` need the `users` permission (Administrator or Owner, or a token with the `users` scope); without it they exit `6`. Changes that only the owner may make (for example turning a module on or off) need a token that belongs to an owner and carries the `settings` scope. Tokens are created in the panel under Security, API tokens. They cannot be created on the terminal's root socket.

## Exit status

| Code | Meaning |
|---|---|
| `0` | OK |
| `1` | Error (connection, server error, a bad local file) |
| `2` | Wrong command line |
| `3` | The configuration did not validate |
| `4` | Conflict: the version moved. Read again and retry. |
| `5` | Drift found (`config diff`, `node list`) |
| `6` | Permission denied: the token is unknown, expired or lacks a scope |
| `7` | A critical finding (`security posture`, `diagnostics run`) |

A script can use these directly:

```bash
ployrix-gateway config diff gateway.json; test $? -eq 5 && echo "the running configuration differs from the file"
```

## On the panel's host

These run where the panel's data directory is (`--data-dir`, default `/var/lib/ployrix-gateway-admin`):

```bash
ployrix-gateway-admin user list
ployrix-gateway-admin user create admin@example.com --role administrator
ployrix-gateway-admin backup create
ployrix-gateway-admin node invite edge1 --address 10.0.0.7:9901
ployrix-gateway-admin doctor --config /etc/ployrix-gateway/gateway.json
```

`user create` takes `--role owner|administrator|operator|viewer`. The new account gets a one-time link to set its password.

## The proxy and the installer

```bash
ployrix-gateway --check-config gateway.json
ployrix-gateway --proxy example.com=127.0.0.1:3000 --print-config
ployrix-gateway-installer status
```
