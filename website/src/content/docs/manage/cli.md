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

`ployrix-gateway <word> ...` runs the sibling program for these words. `setup`, `manage`, `update` and `uninstall` go to the installer. `status`, `config`, `route`, `upstream`, `topology`, `domain`, `app`, `middleware`, `container`, `certificate`, `site`, `cache`, `rollout`, `migrate`, `node`, `security`, `settings`, `diagnostics`, `traffic`, `alert`, `doctor`, `backup` and `user` go to the admin program. Every program prints its usage with `--help`. `ployrix-gateway commands` lists every command, and `ployrix-gateway <word> --help` shows the lines about one.

## Connect

The management commands talk to the management API (the panel's, or root's socket on the server in panel and terminal mode). Over root's socket, as root, they need no token; elsewhere they need an API token.

| Option | Meaning | Default |
|---|---|---|
| `--token-file <file>` | File with the token. Use mode `600`. | `$PLOYRIX_GATEWAY_TOKEN_FILE`, else `$PLOYRIX_GATEWAY_TOKEN` |
| `--url <address>` | The panel's address. Plain `http://` is accepted for loopback only. | `$PLOYRIX_GATEWAY_URL`, else `http://127.0.0.1:9443` |
| `--ca-file <file>` | A private certificate authority for the panel's certificate. | none |
| `--json` | Machine-readable output. | text |

The token is never taken from an argument, because arguments show up in process lists. On the gateway's own server `sudo ployrix-gateway route list` needs no token: it uses root's socket.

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
| Domains | `ployrix-gateway domain add example.com --target 10.0.0.5:8080 --agree-tos` |
| Applications | `ployrix-gateway app setup domain-example-com wordpress --root /var/www/wp --fpm unix:/run/php/php-fpm.sock` |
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
| Import | `ployrix-gateway migrate nginx sites.conf --dry-run` |
| Security | `ployrix-gateway security posture` |
| Settings | `ployrix-gateway settings show` |

Some groups have more subcommands:

- `config`: `validate <file>`, `diff <file>`, `apply <file> [--dry-run] [--note <text>] [--base <version>]`, `export [--output <file>]`, `history` (with each version's state: applied, refused or not applied), `show <version>`, `rollback <version> [--yes]`, `remove-unavailable [--dry-run] [--yes]` (after an upgrade to a build without the AI gateway: lists, then removes, the parts this build cannot serve, so edits work again; the token needs `config_write`, and `settings` too when the module's switch is one of them; each `ai` route stays and answers 503, delete it yourself if its requests should go to another route).
- `route`: `list`, `show`, `put <route> <file>`, `delete <route> --yes`, `explain <host> <path>`.
- `certificate`: `list`, `import`, `renew <name>`, `prune`.
- `site`: `list`, `upload`, `serve`, `delete`.
- `domain`: `add <name> (--target <address> | --upstream <id> | --redirect-to <url> [--keep path|query|none]) [--canonical www|apex|none] [--no-https] [--status 301|302|307|308] [--tenant <t>] [--dry-run] [--agree-tos [--email <address>] [--staging]]`. A target is `10.0.0.5:8080`, `app:3000`, only a port for the gateway's own machine, or a folder with the site's files; `--redirect-to` sends the domain's visitors to another website instead, each page to the same page there (`--keep none`: all of them to its first page). The first domain with HTTPS turns automatic certificates on and needs `--agree-tos`, which accepts Let's Encrypt's terms of service. With an API token that, and a target on this machine, are owner-only: an owner's token needs the `settings` scope (and `certificates` for HTTPS) besides `config_write`. See [Redirect www and HTTP](/guides/redirects/#with-the-panel-or-the-command-line). `remove <name> [--dry-run] [--yes]` takes away what `add` or a wizard made for a domain. It shows what goes and asks first; in a script add `--yes`. See [Take a site away](/guides/add-second-site/#take-a-site-away).
- `cache`: `purge`, `stats`.
- `backup`: `create`, `list`, `verify`, `restore` (see [Backup and restore](/manage/backup/)).

Commands that change something print the difference first. Add `--dry-run` to apply nothing; a command that has no dry run refuses the option and does nothing. The full table is in [CLI.md](https://github.com/ployrix/gateway/blob/main/docs/admin/CLI.md).

## Which token scope a command needs

A token carries scopes: `read`, `config_write`, `certificates`, `users`, `settings`, `backups`, `audit` and `requests`. A command that needs a scope the token does not have exits with `6` and says so. `security posture` and `security tokens` need the `users` permission (Administrator or Owner, or a token with the `users` scope); without it they exit `6`. Changes that only the owner may make (for example turning a module on or off) need a token that belongs to an owner and carries the `settings` scope. Tokens are created in the panel under **Users and access**, **API tokens**. They cannot be created on the terminal's root socket.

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
