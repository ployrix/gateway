# Command-line reference

Ployrix Gateway ships three programs. Each prints its usage with `--help`;
this page says which one does what and where the details are.
`ployrix-gateway commands` lists every management command, and
`ployrix-gateway <command> --help` shows the lines about one. A mistake in a
command is answered with the same lines.

| Program | What it is |
|---|---|
| `ployrix-gateway` | The proxy (data plane). Also the one name to remember: the management words below are handed to the program next to it. |
| `ployrix-gateway-admin` | The admin panel and management API (`serve`), host-side account, backup and node commands, and the management client. |
| `ployrix-gateway-installer` | Install, upgrade, repair, uninstall, and the terminal management center (`manage`). |

`ployrix-gateway <word> …` runs the sibling program for these words, found
only next to the real `ployrix-gateway` file (never on `PATH`, and only if it
and its folders are owned by the same user or root and not writable by
others):

| Words | Handed to |
|---|---|
| `setup`, `manage`, `update` (`upgrade`), `uninstall` | `ployrix-gateway-installer` |
| `status`, `config`, `route`, `upstream`, `topology`, `domain`, `app`, `middleware`, `container`, `certificate`, `site`, `cache`, `rollout`, `migrate`, `node`, `security`, `settings`, `diagnostics`, `traffic`, `alert`, `doctor`, `backup`, `user`, `commands` | `ployrix-gateway-admin` |

## The proxy

```bash
ployrix-gateway --config /etc/ployrix-gateway/gateway.json --state-dir /var/lib/ployrix-gateway
ployrix-gateway --check-config gateway.json      # 0: usable, 1: not; binds and writes nothing
ployrix-gateway --proxy example.com=127.0.0.1:3000 --print-config   # quick mode, as a document
```

Every flag (admin API, mutual TLS for remote nodes, Docker labels, Consul
and Nomad, Kubernetes, OTLP, access log) is in `ployrix-gateway --help` and
[CONFIGURATION.md](../CONFIGURATION.md). `SIGHUP` re-reads `--config`;
`SIGTERM` drains open connections for `--drain-seconds`.

## Management over the API

These commands talk to the panel's management API with an API token, so
they go through the same authorization, validation, guards and audit log as
the web panel. The token comes from `--token-file`,
`$PLOYRIX_GATEWAY_TOKEN_FILE` or `$PLOYRIX_GATEWAY_TOKEN`, never from an
argument. On the gateway's own server root needs none: with none of these and
no `--url`, root's socket (`/run/ployrix-gateway-admin/root.sock`, in panel and
terminal mode) is used, so `sudo ployrix-gateway route list` works as is; `--url unix:/path`
names a socket explicitly. `--url` (default `http://127.0.0.1:9443`), `--ca-file` for a
private CA, `--json` for scripts.

| Area | Commands | Guide |
|---|---|---|
| Configuration | `config validate`, `config diff` (exit 5 on drift), `config apply [--dry-run] [--base N] [--without-panel]`, `config export`, `config history` (STATE: `applied`, `refused` with the gateway's reason, `not applied`), `config show <version> [--output <file>]`, `config rollback`, `config remove-unavailable [--dry-run] [--yes]` (see below) | [GITOPS.md](GITOPS.md) |
| Routes | `route list`, `route show <route>`, `route put <route> <file>` (create or replace from a JSON object), `route delete <route> --yes`, `route explain <host> <path>` (the Route Inspector) | [MANAGE.md → Route Inspector](MANAGE.md#route-inspector) |
| Retries and mirroring | `route retries <route> --attempts <2-5> [--methods <list>] [--statuses <list>] [--per-try-timeout <ms>] [--deadline <ms>] [--on-timeout]` or `--off`; `route mirror <route> --upstream <id> --percent <1-100> [--methods <list>] [--allow-writes] [--body] [--include-query]` or `--off` (fields left out keep their value; credentials are never mirrored) | [PRODUCTION.md](../PRODUCTION.md) |
| Upstreams and topology | `upstream list` (every target: health `healthy`, `DOWN`, `FAILING` or `unchecked` when its upstream has no health check, responses by class), `upstream show\|put\|delete <upstream>`, `topology` (listener → host → route → middlewares → upstream → targets, with health) | [MANAGE.md](MANAGE.md) |
| Domains and redirects | `domain add <name> (--target <address or folder> \| --upstream <id> \| --redirect-to <url> [--keep path\|query\|none]) [--canonical www\|apex\|none] [--no-https] [--status 301\|302\|307\|308] [--tenant <t>] [--agree-tos [--email <address>] [--staging]]` (`--agree-tos` for the first domain with HTTPS), `domain remove <name> [--dry-run] [--yes]` (what `domain add` or a wizard made for a name; shows it and asks first) | [MANAGE.md → Domains](MANAGE.md#domains-from-the-command-line) |
| Applications | `app setup <route> wordpress\|woocommerce\|laravel\|node\|spa\|static` | [MANAGE.md → Application presets](MANAGE.md#application-presets) |
| Middleware sets | `middleware list\|save\|apply\|delete` | [MIDDLEWARE_ORDER.md](MIDDLEWARE_ORDER.md), [MANAGE.md → Middleware sets](MANAGE.md#middleware-sets) |
| TLS | `certificate list\|import\|renew\|prune` | [MANAGE.md → Certificates](MANAGE.md#certificates) |
| Static sites | `site list\|upload\|serve\|delete` (`site list` shows each release's content digest) | [MANAGE.md → Static sites](MANAGE.md#static-sites) |
| Cache | `cache purge --tenant <t> --host <h> --url <path>… [--soft]`, `cache purge --tenant <t> [--host <h>] (--all --yes \| --tag … [--soft])`, `cache stats [--tenant <t>] [--host <h>]` | [MANAGE.md → Response cache](MANAGE.md#response-cache) |
| Canary | `rollout set\|promote\|abort <upstream> --canary <address>…` | [MANAGE.md → Canary rollout](MANAGE.md#canary-rollout) |
| Containers | `container list`, `container labels <host>… [--port] [--path] [--strip-path] [--tls auto\|acme\|file\|off] [--network] [--compress] [--cache none\|static\|wordpress] [--format labels\|compose\|docker-run]` (built by the server, nothing applied) | [DOCKER.md](../DOCKER.md) |
| Doctor | `diagnostics run [--domain <name>]` (problems first, `--all` adds passed checks; exit 7 when something is critical), `diagnostics fix <check> <subject> [--yes]` (preview; `--yes` applies exactly that preview as a version) | [DOCTOR.md](../DOCTOR.md) |
| Traffic | `traffic routes` (totals since start, by class, p50/p95), `traffic rates [--interval <s>]` (requests and 5xx per second from two readings), `traffic requests [--node <n>] [--host <h>] [--path <p>] [--route <r>\|--unmatched] [--status 404\|5xx] [--client <address or network>] [--method <m>] [--slow <ms>] [--refused] [--limit <n>]` (requests as they are answered, until Ctrl-C; needs the requests scope) | [MANAGE.md](MANAGE.md) |
| Nodes | `node list` (exit 5 when one is out of sync, including a node missing site content; the content state follows each line), `node sync` | [HA.md](HA.md) |
| Import | `migrate nginx\|traefik\|caddy <file> [--tenant <t>] [--agree-tos [--email <address>] [--staging]] [--dry-run]` | [MANAGE.md → Import](MANAGE.md#import-from-another-proxy) |
| Security | `security posture` (exit 7 when something is critical), `security audit [--limit <n>]` (newest first, needs the audit scope), `security users` (needs the users scope), `security tokens` (owner, scopes, expiry, last use; never the secret) | [SECURITY.md](../SECURITY.md) |
| Alerts | `alert list` (open problems first; exit 7 while a critical one is open) | [MANAGE.md → Alerts](MANAGE.md#alerts) |
| Settings | `settings show` (panel version, update state, every module and its state) | [MANAGE.md](MANAGE.md) |
| Status | `status` | |

### Parts this build has no module for

After an upgrade to a build without the AI gateway (a preview the release
binaries do not contain), a running configuration that uses it is served
without those parts, and every edit is refused, because the edited document
still holds them. `config remove-unavailable` lists them (the `ai_gateway`
section, `modules.ai_gateway.enabled`, the routes with the `ai` action);
`--dry-run` stops there; `--yes` removes the section and the switch and
applies the result as a new version (audit `config.remove_unavailable`).
The list needs the permission `config_write`. Where the switch is among the
parts, removing them needs `settings` as well, which only the tokens of owners
and administrators can have; `--dry-run` then ends with exit 6, as `--yes`
does. A route with the `ai` action is not deleted:
it keeps its hosts, matchers and access rules (allow lists, countries, networks,
basic auth, ...) and answers 503 with no body, and the output says
"route X will answer 503; delete it yourself if you want its requests to
go to another route". Deleted, its requests would go to a broader route of
the same host or to another tenant's catch-all. API keys and other API
authentication cannot stay on such a route, so it answers 503 to everyone
its remaining rules let through. The old version stays in the history: `config
rollback` to it on a build with the module brings the parts back.


Exit status: 0 ok, 1 error, 2 usage, 3 invalid configuration, 4 conflict
(the version moved: read again and retry), 5 drift, 6 permission denied,
7 a critical finding.

## On the panel's host

These run where the panel's data directory is (`--data-dir`, default
`/var/lib/ployrix-gateway-admin`), as the panel's account:

```bash
ployrix-gateway-admin serve --listen 0.0.0.0:9443 --public-url https://admin.example.com \
  --tls-cert cert.pem --tls-key key.pem --gateway-token-file /etc/ployrix-gateway/admin-token
ployrix-gateway-admin user list | create <email> --role owner|administrator|operator|viewer
ployrix-gateway-admin user reset-password|reset-2fa|revoke-sessions <email>
ployrix-gateway-admin user disable|enable <email>   # disable: sessions ended, API tokens revoked
ployrix-gateway-admin user remove <email> [--yes]   # asks to type the address; --yes off a terminal
ployrix-gateway-admin backup create|list|verify <file>|restore <file>    # restore: panel stopped
ployrix-gateway-admin node invite <name> --address <host:port>           # single-use, 30 min
ployrix-gateway-admin node add <name> --address <addr|unix:/path> --gateway-token-file <f>
ployrix-gateway-admin node remove <name>                                 # revokes a remote node
ployrix-gateway-admin gateway check --gateway-admin 127.0.0.1:9901 --gateway-token-file <f>
ployrix-gateway-admin doctor [--config …] [--domain …]                   # read-only diagnostics
```

A panel on a port of its own (`--listen 0.0.0.0:9443`) needs a host name of its
own as well: browsers send its cookie to every port of the name, so also to an
application the gateway serves there. Where a name is shared, only an owner may
add or change routes that answer for it, and Users and access, Posture says so
(`PNL-005`). A panel behind a route of the gateway that names its host needs
none of this: the gateway keeps that name from other tenants on every port.

`user disable`, `enable` and `remove` keep the panel's rule: the last enabled
owner who is a person is neither disabled nor removed (the terminal-management
account does not count, and none of the `user` commands change it). Each is
written to the audit log as `local-cli`.

Details: [INSTALLER.md](INSTALLER.md) (accounts, files and modes),
[BACKUP.md](BACKUP.md), [HA.md](HA.md), [DOCTOR.md](../DOCTOR.md).

## On a remote node

```bash
ployrix-gateway-admin node enroll --panel https://admin.example.com/ [--dir /etc/ployrix-gateway/node] [--panel-ca ca.pem]
ployrix-gateway-admin node renew [--dir /etc/ployrix-gateway/node]       # weekly: deploy/systemd/ployrix-gateway-node-renew.timer
```

The invite code is read from standard input or `--invite-file`, never from
an argument. See [MANAGE.md → Remote nodes](MANAGE.md#remote-nodes).

## Install and terminal

```bash
ployrix-gateway-installer                       # interactive installer (terminal UI)
ployrix-gateway-installer install --answers answers.json --admin-password-file -
ployrix-gateway-installer upgrade --bundle <release folder>
ployrix-gateway-installer repair | status | check | uninstall [--purge]
curl -fsSL https://get.ployrix.com/gateway | sudo sh                # update: the latest release, checked first
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- repair | status | check | uninstall [--purge]   # where no installer is kept
ployrix-gateway manage [--url https://admin.example.com --ca-file ca.pem]   # terminal center
```

`ployrix-gateway setup`, `manage`, `update` and `uninstall` run the installer
that lies next to the gateway, in a downloaded release too. Where there is
none (headless mode, the container image), and for an `update` with no release
beside it, the answer is the line above that does it.

Details: [INSTALLER.md](INSTALLER.md), [MANAGE.md](MANAGE.md).
