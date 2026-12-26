---
title: The admin panel
description: "The web panel and its management API: first sign-in, accounts and roles, two-factor sign-in, passkeys, API tokens, sessions and the options of the panel program."
---

The admin panel is a web interface for the gateway. In it you see routes, upstreams, certificates, the cache, the history of every configuration version and the audit log, and you change them with forms instead of editing JSON. It also has a management API that the command line and the terminal UI use.

Use the panel when several people manage the gateway or when you want every change checked, saved as a numbered version and audited, with a rollback one click away. At the end you can reach the panel, sign in, create accounts with the right roles and make a token for a script. The installer sets the panel up in panel mode ([Install on a server](/guides/install-server/)). It is a separate program, `ployrix-gateway-admin serve`, not part of the proxy. The proxy keeps serving traffic if the panel is down.

## Reach it

On a server installed in panel mode, the panel listens on loopback (`127.0.0.1:9443`) until you gave it a host name. From your computer use an SSH tunnel:

```bash
ssh -L 9443:127.0.0.1:9443 server
```

Then open `http://127.0.0.1:9443`, exactly so: keep port 9443 on your computer and use `127.0.0.1`, not `localhost`. The panel accepts changes, setup and sign-in only from pages at its own address (`--public-url`), and the refusal names that address. If you gave the installer a panel host name and a certificate, the gateway itself serves the panel over HTTPS at that name.

## First sign-in

The installer creates the first owner from your answers, and its wizard sets up the second factor with you: keep the recovery codes it shows. After an installation without questions the panel asks you to enroll one at the first sign-in (see [Two-factor sign-in](#two-factor-sign-in-and-passkeys)).

If you start the panel yourself and no account exists, it writes a one-time setup token to a file named `setup-token` in its data directory (default `/var/lib/ployrix-gateway-admin`, mode `0600`). Open the panel and create the first owner with that token.

## What is in the panel

| Section | What you do there |
|---|---|
| Overview | See the gateway's state and health, and the nodes fed from this panel ([Several gateways](/manage/nodes/)). |
| Traffic | Requests per second for each route, and which route a request would take. |
| Live requests | Requests as they are answered, and why one was refused ([Watch requests](/operate/observability/#watch-requests)). |
| Cache | Look at hit rates and purge. |
| Doctor | Run checks and apply a reviewed fix ([Doctor](/operate/doctor/)). |
| Routing, Changes | Routes, upstreams, listeners, certificates, middleware sets, domains, application presets, the import assistant for other proxies, and the history of versions with compare and rollback. |
| Containers | See the containers the Docker provider reads and write labels for them. |
| Static sites | Upload site releases and choose which one a route serves. |
| Users and access | Accounts, API tokens, sessions, the audit log and the posture checks. |
| Settings | Tabs: Email (SMTP), Alerts ([Alerts](/manage/alerts/)), Backups, Modules, System (updates and the country database) and My account. |
| API Gateway | Consumers, analytics and identity providers (when the module is on). |
| AI Gateway | Providers, models, pricing, budgets, usage and cost (preview: only in a build with the `ai-gateway` feature, so not in the beta builds). |
| Web application firewall | Overview, policies, events and the WAF endpoint (when the module is on). |

What you see depends on your role: a Viewer sees only the tabs of Settings that need no extra permission, for example. Sections of a module that is turned off are hidden.

Every change is validated before it is applied. If it is refused, nothing changes and you see why. Every applied change is a numbered version with its author and a note, so you can compare two versions and roll back.

## Roles

Every request is checked on the server against the account's role. Hiding a button in the browser is not security: the server refuses anyway.

| Role | May do |
|---|---|
| Viewer | Read status, routes, certificates and configuration. |
| Operator | Everything a Viewer may, and change routes, upstreams and middlewares, manage certificates, and watch live requests. |
| Administrator | Everything an Operator may, and manage accounts, panel settings and security settings, and read the audit log. Not backups. |
| Owner | Everything, including backups, and managing other owners. |

An Administrator can manage only roles below their own, so Administrators cannot act on each other. Give people the lowest role that lets them do their work.

Some changes are kept to owners even when a role could write the configuration. They are the ones that touch the host or other trust boundaries: host paths and certificate files, sockets, targets on the same machine, outbound endpoints and secret files, a listener's `trusted_proxies`, `trust_all_peers` and `proxy_protocol`, and `cluster` peers.

Where the panel itself is reached through the gateway, everything that decides who answers there is an owner's too: its routes, the listeners they are on and any other listener on the same port, and the certificates for its host name. The gateway never gives the panel's host name to somebody else's route for every host (`*`), on any port, because browsers send the panel's cookie to all ports of its host: such a request gets 404. An Operator can still make the panel unreachable, for example by blocking addresses. The server's terminal and an SSH tunnel keep working.

### Manage accounts from the server

```bash
sudo ployrix-gateway-admin user list --data-dir /var/lib/ployrix-gateway-admin
sudo ployrix-gateway-admin user create ops@example.com --role operator --data-dir /var/lib/ployrix-gateway-admin
sudo ployrix-gateway-admin user revoke-sessions ops@example.com --data-dir /var/lib/ployrix-gateway-admin
```

`user create` takes `--role owner|administrator|operator|viewer` and prints a one-time link for the new person to set a password. `revoke-sessions` signs a person out everywhere, for example after a laptop was lost.

## Two-factor sign-in and passkeys

- **TOTP:** an authenticator app. A code works once. After five wrong tries the account is locked for a while. The installer shows ten single-use **recovery codes** once. Save them somewhere safe.
- **Passkeys:** the panel supports WebAuthn passkeys. They need a host name in the panel's URL, not an IP address.
- **Passwords** are checked for length, variety and known data breaches. Only the first five hex digits of the password's SHA-1 leave the server. Use `--breached-passwords off` on a server without outbound access.

If you lose access, recover on the server (needs root or the panel's account). Each command prints a one-time link that works for 15 minutes:

```bash
sudo ployrix-gateway-admin user reset-password <email> --data-dir /var/lib/ployrix-gateway-admin
sudo ployrix-gateway-admin user reset-2fa <email> --data-dir /var/lib/ployrix-gateway-admin
```

## API tokens

Create tokens in the panel under **Users and access**, **API tokens**. A token carries a subset of its owner's permissions, named by scope:

| Scope | Allows |
|---|---|
| `read` | Read status, routes, certificates and configuration. |
| `config_write` | Change routes, upstreams and middlewares. |
| `certificates` | Certificates and ACME settings. |
| `users` | Accounts, roles, sessions, tokens of others. |
| `settings` | SMTP, panel settings, security settings. |
| `backups` | Create and restore backups. |
| `audit` | Read the audit log. |
| `requests` | Watch requests as they are answered, with visitors' addresses. |

Give a token only the scopes it needs, and an expiry. Tokens are stored only as hashes: the token is shown once. Step by step: [Use the CLI with an API token](/guides/cli-token/).

:::caution[Owner-only changes need the `settings` scope]
The changes that are kept to owners are refused for a token unless the token belongs to an owner **and** carries the `settings` scope. Without `settings` it is treated like an Operator. Keep such a token out of ordinary pipelines.
:::

## Options of the panel program

You rarely type these: the installer writes them into the service. They matter when you run the panel yourself.

```bash
ployrix-gateway-admin serve --listen 0.0.0.0:9443 --public-url https://admin.example.com \
  --tls-cert cert.pem --tls-key key.pem --gateway-token-file /etc/ployrix-gateway/admin-token
```

| Option | Default | Meaning | If set badly |
|---|---|---|---|
| `--data-dir <dir>` | `/var/lib/ployrix-gateway-admin` | Accounts, key and history. | Losing it loses accounts and history: back it up ([Backup](/manage/backup/)). |
| `--listen <addr:port>` | `127.0.0.1:9443` | Where the panel listens. `off` means no TCP listener (use with `--root-socket`). | Off loopback the panel needs HTTPS: without `--tls-cert` and `--tls-key` it refuses to start. |
| `--public-url <url>` | `http://<listen>` | The address people open. Reset links use it, and the browser's `Origin` must match it for every change, setup and sign-in included. | Must be `https://` when the panel is reachable from the network, also through the gateway; `http://` works for `localhost`, `127.0.0.1` and `[::1]` only. A panel opened at another address (an IP instead of the name, `localhost` instead of `127.0.0.1`, another tunnel port) refuses sign-in with `this page is not open at the panel's address`, which names the origin it expects. The host is compared without regard to case (the installer writes it in lowercase). |
| `--gateway-admin <addr or unix:/path>` | `127.0.0.1:9901` | The gateway's admin API (loopback or socket only). | |
| `--gateway-token-file <file>` | none | The gateway's admin token. | Without it the panel cannot manage the gateway. |
| `--tls-cert`, `--tls-key` | none | Serve HTTPS. | |
| `--allow <ip[/bits]>` | everyone | Only these clients may connect. Repeat it. | Locking out your own address. |
| `--trusted-proxy <ip>` | none | Believe `X-Forwarded-For` from this proxy. | A proxy you do not control can fake client addresses. |
| `--root-socket <path>` | none | A Unix socket where root manages with no token (panel and terminal mode). | |
| `--no-web` | off | Serve the management API only, no web panel. | |
| `--breached-passwords <url or off>` | the public range service | Password breach check. | `off` weakens password checks. |

More options exist for the WAF, static sites, folders the pickers may list, and country database updates. Run `ployrix-gateway-admin --help`.

## Security checks of the panel itself

**Users and access**, **Posture** lists checks of the panel, for example `PNL-001` (is the panel served over HTTPS?), `ACC-001` (accounts without a second factor), `PNL-005` (applications answer at the panel's host name too), `TOK-001` (write tokens unused for 30 days), `TOK-002` (tokens about to expire) and `SGN-001` (many failed sign-ins). On the command line `ployrix-gateway security posture` prints them and exits `7` when one is critical. It needs the Users permission (the `users` scope for a token); without it the command exits `6`.

## If it does not work

| Symptom | Likely cause |
|---|---|
| The panel does not start: `--listen ...: off loopback the panel is served over HTTPS only` | Give `--tls-cert` and `--tls-key`, or listen on `127.0.0.1` behind the gateway or an SSH tunnel. |
| The browser cannot connect | You are not on the server. Use the SSH tunnel above. |
| The panel says the gateway is unreachable | The `--gateway-admin` address or the token file is wrong. |
| A change is refused with a conflict | Someone applied a version after you read. Reload the page and try again. |
| A passkey cannot be added | The panel is opened by IP address. Use a host name. |

Reference: [MANAGE.md](https://github.com/ployrix/gateway/blob/main/docs/admin/MANAGE.md) and [THREAT_MODEL.md](https://github.com/ployrix/gateway/blob/main/docs/admin/THREAT_MODEL.md).
