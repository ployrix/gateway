---
title: The config file
description: How the gateway reads and applies its JSON configuration, which sections it has, how to check a file before you apply it and what happens when something is wrong.
---

The gateway is configured by one JSON document. This page shows what is in it, how the gateway reads it, how to check a change before you apply it and how to apply it. Field details are in [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md).

At the end you will be able to edit `gateway.json` with confidence: you will know that a mistake can never break a running gateway, because the gateway refuses a bad document and keeps the old one.

If a word is new, see [Concepts](/start/concepts/).

## A complete example

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}],
                 "health_check": {"path": "/health"}}],
  "routes": [{"id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
              "action": {"type": "forward", "upstream": "app"}}]
}
```

What this does: the gateway listens on port 80. Requests for `example.com` go to the application on `127.0.0.1:8080`. The gateway asks the application `GET /health` every 5 seconds and sends traffic only while that works. If your application has no such page, use a path it has or leave `health_check` out: otherwise every visitor gets `503`.

## The sections of the document

Every section except `version` is optional. An absent list means "none".

| Key | What it holds | Page |
|---|---|---|
| `version` | Must be `1`. Required. | this page |
| `revision` | A label of your choice (1 to 128 printable characters). The gateway shows it in its status so you can tell which document is live. | this page |
| `listeners` | Addresses and ports the gateway accepts connections on. | [Concepts](/start/concepts/#listener) |
| `certificates` | Certificate and key files you provide. | [TLS and ACME](/configure/tls-acme/) |
| `upstreams` | Groups of backends, balancing, health checks and timeouts. | [Upstreams](/configure/upstreams/) |
| `routes` | Which host and path goes where, and the middlewares. | [Routing](/configure/routing/) |
| `tcp_routes` | Routes for TCP services, with TLS ended here or passed through. | [HTTP/2 and HTTP/3](/configure/http-protocols/) |
| `udp_routes` | Routes for UDP services. | [UDP services](/configure/http-protocols/#udp-services) |
| `limits` | Connection, request and timeout limits. | [Rate limits and connection limits](/configure/limits/) |
| `resolver` | How target names such as `app:8080` are turned into addresses. | [Upstreams](/configure/upstreams/) |
| `acme` | Automatic certificates. | [TLS and ACME](/configure/tls-acme/) |
| `cache` | The size of the response cache. | [Caching](/configure/caching/) |
| `cluster` | Several gateways that share certificate challenges. | [Nodes](/manage/nodes/) |
| `geoip` | Databases for the country and network filters. | [Modules, cluster and databases](/configure/modules-cluster/) |
| `blocklist` | Addresses and networks no route answers. | [Security settings](/configure/security/#block-visitors-everywhere) |
| `api_gateway`, `ai_gateway` | API keys, JWT, OIDC, LDAP, and the AI endpoint (`ai_gateway` is a preview: not in the beta builds). | [API and AI gateway](/configure/api-ai/) |
| `waf` | Where the WAF program is. | [Turn on the WAF](/guides/waf/) |
| `certificate_watch_interval_ms` | How often certificate files are checked for changes. Default `10000`. `0` turns it off. | [TLS and ACME](/configure/tls-acme/) |
| `error_pages` | The pages for the gateway's own errors. | [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md) |
| `security_headers` | A default set of security headers for every route. | [Security settings](/configure/security/) |
| `exclusive_hosts` | `true`: a host name belongs to its tenant on every HTTP and HTTPS listener. Other tenants' `*` routes do not answer for it, except to send visitors to HTTPS. Default `false`. | [Routing](/configure/routing/) |
| `modules` | Switch optional modules off: `{"http_cache": {"enabled": false}}`. | [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md) |

A JSON Schema is in the repository: `schemas/gateway-config.schema.json`. Point your editor at it for completion and instant error marks.

## Rules

- `version` must be `1`. Any other value is refused.
- Unknown fields are rejected. A misspelled field is an error, never a silent default.
- Validation checks the whole document and reports every problem with a path such as `routes[2].action.upstream`. A field that is unknown, missing or of the wrong type is reported first, and alone.
- A document that fails validation is never applied. Traffic keeps flowing on the last valid configuration.
- Host names are lower-cased and a trailing dot is removed.
- Names (`name`, `id`, `tenant`) use 1 to 128 characters of `a-z`, `0-9`, `.`, `_` and `-`, and start with a letter or digit.

At most 64 listeners, 50,000 certificates, 50,000 upstreams, 100,000 routes, 10,000 TCP routes and 1,000 UDP routes. The hosts of all routes, counted once for each listener they are on, are at most 1,000,000. A body for `PUT /config` is at most 64 MiB.

## Check before you apply

```bash
ployrix-gateway --check-config gateway.json
```

It validates the document and loads every certificate file it names. It binds no port and writes nothing. It exits `0` (usable) or `1` (not).

Expected output for a good file, with exit status `0`:

```text
gateway.json: ok (1 listeners, 1 routes, 1 upstreams, 0 certificates)
```

Three examples of what a bad file prints (exit status `1`):

| Mistake | Output |
|---|---|
| A route names an upstream that does not exist. | `gateway.json: 1 configuration error; routes[0].action.upstream: unknown upstream 'app'` |
| A key is misspelled (`actoin`). | `gateway.json: configuration is not valid JSON for the schema: unknown field` followed by the key, the list of the keys that are allowed there, the line and the place (`in routes[0].actoin`) |
| An `https` listener but no certificate. | `gateway.json: 1 configuration error; certificates: an https listener needs at least one certificate` |

ACME certificates are not checked here, because they exist only after they are issued. For deeper checks (risky settings, certificate files, timeouts) use Doctor: see [Doctor](/operate/doctor/).

## How the file is read

| Event | What happens |
|---|---|
| Start with `--config <file>` | The file is read and applied. |
| The `--config` file is unusable | The last known good document from `--state-dir` is used. If there is none, the gateway exits with an error. |
| Start without `--config` | The last known good document is used if present. Otherwise the gateway starts empty and waits for a document on `PUT /config`. |
| `SIGHUP` | The `--config` file is re-read and applied. If it is invalid the reload is skipped and the old configuration stays. |
| `PUT /config` on the admin API | Replaces the whole document atomically. There are no partial updates. |

`--state-dir` holds `last-known-good.json`. When the gateway applies a document it also checks that it can bind every new listener. If a port is taken, the document is refused and nothing changes: see [Troubleshooting](/operate/troubleshooting/).

## Apply a change

Pick the way that matches how you installed the gateway.

**Headless mode, or a manual installation (a file you edit):**

```bash
ployrix-gateway --check-config /etc/ployrix-gateway/gateway.json
sudo systemctl reload ployrix-gateway
```

`reload` sends `SIGHUP`. If the file is not valid, the log says `reload skipped; previous configuration stays live` and the old configuration keeps serving. Read the reason with `journalctl -u ployrix-gateway -n 20`.

**Panel or terminal mode:** use the panel, the terminal UI, or the CLI (on the server with `sudo`, from elsewhere with a token). There is no file to edit: export what runs now, change it and apply it. The CLI shows what would change first:

```bash
ployrix-gateway config export --output gateway.json
# edit gateway.json
ployrix-gateway config apply gateway.json --dry-run
ployrix-gateway config apply gateway.json
```

The file becomes the whole configuration, so one written from scratch takes every other site away. A file that leaves out what leads to the panel (its own routes, their listener or their certificate) is refused, because nobody would reach the panel after it. If you mean it, add `--without-panel`. `ployrix-gateway config history` lists the earlier versions, and `ployrix-gateway config rollback <version> --yes` brings one back.

See [Use the CLI with an API token](/guides/cli-token/).

**Over the admin API** (a gateway you started by hand with an admin address on loopback; see [The admin API listener](/manage/admin-api/)):

```bash
curl -X PUT --data-binary @gateway.json \
  -H "Authorization: Bearer $(cat /etc/ployrix-gateway/admin-token)" \
  http://127.0.0.1:9901/config
```

A `422` answer lists the errors with their paths. Send `X-Expected-Generation: <n>` (the `generation` of `GET /status`) to get a `409` and no change if someone else changed the configuration in the meantime.

## Main flags

| Flag | Meaning |
|---|---|
| `--config <file>` | JSON configuration. Re-read on `SIGHUP`. |
| `--check-config <file>` | Validate and exit. |
| `--state-dir <dir>` | State directory (holds `last-known-good.json`). |
| `--admin <addr\|off>` | Admin API address. Default `127.0.0.1:9901`. `off` means no TCP listener. An address that is not loopback needs `--admin-token-file`. |
| `--admin-socket <path>` | Also serve the admin API on a Unix socket. |
| `--admin-token-file <file>` | Bearer token (at least 32 characters) for the protected admin endpoints. |
| `--drain-seconds <n>` | How long open connections may finish on shutdown. Default 30. With more, raise `TimeoutStopSec` of the service too (45 in the unit). |
| `--log-format <text\|json>` | Default `text`. `RUST_LOG` sets the filter (default `info`; with an access log file `info,access=off`). |
| `--access-log-file <file>` | One JSON object per request in this file, instead of a line in the process log. |
| `--access-log-query` | Keeps query strings in that file. They can hold secrets. |
| `--access-log-max-mib <n>` | Begins a new file once that one has `n` MiB. Off unless you set it. |
| `--access-log-keep <n>` | How many full files are kept (`access.log.1` is the newest). Default 5. |
| `--healthcheck` | As the first option: ask a running gateway's `/healthz` and exit `0` (healthy) or `1`. With `--ready`: `/readyz`. |
| `--version`, `--help` | Version and usage. |

The access log's file and its two numbers can also come from the environment, as in the installed service: [A new file when one is full](/operate/observability/#a-new-file-when-one-is-full).

The full flag list is in the [reference](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md#14-command-line-flags) and in `ployrix-gateway --help`.

## Signals

| Signal | Behavior |
|---|---|
| `SIGHUP` | Re-read and apply `--config`. |
| `SIGTERM`, `SIGINT` | Stop accepting. Wait up to `--drain-seconds` for open connections. Then exit. |

## Next

- Write routes: [Routing](/configure/routing/).
- Something fails: [Troubleshooting](/operate/troubleshooting/).
