---
title: The admin API listener
description: "The gateway's own admin API: where it listens, its token, health and metrics endpoints, TLS and mutual TLS, with real calls."
---

The gateway has its own small admin API. It reports the state, takes a new configuration and answers health checks. The panel and the command line use it, and so can your scripts and monitoring.

Read this page when you want to check a gateway from a script, point a load balancer's health check at it, or manage a remote gateway. At the end you can call the API with a token, on a port or on a Unix socket. Words used here: [admin API and admin token](/start/concepts/#admin-api-admin-token-and-panel).

## Where it listens

| Flag | Default | Meaning | If set badly |
|---|---|---|---|
| `--admin <addr>` | `127.0.0.1:9901` | A TCP address for the API (plain HTTP). `--admin off` turns the TCP listener off. | A non-loopback address needs `--admin-token-file`, or the gateway refuses to start. |
| `--admin-socket <path>` | none | Also (or instead) listen on a Unix socket. | The directory must be writable by the gateway and reachable by the callers. |

The installer uses a socket, `/run/ployrix-gateway/admin.sock`, and no TCP port. Then add `--unix-socket` to `curl` (the host name in the URL does not matter):

```bash
sudo curl --unix-socket /run/ployrix-gateway/admin.sock \
  -H "Authorization: Bearer $(sudo cat /etc/ployrix-gateway/admin-token)" http://localhost/status
```

## The token

Protected endpoints need `Authorization: Bearer <token>`. The token is the content of the file given with `--admin-token-file`. It must have at least 32 characters and the file must be a regular file of at most 64 KiB, with mode `0600`. Make one:

```bash
(umask 077; openssl rand -hex 32 > /etc/ployrix-gateway/admin-token)
ployrix-gateway --config gateway.json --state-dir /var/lib/ployrix-gateway \
  --admin 127.0.0.1:9901 --admin-token-file /etc/ployrix-gateway/admin-token
```

| Situation | Answer |
|---|---|
| No token configured | Protected endpoints answer `403`. |
| Wrong or missing token | `401`. |
| A token file readable by group or others | A warning in the log: `credential file is readable by group or others; make it 0600`. |

## Endpoints

| Endpoint | Auth | Returns |
|---|---|---|
| `GET /healthz` | none | `ok` |
| `GET /readyz` | none | `ready` once a configuration is applied, else `503` |
| `GET /metrics` | none | Prometheus text ([Logs, metrics and tracing](/operate/observability/)) |
| `GET /status` | token | Gateway status |
| `GET /config` | token | The live configuration |
| `PUT /config` | token | Replace the configuration |
| `POST /explain` | token | Which route a request would take |
| `POST /folder` | token | Whether the gateway can open a folder, and which start page is in it |
| `POST /requests` | token | Requests answered since the last question ([Watch requests](/operate/observability/#watch-requests)) |
| `GET /certificates` | token | Certificates served and their state |
| `POST /cache/purge` | token | Purge the cache |

More endpoints (cache, API gateway, AI gateway (preview: not in the beta builds), uploads of site content) are in [CONFIGURATION.md section 15](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md#15-admin-api).

Real calls and answers:

```bash
curl -s http://127.0.0.1:9901/healthz
curl -s http://127.0.0.1:9901/readyz
curl -s -H "Authorization: Bearer $(cat /etc/ployrix-gateway/admin-token)" http://127.0.0.1:9901/status
curl -s -X POST -H "Authorization: Bearer $(cat /etc/ployrix-gateway/admin-token)" \
  -H 'Content-Type: application/json' -d '{"host":"example.com","path":"/a"}' http://127.0.0.1:9901/explain
```

```text
ok
ready
{"node_id":"edge1","generation":1,"revision":null,"applied_at_unix":1797677350,"last_rejected":null,"listeners":[{"name":"web","address":"0.0.0.0:80"}],"routes":1,"certificates":0,"upstreams":[{"id":"app","targets":[{"address":"127.0.0.1:9","healthy":true,"responses":{"1xx":0,"2xx":0,"3xx":0,"4xx":0,"5xx":0}}]}],"open_connections":0}
{"generation":1,"host":"example.com","listeners":[{"acme_challenge":false,"listener":"web","protocol":"http","route":"site","tenant":"me"}],"method":"GET","path":"/a"}
```

`/healthz`, `/readyz` and `/metrics` answer **without a token on any address** the listener is bound to. Do not publish the port.

:::note
`PUT /config` is refused with `409` while Docker or Kubernetes provider routes drive the configuration. Change the file and reload instead.
:::

### The command-line health check

The container image has no shell, so the gateway can ask itself:

```bash
ployrix-gateway --healthcheck [--ready] [--admin <addr> | --admin-socket <path>]
```

It exits `0` when `/healthz` answers 200 and `1` otherwise. With `--ready` it asks `/readyz`: is a configuration applied? See [Docker and Compose](/install/docker/#health-check).

## TLS and mutual TLS

For access from another machine, add all three flags:

```bash
ployrix-gateway ... --admin 10.0.0.2:9901 --admin-token-file /etc/ployrix-gateway/admin-token \
  --admin-tls-cert admin.pem --admin-tls-key admin.key --admin-client-ca clients-ca.pem
```

The listener then speaks TLS 1.3 and accepts only clients with a certificate from that CA. The token is still required: mutual TLS adds to it, it does not replace it. Without TLS on a non-loopback address the gateway starts but warns: `the admin API listens on a non-loopback address without mutual TLS: the bearer token travels in clear`.

The three flags go together and need `--admin-token-file`. The messages if you forget: `--admin-tls-* need --admin-token-file` and `--admin-tls-cert, --admin-tls-key and --admin-client-ca go together`. A TLS listener cannot be probed with `--healthcheck`: use `--admin-socket`.

This is how remote nodes are managed: see [Several gateways](/manage/nodes/).

## If it does not work

| Symptom | Likely cause |
|---|---|
| `--admin <addr> is not a loopback address and needs --admin-token-file` | Add the token file, or bind to loopback or a socket. |
| `401` | The token is wrong. It is the whole file content, without a newline problem: create it with `openssl rand -hex 32`. |
| `403` | No token is configured on the gateway. |
| Connection refused | `--admin off`, or the gateway uses a socket. |
