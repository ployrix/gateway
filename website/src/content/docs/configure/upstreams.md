---
title: Upstreams and load balancing
description: Targets, balancing, health checks, timeouts, retries and mirroring, with defaults and what goes wrong when a value is set badly.
---

An upstream is a group of backends that serve the same requests. A route with a `forward` action names one upstream, and the gateway shares the requests among the upstream's targets.

You need this page when you run more than one copy of an application, when you want the gateway to notice a dead copy, or when your application is slow and you need to tune how long the gateway waits. At the end you will have a complete upstream with a health check, and you will know what each timeout does. For a step-by-step version see [Load-balance two backends](/guides/load-balance/).

The words [upstream, target and health check](/start/concepts/#upstream-and-target) are explained in Concepts.

## A complete example

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [
    {"id": "app", "tenant": "me",
     "targets": [{"address": "10.0.0.5:8080", "weight": 2}, {"address": "10.0.0.6:8080"}],
     "balancing": "least_connections",
     "health_check": {"path": "/health", "interval_ms": 5000, "timeout_ms": 2000},
     "timeouts": {"connect_ms": 3000, "response_header_ms": 30000}},
    {"id": "canary", "tenant": "me", "targets": [{"address": "10.0.0.9:8080"}]}
  ],
  "routes": [{
    "id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
    "retry": {"attempts": 3, "statuses": [502, 503]},
    "mirror": {"upstream": "canary", "percent": 10},
    "action": {"type": "forward", "upstream": "app"}
  }]
}
```

What this does:

- `app` has two targets. The first has weight 2, so it gets about twice the requests of the second. New requests go to the target with the fewest requests in progress, scaled by weight.
- The gateway asks each target `GET /health` every 5 seconds. A target that fails twice in a row stops getting traffic. After one success it gets traffic again.
- A target that fails 5 requests in a row (connection refused, no response in time) is left out for 30 seconds.
- The gateway waits at most 3 seconds to connect and 30 seconds for response headers.
- A request that gets `502` or `503` from a target may be tried again, up to 3 attempts in all, if it has no body and its method is safe to repeat.
- 10% of the requests are also copied to `canary`. The visitor only sees the answer of `app`.

## Targets

| Field | Default | Allowed values | If set badly |
|---|---|---|---|
| `address` | none, required | `ip:port`, `[ipv6]:port`, `name:port` or `unix:/absolute/path` | A wrong port gives `502` or `503` for every request. A name that does not resolve leaves the target without an address. |
| `weight` | `1` | 1 to 1,000 | A weight far larger than the others sends almost all traffic to that target. |

Names (`backend:80`) are resolved when a document is applied and again every `resolver.refresh_ms` (default 5000). Requests only see resolved addresses. The `resolver` section also has `timeout_ms` (default 2000).

The gateway's account must be allowed to open a `unix:` socket, or every request gets `503`. If the socket belongs to another group, give the gateway's service that group, as for [PHP-FPM](/configure/static-php/#let-the-gateway-open-the-socket).

## Balancing

`balancing` chooses how the gateway picks a target for a new request.

| Value | Behavior | Use it when |
|---|---|---|
| `round_robin` (default) | Each target in turn, in proportion to its weight. With equal weights, a target that is clearly slower than the others, fails, or has many requests waiting gets fewer until it is well again. | Nearly always. |
| `least_connections` | The target with the fewest requests in flight, relative to its weight. | Requests vary a lot in time. |
| `consistent_hash` | A client address, or what `hash_by` names, stays on one target while it is available. | You want a client on the same copy and it has no cookies, such as a TCP route, or each target caches a part of your content. |
| `strict_round_robin` | Each target in turn, however slow it is. | You want exactly equal shares. |

With `consistent_hash`, `hash_by` says what stays together: `"client"` (default), `"path"`, `"uri"` (path and query), `{"header": "X-User"}`, `{"cookie": "sid"}` or `{"query": "id"}`. This example sends each page to the target that already has it in its own cache:

```json
"balancing": "consistent_hash", "hash_by": "path"
```

You do not have to set anything for these:

- A target that is new or comes back starts with a tenth of its share and has all of it after 30 seconds, so a cold application is not flooded.
- When a target cannot be reached, the request goes to the next one. The visitor does not notice, also when they are sending a form or a file.
- A target that fails several times in a row is left out for a while. See [Passive health](#passive-health).

### Keep a visitor on one target

If the application keeps sessions in memory, add `sticky`:

```json
{"id": "shop", "tenant": "default", "sticky": {},
 "targets": [{"address": "10.0.0.11:8080"}, {"address": "10.0.0.12:8080"}]}
```

The gateway sets a cookie that names the target which answered first. While that target is available, the visitor stays there. If it fails or is removed, the visitor gets another one, and the session in its memory is lost.

- `cookie` changes the cookie's name. Do not use a name your application uses.
- `max_age_seconds` keeps it after the browser is closed.

All details: [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md#sticky).

`protocol` is `http1` (default), `h2c` (HTTP/2 without TLS, for gRPC backends) or `h2` (HTTP/2 over TLS, with `https://` targets). WebSocket upgrades need `http1`.

## HTTPS to the application

If the application runs on another machine, or only speaks HTTPS, write its address with `https://`:

```json
{"id": "app", "tenant": "default", "targets": [{"address": "https://app.example.com"}]}
```

The gateway always checks the application's certificate. This example works when the certificate comes from a public authority and is for `app.example.com`. For other certificates, add `tls`:

| Your certificate | Set in `tls` |
|---|---|
| Signed by your own authority | `"ca": "-----BEGIN CERTIFICATE-----\n..."` |
| For another name than the address | `"server_name": "app.internal"` |
| Self-signed | `"pins": ["sha256:..."]` |
| The application asks the gateway for one | `"client_certificate": {"cert_path": "/…/gw.pem", "key_path": "/…/gw.key"}` |

To get the fingerprint for `pins`, run this on the application's machine, with the path of its certificate:

```bash
openssl x509 -in app.pem -outform der | sha256sum
```

Write `sha256:` before the result. When the application gets a new certificate, add its fingerprint first; two can be listed at the same time.

`client_certificate` can only be set by an owner in the panel. From then on only an owner can change where that upstream leads, so nobody else can point the gateway's certificate at another application.

If the check fails, visitors get the gateway's error page (`502` or `503`). The panel shows the reason next to the target when the upstream has a health check. All details: [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md#https-targets).

## Active health checks

```json
"health_check": {"path": "/health", "interval_ms": 5000, "timeout_ms": 2000,
                 "healthy_threshold": 1, "unhealthy_threshold": 2}
```

| Field | Default | Meaning |
|---|---|---|
| `path` | none, required | The path asked with `GET`. It must start with `/`. |
| `interval_ms` | `5000` | Time between checks. |
| `timeout_ms` | `2000` | A check that takes longer fails. |
| `healthy_threshold` | `1` | Passes in a row before a target gets traffic. |
| `unhealthy_threshold` | `2` | Failures in a row before it is left out. |
| `host` | the target address | The `Host` header sent with the check. |
| `port` | the target's port | Check a different port, for a separate health listener. |
| `expect_status` | `200` to `399` | What a healthy target answers: `200`, `"2xx"` or `"200-299, 401"`. |
| `expect_body` | any answer | Text the answer must contain, in its first 64 KiB. |

A check passes when the target answers with a success (`2xx`) or a redirect (`3xx`) status. Some applications send their error page with `200`: give `expect_body` a text that only the working page has. Checks always use HTTP/1.1.

Without a health check nothing probes the targets: `GET /status`, `ployrix-gateway upstream list`, the panel and the terminal manager show them as `unchecked` (not healthy) until a request to one fails, which makes it `failing` while passive health holds it out. `healthy` in `GET /status` stays `true` for unchecked targets, for older clients; read `health`.

While an upstream has a health check, a target gets traffic only after it passed `healthy_threshold` consecutive checks. If your health path needs a login or answers `404`, every target looks dead and visitors get `503`. Test the path with `curl` first.

## Passive health

```json
"passive_health": {"max_failures": 5, "ejection_seconds": 30}
```

A target that fails `max_failures` requests in a row (default 5; connection refused or reset, no response headers in time) gets no traffic for `ejection_seconds` (default 30). Then one trial request goes through, and another one each second while there is no answer yet. If it works, the target is back. If it fails, it is left out for twice as long. HTTP status codes never count: a `503` from your application is its answer, not a broken target. A request that the visitor breaks off does not count either.

With several targets this is on without the setting, with the defaults. The built-in form never leaves out the last target. Write `passive_health` when you want other numbers, or a quick `503` when every target is out.

## Timeouts

```json
"timeouts": {"connect_ms": 5000, "response_header_ms": 60000,
             "response_body_idle_ms": 300000, "total_ms": 0}
```

| Field | Default | Meaning | If too low |
|---|---|---|---|
| `connect_ms` | `5000` | Time to open the connection. | Targets over a slow link look dead. |
| `response_header_ms` | `60000` | Time from sending the request to receiving the response headers. | Slow pages end in `504`. |
| `response_body_idle_ms` | `300000` | The longest pause while a body is coming. `0` turns it off. | Long downloads with pauses are cut. |
| `total_ms` | `0` (off) | A budget for the whole request until the headers, over all attempts. | A tight budget ends in `504`. |

When a budget runs out the visitor gets `504`.

## A fallback upstream

`"fallback": "<upstream id>"` takes the traffic while no target of this upstream can receive it. It must be an upstream of the same tenant and have no fallback of its own. Use it for a "sorry" backend.

## Retries

Without a `retry` policy the gateway sends a request again only when that does no harm:

- It could not connect to the target. Nothing was sent, so the request goes to another target, also with a body.
- The application closed a kept connection just as the next request came on it. The request goes to the same target once more, on a new connection, if it has no body and its method is safe to repeat (`GET`, `HEAD`, `OPTIONS`, `PUT`, `DELETE`).

For more control, set `retry` on a `forward` route:

```json
"retry": {"attempts": 3, "statuses": [502, 503]}
```

| Field | Default | Meaning |
|---|---|---|
| `attempts` | `2` | Attempts in all, the first included. 2 to 5. |
| `statuses` | none | Answers that are retried. Only `429` and `500` to `599`. |
| `methods` | `GET`, `HEAD`, `OPTIONS` | Methods that may be retried. Idempotent ones only (`GET`, `HEAD`, `OPTIONS`, `PUT`, `DELETE`). |
| `budget_percent` | `20` | Retries allowed per 10 seconds as a share of the route's requests. |
| `on_connect_failure` | `true` | Retry when the target could not be reached. |

The policy never retries a request with a body, because the body may already be gone. A retry happens only before any of the answer reached the visitor. Do not retry writes: a payment could be made twice.

## Mirroring

Copy a share of requests to a second upstream to test a new version with real traffic:

```json
"mirror": {"upstream": "canary", "percent": 10}
```

The visitor sees only the primary answer. By default only `GET` and `HEAD` are copied, without a body and without the query string. Copies never carry `Authorization`, `Cookie` or similar credentials, nor the headers that tell the application who the visitor is. A route behind the WAF cannot have a mirror.

## Look at the state

Inspect an upstream's targets and health with `ployrix-gateway upstream list` (management API) or `GET /upstreams/<id>` on the admin API.

## Next

- [Load-balance two backends](/guides/load-balance/)
- [Rate limits and connection limits](/configure/limits/)
