---
title: Rate limits and connection limits
description: Rate limiting per client, IP allow lists, connection and request limits, timeouts and protection profiles, with defaults and what happens when a limit is hit.
---

Limits protect your backends from too much traffic, whether it comes from one noisy client, a bot, or a sudden crowd. The gateway has three kinds: a rate limit on a route (requests per second per client), limits on connections and request sizes for the whole gateway, and overload limits that keep one slow backend from taking every connection.

Read this page when you want to slow down abusive clients, when visitors get `429` or `503` and you wonder why, or when you want sensible protection without tuning every number. At the end you will know which setting answers which status code. For a short walk-through of one rate limit see [Rate-limit a route](/guides/rate-limit/).

## A complete example

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "limits": {
    "protection": "standard",
    "max_connections_per_client": 256,
    "max_request_body_bytes": 10485760
  },
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}]}],
  "routes": [{
    "id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
    "middlewares": {
      "rate_limit": {"average": 50, "burst": 100},
      "ip_allowlist": ["203.0.113.0/24", "2001:db8::1"]
    },
    "action": {"type": "forward", "upstream": "app"}
  }]
}
```

What this does:

- The `standard` protection profile turns on a set of overload limits (see below).
- One client address may hold at most 256 open connections, and a request body may be at most 10 MiB (the default is 100 MiB).
- Each client may make 50 requests per second on average, with short bursts up to 100. More gets `429`.
- Only the listed address ranges may use the route. Everyone else gets `403`.

## Rate limit

A route's `rate_limit` is a token bucket per client address. Think of a bucket that fills with `average` tokens per `period_seconds` and holds at most `burst` tokens. Each request takes one token. When the bucket is empty, the request gets `429`.

```json
"middlewares": {"rate_limit": {"average": 50, "burst": 100}}
```

| Field | Default | Allowed values | Meaning |
|---|---|---|---|
| `average` | required | 1 to 1,000,000 | Requests allowed per period. |
| `burst` | required | 1 to 1,000,000 | The largest burst. |
| `period_seconds` | `1` | 1 to 3,600 | The length of the period. |
| `key` | `ip` | `ip`, `consumer`, `api_key`, `subject` | Who shares one bucket. Only `ip` works without API authentication on the route. |

IPv6 clients are counted by their /64 network. A refused request gets `429 Too Many Requests`. A limit keyed by consumer, API key or subject also sends `Retry-After` (seconds) and the headers `RateLimit-Policy` and `RateLimit`. The default limit by client address does not.

With several gateways under one panel, the limit holds for all of them together: see [Nodes](/manage/nodes/#rate-limits-and-quotas).

If many visitors share one address (an office, a mobile network, or a proxy that hides the real address) they share one bucket. Behind a proxy, set `trusted_proxies` so the gateway sees the real client: see [Security settings](/configure/security/#trusted-proxies).

## IP allow list

```json
"middlewares": {"ip_allowlist": ["203.0.113.0/24", "2001:db8::1"]}
```

A list of addresses or ranges (CIDR). Other clients get `403`. The client address depends on `trusted_proxies`: see [Security settings](/configure/security/).

## IP deny list

```json
"middlewares": {"ip_denylist": ["198.51.100.7", "203.0.113.128/25"]}
```

These clients get `403`, even if the allow list has them. Use it to shut out single addresses; for whole countries there is the [country filter](/configure/security/#country-filter), and for all routes at once the [blocklist](/configure/security/#block-visitors-everywhere).

## Connection and request limits

Set these under the top-level `limits` object. They apply to the whole gateway.

| Field | Default | Meaning | Status when hit |
|---|---|---|---|
| `max_connections_per_listener` | `10000` | Open connections per listener. 1 to 1,000,000. | New connections wait until others close. |
| `max_connections_per_client` | `256` | Open connections of one client (IPv4 address or IPv6 /64). `0` turns it off. | The connection is closed at once. |
| `max_requests_per_client` | off | Requests in flight per client. | `429` |
| `max_request_body_bytes` | 104857600 (100 MiB) | Largest request body. | `413` |
| `request_body_idle_timeout_ms` | `30000` | Longest wait for the next piece of a request body. | `408` |
| `min_request_body_rate` | `1024` | Slowest average body rate in bytes per second, after the first 10 s. `0` turns it off. | `408` |
| `request_body_timeout_ms` | `600000` | Longest a whole request body may take. | `408` |
| `request_header_timeout_ms` | `10000` | Time for a whole request head. | The connection closes. |
| `max_request_headers` | `100` | Header count (8 to 1,000). | The request is refused. |
| `idle_connection_timeout_ms` | `75000` | An idle client connection is closed after this. Keep it longer than the idle timeout of a load balancer in front (often 60 s). | The connection closes. |
| `max_request_head_bytes` | none: about 417,000 bytes for HTTP/1 | Largest request line plus headers (8,192 to 1,048,576). | `431` |

A route can have its own: `"limits": {"max_request_body_bytes": 1073741824}` on the upload route lets only that route take bodies up to 1 GiB. It may be larger or smaller than the limit here, which holds for every other route.

## Protection profiles

One switch turns on a set of overload limits that sit well above normal load, so you get protection without tuning:

```json
"limits": {"protection": "standard"}
```

`protection` is `off` (default), `standard` or `adaptive`.

- `standard` sets: 2048 requests in flight per route (with a queue of 256), 1024 connections per upstream (queue of 512), 4096 requests in flight per tenant, 50,000 connections in all and 256 requests in flight per client.
- `adaptive` is `standard` plus memory shedding: when the gateway's memory is nearly used up, it refuses new requests.
- A field you set yourself always wins.

When one of these limits is hit, the gateway answers `503` with `Retry-After`. A rate limit answers `429`.

## Per-route and per-upstream limits

A route's `limits` (`max_in_flight`, `max_queue`, `queue_timeout_ms`) and an upstream's `limits` (`max_connections`, `max_queue`, `queue_timeout_ms`) keep one slow backend from taking every connection. They are off unless you set them or use a profile.

## Behind a hop that hides addresses

If clients reach the gateway through something that hides their address (Docker's userland proxy, or a layer-4 load balancer without PROXY protocol), they all look like one client and share one limit. Symptoms: sudden `429` or refused connections when traffic grows. Fix the hop, or set `max_connections_per_client` to `0`.

Full list: [CONFIGURATION.md section 8](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md#8-limits).

## Next

- [Rate-limit a route](/guides/rate-limit/)
- [Protect a login page](/guides/protect-login/)
