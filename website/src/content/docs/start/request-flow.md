---
title: How a request travels
description: Follow one request from the visitor's browser through the gateway to your backend and back, and learn which status code means what.
---

This page follows one request from a visitor's browser, through the gateway, to your application and back. When you know the path, it is easy to see where a problem comes from and which setting changes it.

You need the words from [Concepts](/start/concepts/). At the end you will know the order of the steps, what the gateway checks at each one, and which status code (`400`, `404`, `429`, `502`, `503`, `504`) belongs to which step.

## The picture

```text
  Visitor (browser, app, curl)
      |
      |  1. connect to an address and port
      v
  LISTENER ..................... accepts the connection (connection limits)
      |
      |  2. TLS (https listeners only): certificate chosen by SNI
      v
  READ THE REQUEST ............. host and path must be unambiguous (400, 405, 421)
      |
      |  3. which route?
      v
  ROUTE MATCH .................. host, then path, then methods and headers (404)
      |
      |  4. checks and changes
      v
  MIDDLEWARES .................. allow list, rate limit, login guard, redirect,
      |                          authentication, limits, cache, headers, WAF
      |  5. what to do?
      v
  ACTION ....................... forward | redirect_https | redirect | respond | static | php | ai
      |
      |  6. only for "forward"
      v
  UPSTREAM ..................... group of backends
      |
      |  7. pick one healthy target (balancing); retry on another if it cannot connect
      v
  TARGET ....................... your application  (502, 503, 504 come from here)
      |
      |  8. the answer goes back through response headers, compression,
      |     error pages and security headers
      v
  Visitor
```

## 1. Listener: the door

A visitor connects to an address and port. If a [listener](/start/concepts/#listener) is bound there, the gateway accepts the connection. Limits apply here: the number of open connections per listener (default 10,000) and per client address (default 256). See [Rate limits and connection limits](/configure/limits/).

If nothing listens on that port, the visitor's connection is refused. This is not an HTTP answer. Check the listener and the firewall.

## 2. TLS: the lock

On an `https` listener the gateway starts a TLS handshake. The browser sends the site name (SNI), and the gateway picks the certificate that covers it. A browser that asks for a name no certificate covers gets the certificate marked `"default": true`, if there is one. See [TLS and ACME](/configure/tls-acme/).

The visitor and the gateway also agree on the protocol: HTTP/2 or HTTP/1.1. Plain `http` listeners speak HTTP/1.1.

## 3. Reading the request

The gateway reads the request line and the headers. It refuses a request that could be read in two ways. This is how it protects your application from tricks:

| Answer | Reason |
|---|---|
| `400` | The path has dot segments (`..`), an encoded slash, a NUL byte and similar, or the host in the URL and the `Host` header disagree. |
| `405` | The method is `CONNECT` or `TRACE`. |
| `414` | The URL is too long. |
| `421` | On TLS, the host does not belong to the certificate that was chosen by SNI. |
| `431` | The request line and headers are too large. |

The full list is in [Routing](/configure/routing/#how-the-gateway-reads-paths).

## 4. Route match: which site is this?

Now the gateway looks for the [route](/start/concepts/#host-path-and-route) that fits. It compares, in this order:

1. The host. An exact name beats a one-level wildcard (`*.example.com`), and both beat the catch-all `*`.
2. The `priority` (higher wins).
3. The path. An exact path beats a prefix, and a longer prefix beats a shorter one.
4. A route with `methods`, then a route with more `headers` conditions, then one with more `query` conditions.
5. The route `id`, so the order never depends on chance.

If no route fits, the visitor gets `404` with the gateway's built-in page. A `404` with the gateway's page means "no route for this host and path" and has nothing to do with your application.

## 5. Middlewares: checks and changes

First comes the [blocklist](/configure/security/#block-visitors-everywhere), if you have one: a listed client gets `403` on every route.

The route's [middlewares](/start/concepts/#middleware) run in a fixed order. A check that refuses the request ends it here and the backend never sees it.

| Phase | What runs | Typical refusal |
|---|---|---|
| Connection | Header and body limits, `X-Forwarded-*` from trusted proxies only. | `431`, `413`, `408` |
| Access | `ip_denylist`, `ip_allowlist`, `countries`, `asn`, `rate_limit`, `login_guard`, `redirect` | `403`, `429`, a redirect |
| Authentication | `client_certificate`, then `basic_auth`, then one of `api_key`, `jwt`, `introspection`, `oidc`, `ldap`; or `forward_auth` alone | `403` or `401`, a redirect to a login page |
| Authorization | Scopes, quotas, rate limits by consumer | `403`, `429` |
| Limits | In-flight limits of the route and the tenant | `503` |
| Cache | Look the response up in the cache. A hit ends the journey here. | |
| Request | `request_headers` are set. | |
| Upstream | The WAF, then the action. | `403` from the WAF |
| Response | `response_headers`, `browser_cache` | |
| Compression | `compress` | |
| Finish | Error pages, `cors` headers, security headers, access log | |

Only the access checks can be reordered (with `order`). The rest keep their place on purpose: for example authentication always comes before the cache, so a cached page is never given to someone who is not allowed to see it. The full table is in [MIDDLEWARE_ORDER.md](https://github.com/ployrix/gateway/blob/main/docs/admin/MIDDLEWARE_ORDER.md).

## 6. Action: what should happen

| `action.type` | What the visitor gets |
|---|---|
| `forward` | The answer of your application (steps 7 and 8). |
| `redirect_https` | A redirect to the same address over HTTPS (`308` unless you set `status`). |
| `redirect` | A redirect to one fixed address from the configuration (`302` unless you set `status`). |
| `respond` | A fixed status, for example `503` for a maintenance page. Not a redirect status: use `redirect`. |
| `static` | A file from a folder on the server. |
| `php` | The output of a PHP script, run by PHP-FPM. |
| `ai` | An OpenAI-compatible endpoint over the AI providers you configured (see [API and AI gateway](/configure/api-ai/)). Preview: not in the beta builds. |

## 7. Upstream and target: the backend

For `forward`, the route names an [upstream](/start/concepts/#upstream-and-target). The gateway picks one target:

- It skips targets that failed their health check.
- It picks by the upstream's `balancing`: `round_robin` (default), `least_connections`, `consistent_hash` or `strict_round_robin`.
- It connects (waiting at most `connect_ms`, default 5 seconds), sends the request and waits for the response headers (at most `response_header_ms`, default 60 seconds).
- If the target cannot be connected to, the request goes to the next one: nothing of it was sent. A `retry` policy on the route covers other failures too.

When something goes wrong at this step, the visitor sees:

| Answer | What it means |
|---|---|
| `502 Bad Gateway` | The gateway tried and could not get an answer: connection refused or reset, or a broken answer, and no target was left to try. |
| `503 Service Unavailable` | No target could take the request: every target is unhealthy or left out, an overload limit was hit, or the only target just refused the connection and there was no second one to try. Look for `Retry-After`. |
| `504 Gateway Timeout` | The target did not send response headers in time (`response_header_ms`), or the whole budget (`total_ms`) ran out. |

With one target that is down you will usually see `503`. With two or more targets that are all down you will see `502`. Both mean "look at the backend".

## 8. The way back

The answer travels back through the same route. The gateway sets the headers you asked for (`response_headers`), may compress the body, fills the cache, adds security headers to responses that do not have them, and writes one line to the access log.

## Try it yourself

Ask the gateway which route a request would take, without sending it:

```bash
ployrix-gateway route explain example.com /api/users
```

This needs the management API (panel or terminal mode). It prints the matched route and the order its middlewares run in. See [Routing](/configure/routing/#explain-a-request).

## Next

- [Troubleshooting](/operate/troubleshooting/): a status code or a message you do not understand.
- [Routing](/configure/routing/): the matching rules in detail.
