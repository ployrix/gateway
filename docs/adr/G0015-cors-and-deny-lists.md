# ADR-G0015: CORS policies and IP deny lists

**Status:** accepted, 2026-12-22. Implementation: `crates/config/src/cors.rs`, `crates/gateway/src/cors.rs`, `crates/gateway/src/middleware.rs`; reference in `docs/CONFIGURATION.md`.

## Context

A route could name the addresses it takes, but not single ones it refuses. Permission for other websites' scripts could only be written as fixed `response_headers`, which cannot answer one of several sites by name, leaves the application's own headers in place, and does not help the browser's preflight request: that carries no credentials, so a route with authentication refused it.

## Decision

**`middlewares.cors`**

1. **The gateway owns the policy of the route.** It removes the application's `Access-Control-*` response headers and writes its own, so an application that allows everyone cannot widen what the operator set, and no header comes twice.
2. **It answers preflights itself** (`OPTIONS` with `Origin` and `Access-Control-Request-Method`), after the route's access checks and before authentication, the cache, the WAF and the application. A `redirect` is skipped for them: browsers do not follow one. The answer says only what the policy says.
3. **A route's `methods` need not list `OPTIONS`.** A preflight belongs to the route that would take the request it asks about, and never reaches that route's action. If that route has no policy, no other route's policy answers (its application does if it takes `OPTIONS`, else the gateway with 404), so a wide policy on `/` permits nothing on a stricter route beside it. An `OPTIONS` request that is no preflight is matched as before.
4. **Origins are compared whole.** An entry is an origin as browsers send it, `https://*.example.com` for subdomains (what stands for `*` must be a host name and nothing else), or `*` alone. No regular expressions: an unescaped dot is the usual hole in CORS policies. `null` is refused, since any sandboxed page sends it.
5. **`*` and credentials exclude each other**, for methods and headers too; the origin of a request is never sent back unless it is on the list.
6. **Every answer of the route carries the headers**, the gateway's refusals included (but not the 403 of an allow list on a listener that cannot see its clients); otherwise a script cannot tell a 401 from a broken network. `Vary: Origin` is on all of them unless the policy is `*`. They are written after the response cache, which keeps one copy for all sites.
7. **It refuses nothing.** A request from another site still reaches the application, as in every CORS implementation.

**`middlewares.ip_denylist`**

8. An access check of its own, first in the canonical order. Whatever the order, a listed address is refused: a deny list wins over the allow list.
9. On a listener that does not see its clients' addresses the list matches nobody, which is a warning. (An allow list refuses everyone there.)

## Not included

- Routes chosen by `headers`: a preflight names headers but not their values, so it is answered by the route without that condition. A policy whose `allow_headers` lists such a header also permits requests that then go to the other route.
- A default policy for the whole document: shared middleware sets carry one to several routes.
- `Access-Control-Allow-Private-Network`; the application's is removed.
- The CORS filter of the Kubernetes Gateway API.
