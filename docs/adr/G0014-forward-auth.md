# ADR-G0014: Forward auth (an external sign-in service in front of a route)

**Status:** accepted, 2026-12-22. Implementation: `crates/gateway/src/forward_auth.rs`, `crates/config/src/forward_auth.rs`; reference in `docs/CONFIGURATION.md`.

## Context

Authelia, Authentik, oauth2-proxy and similar services decide for a reverse proxy whether a visitor may pass: the proxy asks them about every request and either lets it on or hands their answer (a redirect to a login page, a 401) to the visitor. Traefik calls this `forwardAuth`, NGINX `auth_request`, Caddy `forward_auth`. The gateway had `basic_auth`, API credentials and an OpenID Connect login of its own, but nothing for these services.

## Decision

A route middleware, `middlewares.forward_auth`:

```json
{"upstream": "authelia", "path": "/api/authz/forward-auth",
 "response_headers": ["Remote-User", "Remote-Groups"],
 "timeout_ms": 5000, "max_in_flight": 256}
```

1. **The service is an upstream of the route's tenant**, not a URL. It gets the same balancing, health checks, breaker and connection pool as any other, needs no second HTTP client, and nothing in a request can change where the question goes.
2. **It fails closed.** Only a 2xx answer lets a request on. A 3xx (but 304) or 4xx answer goes to the visitor, never cacheable. Everything else is the gateway's own error: 502 (5xx, 1xx, a broken or oversized answer), 503 (no target, too many questions at once), 504 (no answer in time). A route whose service cannot be resolved answers 503.
3. **The question is a `GET` without a body**, carrying the client's headers (cookies and `Authorization` included; the service needs them) except hop-by-hop headers, those that describe the body, conditional and range headers, method overrides, and every header that claims who the client is or what it asked for. Those are the gateway's: `X-Forwarded-Method`, `-Proto`, `-Host`, `-Uri`, `-For`, `X-Real-IP`, `X-Original-Method` and `X-Original-URL`.
   - The host is the one the route was chosen by, never a trusted proxy's `X-Forwarded-Host`: a service with rules per host must judge the host that is served.
   - The address is the one client address the gateway settled on, never the chain: services read its first entry, which a client can write.
   - What was judged is what goes on: headers that name another URL or method (`X-Original-*`, `X-Rewrite-*`, `X-Forwarded-Uri`, `-Method`, `-Path`, method overrides) are removed from the allowed request, since some applications act on them.
4. **Identity headers are the gateway's.** Names in `response_headers` are removed from every request, `_` and `.` spellings included, before the service is asked, and set only from its 2xx answer. A name in the client's `Connection` header cannot remove them again. `Authorization` may be listed: the client's goes to the service, the service's to the application. Cookies and framing headers may not.
5. **One way to authenticate per route:** not with `basic_auth`, `api_key`, `jwt`, `introspection` or `oidc`.
6. **No response cache** on the route: a page made for one visitor must not be another's. Mirrored copies do not carry the identity headers.
7. **Bounded:** questions at once per route, the tenant's in-flight share (its place is taken before the question), time for the whole question (a second target is tried once when the first cannot be reached), 1 MiB of answer.
8. **No loops:** a question carries `X-Ployrix-Forward-Auth`; a `forward_auth` route that receives one answers 508.
9. **Order:** in the authentication phase, after the access checks (so refused addresses and rate-limited clients cost no question) and before the route's limits, the WAF and the application. Protocol upgrades (WebSocket) are asked about like any request.

## Not included

- Results are not kept: each request is one question, so signing out takes effect at once.
- `Set-Cookie` of a 2xx answer is not passed on.
- HTTPS to the service: upstreams speak plain HTTP, so it belongs on the same host or a private network.
