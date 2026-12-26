# Middleware order

Every request of a route goes through the same phases, in this order. The
phase model is the gateway's own (`Route::pipeline` in the config crate); the
Route Inspector, the panel's **Order** tab, the terminal editor and
`POST /api/v1/config/pipeline` all show it from that code, so what they show
is what the gateway runs.

| # | Phase | What runs | Can be reordered |
|---|---|---|---|
| 1 | Connection | header and body limits, `X-Forwarded-*` from `trusted_proxies` only, memory shedding | no |
| 2 | Access | `ip_denylist`, `ip_allowlist`, `countries`, `asn`, `rate_limit` (by address), `login_guard`, `redirect` | **yes** (`order`) |
| | | CORS preflights of a route with `cors` are answered here, after these checks; a `redirect` is skipped for them | no |
| 3 | Authentication | `client_certificate`, then `basic_auth`, then one of `api_key`, `jwt`, `introspection`, `oidc`, `ldap`; or `forward_auth` alone | no |
| 4 | Authorization | scopes of the caller, `rate_limit` by consumer or key, `quota` | no |
| 5 | Limits | the route's and the tenant's in-flight limits (`limits`) | no |
| 6 | Cache | response cache lookup (`cache`) | no |
| 7 | Request | `request_headers` | no |
| 8 | Upstream | the WAF hop (`waf`), then the action (forward with `retry` and `mirror`, static files, PHP, AI, a fixed answer) | no |
| 9 | Response | `response_headers`, `browser_cache` | no |
| 10 | Compression | `compress` | no |
| 11 | Finish | error pages, `cors` headers, security headers (last, so they cover the gateway's own refusals), access log | no |

A route behind the WAF cannot have a `mirror`: copies are sent before the WAF judges the request, so a blocked attack would still reach the mirror. Validation refuses the combination.

## Why only the access checks move

An access check either lets the request on or answers it (403, 429, a
redirect) without serving anything, so any order of them is safe: it decides
which answer a client gets and how much work a refused request costs, never
whether protected content is reachable. Authentication, authorization, the
WAF and the cache keep a fixed place:

- authentication always comes before the cache, so a cached answer is never
  handed to a caller that authentication refuses;
- the WAF sees only requests that passed authentication and the limits, and
  inspects what goes to the upstream (a cache hit was inspected when it was
  filled);
- a rate limit keyed by consumer or API key needs the caller's identity, so
  it counts after authentication and cannot be ordered among the access
  checks.

`order` accepts only `ip_denylist`, `ip_allowlist`, `countries`, `asn`,
`rate_limit`, `login_guard` and `redirect`; anything else (`basic_auth`, `waf`, `cache`,
...) does not parse.

## `order`

```json
"middlewares": {
  "ip_allowlist": ["10.0.0.0/8"],
  "redirect": {"to": "https://www.example.com"},
  "order": ["redirect"]
}
```

Listed checks run first, in the order given; checks that are set but not
listed follow in the canonical order (`ip_denylist`, `ip_allowlist`, `countries`,
`asn`, `rate_limit`, `login_guard`, `redirect`). Every entry must be set on the
route and not switched off, and may appear once. The result is
deterministic: the same document always runs the same order.

## `disabled`

```json
"middlewares": {"compress": true, "cache": {"preset": "wordpress"}, "disabled": ["cache"]}
```

A switched-off middleware keeps its settings in the document and does not
run; remove it from `disabled` to turn it on again. Entries must name a
middleware the route sets, once each. The route must also be valid as it
runs: switching off `api_key` while a `quota` stays is refused ("needs
api_key, jwt, introspection, oidc or ldap ... (with the disabled middlewares
switched off)").

## Warnings

Valid but probably unintended combinations are warnings (`/config/validate`
answers them, the panel shows them under the preview):

- a `redirect` ordered before other access checks: every client gets the
  redirect, so those checks never run on the route;
- a `redirect` together with authentication, the cache, header changes or
  compression: the redirect answers every request, so they never run.

## Where to change it

- **Panel:** Routes → edit a route → **Order**. Drag the
  access checks, use the arrows, or focus a handle and press Alt+↑ / Alt+↓;
  switch middlewares on or off; the preview below is the gateway's answer for
  the route as edited, with its errors and warnings. Saving goes to the
  draft; applying validates the whole document again.
- **Terminal (`ployrix-gateway manage`):** Routes → select a route
  → `o`. `↑↓` select, `Shift+↑↓` or `K`/`J` move an access check, `Space`
  switches a middleware on or off, `PgUp`, `PgDn` and the wheel scroll,
  `Enter` shows the change and its validation, `y` applies.
- **Files and the CLI:** write `order` and `disabled` in the document;
  `ployrix-gateway --check-config <file>` and every apply validate them with the same rules
  and name the entry at fault (`routes[0].middlewares.order[1]: ip_allowlist
  is listed twice`).
- **Route Inspector:** "Runs in this order" lists the effective pipeline of
  the matched route, switched-off middlewares struck through.
