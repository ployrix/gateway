---
title: Headers, compression and error pages
description: "Set or remove headers on requests and responses, compress text, tell browsers to keep assets, and give visitors your own error pages."
---

This page covers the middlewares that change what travels through the gateway without deciding who may pass: headers added or removed, compressed responses, long browser caching of assets, and error pages. They live under a route's `middlewares` key, and they run at fixed steps of the [request's journey](/start/request-flow/).

Use them to tell your application something (`X-Forwarded-Site`), hide something (`Server`), make pages smaller, make repeat visits faster, and show a friendly page when something fails. At the end you will have one route that uses all of them. Words used here: [middleware](/start/concepts/#middleware).

## A complete example

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "error_pages": {"branding": false},
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "backend:80"}]}],
  "routes": [{
    "id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
    "middlewares": {
      "request_headers": {"X-Forwarded-Site": "example.com", "X-Debug": ""},
      "response_headers": {"X-Served-By": "gateway", "Server": ""},
      "compress": true,
      "browser_cache": {"preset": "static"},
      "errors": {
        "pages": {"5xx": "<!doctype html><title>{{status}}</title><h1>{{status}} {{reason}}</h1><p>Reference {{request_id}} for {{host}}</p>"}
      }
    },
    "action": {"type": "forward", "upstream": "app"}
  }]
}
```

What this does:

- Each request gets the extra header `X-Forwarded-Site: example.com` sent to your application, and any `X-Debug` header from the visitor is removed (an empty value removes).
- Each response gets `X-Served-By: gateway`, and a `Server` header from the backend is removed.
- Text responses are compressed when the visitor accepts it.
- Static assets (CSS, scripts, fonts, images) get a long browser cache time.
- Any `5xx` error shows your page. The top-level `error_pages` setting makes the gateway's own pages neutral (no brand mark).

Check it and try it:

```bash
ployrix-gateway --check-config gateway.json
curl -si -H 'Host: example.com' http://localhost/ | head
```

```text
gateway.json: ok (1 listeners, 1 routes, 1 upstreams, 0 certificates)
HTTP/1.1 200 OK
...
x-served-by: gateway
```

With the backend stopped, a browser (a client that asks for HTML) gets your page. A real answer:

```text
HTTP/1.1 503 Service Unavailable
x-served-by: gateway
cache-control: no-store
x-content-type-options: nosniff
content-type: text/html; charset=utf-8
...
<!doctype html><title>503</title><h1>503 Service Unavailable</h1><p>Reference 8abeceb89682 for example.com</p>
```

## Request and response headers

`request_headers` is set on the request sent to your application. `response_headers` is set on the response sent to the visitor. An empty value removes the header. A `+` before the name adds a value beside those there: `"+Set-Cookie": "a=b"` keeps your application's own cookies.

`Host` in `request_headers` is the name your application is asked for. Set it when the application is another site that answers only to its own name (`"Host": "app.example.net"`). The visitor's name stays in `X-Forwarded-Host`.

| Rule | Value |
|---|---|
| Headers per map | At most 32. |
| Names | HTTP header-name characters, 1 to 64, unique ignoring case. |
| Values | At most 1,024 characters of space, tab or printable ASCII. |
| Cannot be set or removed | `host` in responses (and removed or added in requests), `x-forwarded-prefix` in responses, `content-length`, `transfer-encoding`, `connection`, `upgrade`, `te`, `trailer`, `keep-alive`, `proxy-connection`. |

If you set a reserved name, `--check-config` refuses the document and names the path. Response headers apply to the backend's answers, not to the gateway's own refusals (`403`, `401`, `429`).

## Compression

`"compress": true` compresses text-like responses with Zstandard, Brotli or gzip. The visitor must ask for it (`Accept-Encoding`). Where the visitor takes several equally, an answer that is compressed as it passes gets Zstandard, the quickest; a file or page that the gateway keeps in its compressed form gets Brotli, the smallest. Under heavy load the gateway compresses more lightly by itself, so that answers do not wait. Very small bodies are not worth compressing and may be left as they are.

It is off by default, because compression can leak a secret: a page that reflects visitor input next to a secret lets an attacker guess the secret from the compressed size (an attack called BREACH). Turn it on for static content and pages without secrets. On a route that also has `cache`, the cache stores one uncompressed copy and compresses it once per coding.

## Browser cache

`browser_cache` sets `Cache-Control` and `Expires` on static assets whose response has no caching policy of its own, so browsers keep them instead of asking again on every page. It is about what the browser keeps. The gateway's own response cache ([Caching](/configure/caching/)) is separate.

| Key | Default | Meaning |
|---|---|---|
| `preset` | none | `static` or `wordpress`. Defaults for an application. Fields you set override the preset's. |
| `ttl_seconds` | `2592000` (30 days) | `max-age` of unversioned assets. `0` leaves them alone. |
| `versioned_ttl_seconds` | `31536000` (365 days) | `max-age` of versioned assets, sent with `immutable`. |
| `classes` | all | Which of `css`, `js`, `font`, `image`, `media`, `other` are covered. |
| `version_query` | `[]` | Query parameters that version an asset (`ver`). |
| `paths`, `exclude_paths` | all, none | Path prefixes covered, and never covered. |
| `mode` | `keep` | `keep` leaves a response that has its own policy alone. `override` replaces it. |

If an asset changes without changing its name, visitors may keep the old copy for the full time. Version file names (`app.4f2a.js`) or lower `ttl_seconds`.

## Error pages

When the gateway answers a request itself (no route, backend unreachable, timeout, a limit), the body follows the client's `Accept` header:

| Client prefers | The gateway sends |
|---|---|
| `text/html` (a browser) | A self-contained HTML page with the status, the host and a request id. |
| `application/json` | `{"status":503,"error":"Service Unavailable","request_id":"9c1fce4cb2c3"}` |
| anything else (curl, health checkers) | The plain text line `503 Service Unavailable`. |

The request id is random per answer and is written to the access log, so a visitor's screenshot can be matched to a log line. Pages never reveal an upstream address, error message or file path.

The top-level `error_pages` has one setting: `branding` (default `true`) shows the Ployrix mark. `false` gives a neutral page.

A route's `errors` middleware replaces the HTML page with your own:

| Field | Default | Meaning | If set badly |
|---|---|---|---|
| `pages` | `{}` | Key: an exact code (`"404"`) or a class (`"4xx"`, `"5xx"`). Value: HTML, 1 byte to 64 KiB. At most 512 KiB per route. | A page over the limit is refused. |
| `dir` | none | An absolute folder of files named `<key>.html`, read when the configuration is applied. | Links and non-regular files are refused. A changed file takes effect at the next apply or reload. |
| `status` | `[]` | Codes or ranges (`"500-599"`) of the upstream's own answers to replace, with `intercept_upstream`. | |
| `intercept_upstream` | `false` | Also replace the backend's own error responses. | The backend's error body is dropped. |

At least one of `pages`, `dir` or `intercept_upstream` is required. Placeholders in a page (values are HTML-escaped): `{{status}}`, `{{reason}}`, `{{request_id}}` and `{{host}}`. Other `{{...}}` text is left as it is. Every error page is sent with `Cache-Control: no-store`. The `404` for a request that no route matches never uses a route's page.

:::tip
Keep error pages small and self-contained (inline CSS, no external files). The server may be the very thing that is failing.
:::

## If it does not work

| Symptom | Likely cause |
|---|---|
| The document is refused for a header | The name is reserved, or the value is too long. The message names the path. |
| A header is missing from a refusal | Response headers apply to the backend's answers only. |
| Pages are not compressed | The visitor did not send `Accept-Encoding`, the body is tiny, or the backend already compressed it. |
| Your error page does not show | The client did not prefer HTML (`curl` gets text), or the route's page key does not match the status. |
