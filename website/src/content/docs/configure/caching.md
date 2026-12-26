---
title: Caching
description: The response cache, TTL, bypass rules, browser cache and purging, with defaults and what to watch out for.
---

The gateway can keep a copy of a response and give it to the next visitor without asking your application again. This is the response cache. It makes pages that rarely change much faster, and it lets the site survive a short outage of the backend.

Use it for public pages: a blog, a shop's product pages, documentation. Do not use it for pages that differ per visitor. At the end you will have a route that caches, you will know how to see whether a request was served from the cache, and you will know how to clear it. For a short walk-through see [Cache responses](/guides/cache-responses/).

There is one cache for the whole process. Routes opt in with `middlewares.cache`. The route needs a `forward` or `php` action, and the document needs the top-level `cache` section.

## A complete example

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [{"id": "wp", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}]}],
  "cache": {"memory_bytes": 134217728, "max_object_bytes": 4194304},
  "routes": [{
    "id": "wp", "tenant": "me", "listeners": ["web"], "hosts": ["blog.example.com"],
    "middlewares": {
      "compress": true,
      "cache": {"preset": "wordpress", "default_ttl_seconds": 300, "stale_if_error_seconds": 3600},
      "login_guard": {"preset": "wordpress"}
    },
    "action": {"type": "forward", "upstream": "wp"}
  }]
}
```

What this does:

- The cache may use 128 MiB of memory (`134217728` bytes). A response larger than 4 MiB passes through without being stored.
- The route `wp` stores answers of the blog for 5 minutes when the application does not say how long they are fresh. If the application is down, it may serve a stored page for up to an hour.
- The `wordpress` preset adds the right exceptions for WordPress: logged-in users, previews, admin pages, login and the REST API are never served from the cache.
- Responses are compressed. The login guard slows down password guessing on the WordPress login.

## The `cache` section (process-wide)

| Field | Default | Meaning | If set badly |
|---|---|---|---|
| `memory_bytes` | 67108864 (64 MiB) | Memory for stored responses. When it is full, pages asked for only once go first, so a crawler does not push out the popular ones. | Too large and the server swaps. Too small and little is kept. |
| `max_object_bytes` | 8388608 (8 MiB) | A larger response passes through without being stored. | |
| `disk` | off | An object with `path` and `max_bytes`: a second tier on disk that survives restarts. | A full or unwritable disk. |

## What is stored

Only `GET` and `HEAD` requests without `Authorization` or `Range` are answered from the cache. A response is stored only if it allows shared caching: no `private`, `no-store`, `no-cache` or `Set-Cookie`, and a known freshness (from the application's `Cache-Control`, or from `default_ttl_seconds`).

## Route options

| Field | Default | Meaning |
|---|---|---|
| `preset` | none | `wordpress` or `woocommerce`: bypass rules for that application. |
| `default_ttl_seconds` | `0` | Freshness for responses that state none. `0` means such responses are not stored. Must not exceed `max_ttl_seconds`. |
| `max_ttl_seconds` | `86400` (one day) | Upper bound on any freshness. 1 to 31,536,000. |
| `stale_while_revalidate_seconds` | `0` | Serve a stale response while it is refreshed in the background. |
| `stale_if_error_seconds` | `0` | Serve a stale response when the backend fails. |
| `bypass_cookies` | none | A cookie whose name starts with one of these skips the cache. Without a list (and without a preset) any cookie skips it. |
| `bypass_headers` | built-in list | Request headers whose presence keeps a request out of the shared cache. By default: `X-Api-Key`, `Api-Key`, `X-Auth-Token`, `X-Access-Token`, `X-Amz-Security-Token` and `Proxy-Authorization`. A list you give replaces these. |
| `bypass_paths` | none | Path prefixes that skip the cache. |
| `bypass_query` | none | Query parameter names that make a request skip the cache. |
| `ignore_query` | none | Query parameters left out of the cache key, so tracking links such as `utm_*` share one entry. |
| `vary_device` | `false` | Separate entries for mobile and desktop browsers. |

If you cache a page that differs per visitor (a page that shows the user's name), the next visitor may get the first visitor's page. Keep the default behaviour of skipping the cache for any request with a cookie, unless you know your application does not put personal data in pages for visitors who carry cookies.

## See whether the cache worked

The response header `X-Cache` tells you what happened:

| `X-Cache` | Meaning |
|---|---|
| `MISS` | Not in the cache. The gateway asked the application and stored the answer. |
| `HIT` | Served from the cache. |
| `BYPASS` | The request is not cacheable (a cookie, `Authorization`, a bypass rule). |
| `STALE` | An old copy was served while a new one is fetched. |

Try it against the example above:

```bash
curl -si -H 'Host: blog.example.com' http://localhost/ | grep -i x-cache
curl -si -H 'Host: blog.example.com' http://localhost/ | grep -i x-cache
```

Expected output: `x-cache: MISS` the first time and `x-cache: HIT` the second time (plus an `age: 0` header, counting seconds in the cache). A request with `-H 'Cookie: a=b'` or `-H 'Authorization: Bearer x'` shows `x-cache: BYPASS`.

## Browser cache

`browser_cache` sets `Cache-Control` for static assets (CSS, scripts, fonts, images) whose response has no caching policy of its own. This is separate from the response cache: it controls what the visitor's browser keeps. The `wordpress` preset covers assets under `/wp-content` and `/wp-includes`.

## Purge: clear the cache

After you change content you may want the old copy gone. From the command line (management API):

```bash
ployrix-gateway cache purge --tenant me --host blog.example.com --url /blog/post --soft
ployrix-gateway cache purge --tenant me --all --yes
ployrix-gateway cache stats --tenant me
```

`--soft` marks the page stale instead of removing it: the next visitor still gets the old page at once while the gateway fetches a new one.

On the gateway's admin API: `POST /cache/purge` with a body such as `{"tenant": "me", "host": "blog.example.com", "urls": ["/blog/post"]}`. `soft: true` marks pages stale instead of removing them.

Your application can purge too. Any answer from the backend on a cached route may carry the header `X-Ployrix-Cache-Purge`, a comma-separated list: `*` for the whole route and host, an item starting with `/` for a URL, anything else for a tag. The gateway removes the header before it sends the response to the visitor.

Full details: [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md#cache-route-cache-policy).
