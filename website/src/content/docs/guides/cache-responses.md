---
title: Cache responses
description: Let the gateway keep copies of pages so that repeated requests are answered without asking your application, and learn how to see and clear the cache.
---

In this guide you turn on the response cache for one site. The first visitor of a page gets it from your application. The gateway keeps a copy for five minutes, and the next visitors get the copy at once, without any work for your application.

You need a gateway with a working route to an application whose public pages are the same for everybody (a blog, a documentation site, product pages). Do not cache pages that show personal data. Read [Caching](/configure/caching/) for the full list of options.

## 1. Write the configuration

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}]}],
  "cache": {"memory_bytes": 134217728, "max_object_bytes": 4194304},
  "routes": [{
    "id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
    "middlewares": {
      "compress": true,
      "cache": {"default_ttl_seconds": 300, "stale_if_error_seconds": 3600}
    },
    "action": {"type": "forward", "upstream": "app"}
  }]
}
```

What this does:

- The top-level `cache` section gives the cache 128 MiB of memory. Without it, a route cannot use the cache.
- The route's `cache` middleware turns the cache on for this route. A response that does not say how long it stays fresh is kept for 300 seconds (5 minutes). If your application sends its own `Cache-Control: max-age=...`, that time is used instead.
- If the application stops working, the gateway may still serve a stored page for up to one hour (`stale_if_error_seconds`).
- `compress` makes responses smaller for visitors.

For WordPress add `"preset": "wordpress"` to the `cache` object. It leaves out logged-in users, the admin area and the login page.

## 2. Check and apply

```bash
ployrix-gateway --check-config gateway.json
sudo systemctl reload ployrix-gateway
```

This is for a gateway that reads a file (headless mode, or one you started with `--config`). In panel and terminal mode there is no such file, and `config apply` replaces the whole configuration, your other sites included. Start from the current configuration, add the parts of this guide to it, then check and apply. On the server itself use `sudo`; from another computer the command needs an API token ([Use the CLI with an API token](/guides/cli-token/)):

```bash
ployrix-gateway config export --output running.json
# edit running.json and add the parts shown above
ployrix-gateway config validate running.json
ployrix-gateway config apply running.json --note "cache"
```

`ployrix-gateway config history` lists the earlier versions, and `ployrix-gateway config rollback <version> --yes` brings one back.

## 3. See it work

```bash
curl -si -H 'Host: example.com' http://localhost/ | grep -i 'x-cache'
curl -si -H 'Host: example.com' http://localhost/ | grep -i 'x-cache'
```

Expected output:

```text
x-cache: MISS
x-cache: HIT
```

The first request was not in the cache (`MISS`), so the gateway asked your application and stored the answer. The second was served from the cache (`HIT`). A request with a `Cookie` or `Authorization` header shows `x-cache: BYPASS`: such requests are never answered from the shared cache.

If you only ever see `MISS`, the answer is not stored. Common reasons: the application sends `Cache-Control: private`, `no-store` or `no-cache`, or sets a cookie (`Set-Cookie`), or the response has no freshness and `default_ttl_seconds` is `0`.

## 4. Clear the cache

After you change a page, clear its copy. In panel or terminal mode:

```bash
ployrix-gateway cache purge --tenant me --host example.com --url /blog/post --soft
ployrix-gateway cache purge --tenant me --all --yes
ployrix-gateway cache stats --tenant me
```

- `--soft` marks the page stale: the next visitor still gets the old page at once, and the gateway fetches a fresh one in the background.
- `--all --yes` removes every copy of the tenant.
- `cache stats` shows how many requests were hits.

Your application can also ask for a purge by itself, with the header `X-Ployrix-Cache-Purge` on any answer. The gateway removes the header before the visitor sees it. See [Caching](/configure/caching/).

## If it does not work

| Symptom | Likely cause |
|---|---|
| The route is refused: `cache` needs the top-level `cache`. | Add the `cache` section. |
| Visitors see an old page after a change. | The copy is still fresh. Purge it, or lower `default_ttl_seconds`. |
| A logged-in visitor sees someone else's page. | The page is cached while it contains personal data. Use `bypass_cookies` for your session cookie, or do not cache that route. |

## Next

- [Serve static files](/guides/static-files/)
- [Caching](/configure/caching/)
