---
title: Rate-limit a route
description: Limit how many requests one client may send to a route per second, and see what a blocked client gets.
---

In this guide you limit an API route so that one client can send at most 5 requests per second on average, with short bursts of up to 10. A client that sends more is refused with `429 Too Many Requests` until its allowance fills up again.

You need a gateway with a working route. Use a rate limit for APIs, search pages, sign-up forms and anything a script could hit very fast. It does not replace a firewall against large attacks: it protects your application from one noisy client.

## How it works

The gateway keeps a "bucket" for each client address. The bucket holds up to `burst` tokens and gets `average` new tokens every `period_seconds`. Every request takes one token. With no token left, the gateway answers `429` and the request never reaches your application. IPv6 clients are counted by their /64 network.

## 1. Write the configuration

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}]}],
  "routes": [{
    "id": "api", "tenant": "me", "listeners": ["web"], "hosts": ["api.example.com"],
    "middlewares": {"rate_limit": {"average": 5, "burst": 10}},
    "action": {"type": "forward", "upstream": "app"}
  }]
}
```

What this does: each client address may send up to 10 requests at once (the burst), and then 5 per second. Only the route `api` is limited. Other routes are not touched.

| Field | Default | Meaning |
|---|---|---|
| `average` | required | Tokens added per period. 1 to 1,000,000. |
| `burst` | required | The size of the bucket. 1 to 1,000,000. |
| `period_seconds` | `1` | The period. 1 to 3,600. For "100 per minute" use `average: 100` with `period_seconds: 60`. |

## 2. Check and apply

```bash
ployrix-gateway --check-config gateway.json
sudo systemctl reload ployrix-gateway
```

This is for a gateway that reads a file (headless mode, or one you started with `--config`). In panel and terminal mode there is no such file, and `config apply` replaces the whole configuration, the panel's own routes included. Start from the current configuration, add the parts of this guide to it, then check and apply. On the server itself use `sudo`; from another computer the command needs an API token ([Use the CLI with an API token](/guides/cli-token/)):

```bash
ployrix-gateway config export --output running.json
# edit running.json and add the parts shown above
ployrix-gateway config validate running.json
ployrix-gateway config apply running.json --note "what you changed"
```

## 3. Try it

Send 15 quick requests and print the status codes:

```bash
for i in $(seq 1 15); do curl -s -o /dev/null -w '%{http_code} ' -H 'Host: api.example.com' http://localhost/; done; echo
```

Expected output:

```text
200 200 200 200 200 200 200 200 200 200 429 429 429 429 429
```

The first 10 pass (the burst), then the bucket is empty. Wait a second and try again: some requests pass again. A blocked request gets the answer `429 Too Many Requests` with a short text page.

## Important: the client address

The limit counts the address the gateway sees. Two cases need care:

- **Behind a load balancer or CDN**, every request comes from the balancer's address, so all visitors share one bucket and are blocked together. List the balancer in the listener's `trusted_proxies`, so the gateway uses the address the balancer forwards. See [Security settings](/configure/security/#trusted-proxies).
- **Visitors behind one address** (an office, a mobile network) share a bucket. Choose a burst that fits them.

## Other keys

By default the bucket belongs to the client address (`"key": "ip"`). On a route with API authentication you can count per consumer (`consumer`), per API key (`api_key`) or per token subject (`subject`). Those limits also send `Retry-After`, `RateLimit-Policy` and `RateLimit` headers. See [API and AI gateway](/configure/api-ai/).

## Limits for the whole gateway

A rate limit is per route. To bound connections, request sizes and overload for the whole gateway, see [Rate limits and connection limits](/configure/limits/).

## If it does not work

| Symptom | Likely cause |
|---|---|
| Nothing is ever blocked. | The route is not the one that matches. Run `ployrix-gateway route explain api.example.com /` and look at the middlewares. |
| Everyone is blocked at the same time. | The gateway sees one address for all visitors (a proxy in front). Set `trusted_proxies`. |
| The limit does not reset after you change it. | A changed `rate_limit` or a new route starts with empty buckets. An unchanged limit keeps its state across applies. |

## Next

- [Protect a login page](/guides/protect-login/)
- [Rate limits and connection limits](/configure/limits/)
