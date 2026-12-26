---
title: Security settings
description: Security headers, login guard, trusted proxies, trust_all_peers, basic auth, country filter and the WAF hop, with defaults and what goes wrong when they are set badly.
---

This page lists the settings that protect your sites: headers that make browsers safer, protection against password guessing, how the gateway learns a client's real address, a password prompt for a page, and a filter by country. Each one is a middleware or a listener setting that you switch on for the routes that need it.

Read it when you put a site on the internet or when you place the gateway behind another proxy or a CDN. At the end you will know which setting answers which risk, and which mistakes weaken it. Words used here are explained in [Concepts](/start/concepts/).

## A complete example

```json
{
  "version": 1,
  "listeners": [
    {"name": "web", "address": "0.0.0.0:80", "protocol": "http",
     "trusted_proxies": ["10.0.0.0/8"]}
  ],
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}]}],
  "security_headers": {"profile": "standard"},
  "routes": [{
    "id": "admin", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
    "path_prefix": "/admin",
    "middlewares": {
      "ip_allowlist": ["203.0.113.0/24"],
      "basic_auth": [{"username": "admin", "hash": "$2y$10$bYNACGKBox7nLfo5PzzQ..b4m0xkpPgcLSVY4No4Kj/897JcORwd."}],
      "login_guard": {"paths": ["/admin/login"], "max_failures": 10, "window_seconds": 300, "ban_seconds": 900}
    },
    "action": {"type": "forward", "upstream": "app"}
  }]
}
```

What this does:

- The gateway believes the client addresses forwarded by the load balancer at `10.0.0.0/8`, and only by it.
- Every response without its own security headers gets the `standard` set.
- The path `/admin` is open only to `203.0.113.0/24`, asks for a user name and a password (the hash in the example is for the throwaway password `correct horse battery`: never reuse it), and bans a client for 15 minutes after 10 failed logins in 5 minutes.

## Security headers

Security headers tell browsers to behave more safely. Set a profile on one route, or once for the whole document:

```json
"security_headers": {"profile": "standard"}
```

| Profile | Headers |
|---|---|
| `disabled` | none. A route can use it to opt out of the document's profile. |
| `standard` | `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `X-Frame-Options: SAMEORIGIN`, and on HTTPS `Strict-Transport-Security: max-age=31536000` |
| `strict` | `standard`, with HSTS for two years including subdomains, and `Permissions-Policy: browsing-topics=()` |
| `custom` | `standard`, changed by fields such as `frame_options` and `content_security_policy` |

A header the response already has is never replaced. HSTS is sent only on HTTPS. A route's own setting wins over the document's.

HSTS tells a browser to use only HTTPS for your site for the given time, and browsers remember it even if you later remove the header. Before you use `strict`, make sure every subdomain serves HTTPS. `X-Frame-Options: SAMEORIGIN` stops other sites from showing your page in a frame. If you need to be embedded, use `custom`.

## Login guard

Brute-force protection for login pages. Each `POST` to a counted path is an attempt. A wrong basic-auth or LDAP password counts too. A right one clears the wrong ones for that user name. Routes with `ldap` always have this guard, and routes of the same directory share one count.

```json
"middlewares": {"login_guard": {"paths": ["/login"], "max_failures": 10, "window_seconds": 300, "ban_seconds": 900}}
```

| Field | Default | Meaning |
|---|---|---|
| `paths` | none | The login paths, such as `/login`. Not needed with `basic_auth` or `ldap`. |
| `max_failures` | `10` | Attempts allowed within the window. |
| `window_seconds` | `300` | The length of the window. |
| `ban_seconds` | `900` | How long a client is refused after it hit the limit. |
| `preset` | none | `wordpress` counts `/wp-login.php` and keeps a refused client from `/xmlrpc.php`. |

A refused client gets `429`. The guard counts every `POST` to the path, not only failed ones, because the gateway cannot see inside your application. Passwords are counted before they are checked, so sending many guesses at once does not help. Set `max_failures` high enough for a normal user who mistypes a few times. See [Protect a login page](/guides/protect-login/).

## Trusted proxies

If a load balancer or CDN sits in front of the gateway, the gateway sees the balancer's address as the client. To believe the client address the balancer forwards, list the balancer in the listener's `trusted_proxies`:

```json
{"name": "web", "address": "0.0.0.0:80", "protocol": "http", "trusted_proxies": ["10.0.0.0/8"]}
```

- The gateway believes `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host` and a PROXY protocol header only from these peers. From everyone else they are replaced with what the connection shows.
- Empty list: nobody is trusted. Use this when clients connect directly.
- Add `"proxy_protocol": true` if the balancer sends PROXY protocol v1 or v2. It needs a non-empty `trusted_proxies`.
- The proxy in front must overwrite `X-Forwarded-*`, not pass a client's values on.

If you list too much, any visitor could write their own address into `X-Forwarded-For` and walk around allow lists and rate limits.

### `trust_all_peers`

A range that covers every address or most of them (`0.0.0.0/0`, `::/0`, an IPv4 prefix shorter than `/8`) is refused, because then any client could choose its own address for allow lists, rate limits and logs. If the listener can be reached only by your proxy (a private interface or a firewall rule), you may say so:

```json
{"name": "web", "address": "10.0.0.2:80", "protocol": "http",
 "trusted_proxies": ["0.0.0.0/0"], "trust_all_peers": true}
```

Otherwise list the proxy's own addresses. The message you get when you forget is `trusts every peer or most of them`.

## Basic auth

A password prompt in the browser for a route.

```json
"middlewares": {"basic_auth": [{"username": "admin", "hash": "$2y$10$..."}]}
```

`hash` is a bcrypt hash (exactly 60 characters, starting with `$2a$`, `$2b$` or `$2y$`). At most 64 users. Create a hash with a tool you trust. With Apache's `htpasswd`:

```bash
htpasswd -nbB admin 'your password' | cut -d: -f2
```

The output is the hash only. Use basic auth only over HTTPS: the browser sends the password with every request.

## Forward auth: a sign-in service in front of a route

`middlewares.forward_auth` asks Authelia, Authentik or a similar service about every request. Only its yes lets the request on. If the service is down, the route is closed, not open. Step by step: [Protect a login page](/guides/protect-login/#optional-single-sign-on-with-authelia-or-authentik). All fields: [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md#forward_auth).

## Client certificates (mutual TLS)

With `client_certificate` only devices that hold a certificate of your own authority reach a route. Everyone else gets `403`.

```json
"middlewares": {
  "client_certificate": {
    "ca": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
    "allow": ["warehouse-7", "warehouse-8"],
    "name_header": "X-Client-Name"
  }
}
```

- `ca` is the certificate of the authority that signed your clients' certificates. It is not secret. Never paste a private key.
- `allow` is optional. Without it every certificate of that authority is let in.
- `name_header` tells your application who is calling. A visitor cannot fake it: the gateway removes their copy first.
- The route needs an `https` listener without `http3`.
- A certificate was lost or stolen? Put its fingerprint into `deny`; it is refused at once. If your authority issues revocation lists, paste them into `crl`. The gateway does not fetch them, so replace them when a new one comes out.

Try it:

```bash
curl --cert client.crt --key client.key https://devices.example.com/
```

All fields: [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md#client_certificate).

## CORS: let another website read a route

A browser does not let a script on `https://app.example.com` read answers from `https://api.example.com` unless the API allows it. `cors` gives that permission:

```json
"middlewares": {
  "cors": {
    "allow_origins": ["https://app.example.com"],
    "allow_methods": ["GET", "POST", "PUT", "DELETE"],
    "allow_headers": ["Content-Type", "Authorization"],
    "allow_credentials": true
  }
}
```

- `https://*.example.com` allows every subdomain. `*` alone allows any website, but not together with `allow_credentials` (cookies).
- The gateway answers the browser's preflight request (`OPTIONS`) itself, so it works on routes with authentication too.
- The application's own CORS headers are replaced. Set the policy in one place.
- CORS is no protection. It tells browsers who may read; requests from other websites still reach your application.

All fields: [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md#cors).

## Country filter

`middlewares.countries` allows or blocks by country. It needs the top-level `geoip` section with a MaxMind DB country database. Blocked clients get `403`. Details: [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md#countries).

## Network filter

`middlewares.asn` does the same for network operators: a provider or a hosting company, named by its AS number. It needs `geoip.asn_database`.

```json
"middlewares": {"asn": {"deny": [64496]}}
```

With `allow` instead of `deny`, only those networks get in. You find a network's number on [bgp.tools](https://bgp.tools) or with `whois <address>`. A hosting company's network also holds other people's servers, such as monitoring services and webhooks that call your site.

## Block visitors everywhere

The top-level `blocklist` refuses clients on every route, before anything else is done for them. HTTP clients get `403`; on TCP routes the connection is closed, on UDP routes the datagram is dropped.

```json
"blocklist": {
  "sources": ["spamhaus-drop"],
  "addresses": ["203.0.113.0/24"],
  "asns": [64496],
  "except": ["203.0.113.7"]
}
```

| Field | What it does |
|---|---|
| `sources` | Lists the gateway keeps fresh. `spamhaus-drop` is Spamhaus's list of networks run by criminals, free of charge. You can also name an `https://` address (fetched once a day) or a file (read again when it changes) with one address or range a line. |
| `addresses` | Your own addresses and ranges. |
| `asns` | Network operators. Needs `geoip.asn_database`. |
| `except` | Never refused, whatever the lists say. |

In the panel: Settings, Blocked visitors. It also shows how many entries each list has and when it was updated. The Spamhaus list is off until you turn it on, because the gateway then downloads it from spamhaus.org every day. Nothing about your visitors is sent.

If a download fails, the last good list stays in use. A downloaded list never blocks private addresses. All rules: [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md#11a-2-blocklist).

## Web application firewall

The gateway does no request inspection itself. A route with a `waf` policy goes through an OWASP Core Rule Set engine (Coraza) that runs as its own container beside the gateway. Routes without a policy are untouched. Start with `"waf": {"mode": "detect"}`, and use `"block"` when the events show no false positives. Step by step: [Turn on the WAF](/guides/waf/).

## The order of middlewares

Middlewares run in a fixed order. Only the access checks can be reordered. See [How a request travels](/start/request-flow/) and [MIDDLEWARE_ORDER.md](https://github.com/ployrix/gateway/blob/main/docs/admin/MIDDLEWARE_ORDER.md).
