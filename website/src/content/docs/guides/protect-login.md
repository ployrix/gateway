---
title: Protect a login page
description: Stop password guessing on a login page with the login guard, and add a password prompt or an address allow list in front of an admin area.
---

In this guide you protect a login page against password guessing. A script that tries thousands of passwords is stopped after a few tries, and the address it came from is refused for a while. You also learn two simple extra layers: a password prompt in front of the admin area, and a list of addresses that may reach it.

You need a gateway with a working route to your application. The example uses a WordPress-style site, but the same settings fit any login form that sends a `POST`. Words used here: [middleware](/start/concepts/#middleware). Settings are in [Security settings](/configure/security/).

## 1. Write the configuration

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}]}],
  "routes": [
    {"id": "admin", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
     "path_prefix": "/admin",
     "middlewares": {
       "ip_allowlist": ["203.0.113.0/24"],
       "login_guard": {"paths": ["/admin/login"], "max_failures": 5, "window_seconds": 300, "ban_seconds": 900}
     },
     "action": {"type": "forward", "upstream": "app"}},
    {"id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
     "middlewares": {
       "login_guard": {"paths": ["/login"], "max_failures": 5, "window_seconds": 300, "ban_seconds": 900}
     },
     "action": {"type": "forward", "upstream": "app"}}
  ]
}
```

What this does:

- The route `admin` handles everything under `/admin`. The longest matching path wins, so it takes precedence over `site`. Only addresses in `203.0.113.0/24` get in; everyone else gets `403`. Replace it with your office or VPN range.
- On both routes, the login guard counts `POST` requests to the login path. A client address that makes more than 5 attempts within 5 minutes is refused with `429 Too Many Requests` for 15 minutes.
- Everything else on `site` is untouched.

For a WordPress site use the preset instead of a path: `"login_guard": {"preset": "wordpress"}`. It counts `/wp-login.php` and keeps a refused client away from `/xmlrpc.php`.

Choose `max_failures` carefully. Every `POST` to the path counts, successful or not, because the gateway cannot see what your application decided. Five is enough for people who mistype, and far too few for a script.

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

## 3. See it work

Send six wrong logins:

```bash
for i in $(seq 1 7); do curl -s -o /dev/null -w '%{http_code} ' -X POST -d 'u=a&p=b' -H 'Host: example.com' http://localhost/login; done; echo
```

Expected output (your application's answer first, then the ban):

```text
200 200 200 200 200 429 429
```

The statuses before the ban are what your application answers (here `200`; yours may be `302` or `401`). The attempt that reaches the limit still goes through, and the next ones are refused. The refused response carries `Retry-After`, the seconds that are left.

## Optional: a password prompt in front of an admin area

Add `basic_auth` to the `admin` route's middlewares. The hash is a bcrypt hash. Make one with `htpasswd -nbB admin 'your password' | cut -d: -f2`:

```json
"basic_auth": [{"username": "admin", "hash": "$2y$10$bYNACGKBox7nLfo5PzzQ..b4m0xkpPgcLSVY4No4Kj/897JcORwd."}]
```

Use basic auth over HTTPS only. A wrong password counts as a failed attempt for the login guard on the same route.

## Optional: single sign-on with Authelia or Authentik

With `forward_auth` the gateway asks a sign-in service about every request. The service is an upstream like any other, and its login page has a route of its own **without** `forward_auth`:

```json
"upstreams": [
  {"id": "app", "tenant": "main", "targets": [{"address": "10.0.0.5:8080"}]},
  {"id": "authelia", "tenant": "main", "targets": [{"address": "10.0.0.6:9091"}]}
],
"routes": [
  {"id": "login", "tenant": "main", "listeners": ["websecure"], "hosts": ["auth.example.com"],
   "action": {"type": "forward", "upstream": "authelia"}},
  {"id": "app", "tenant": "main", "listeners": ["websecure"], "hosts": ["app.example.com"],
   "middlewares": {"forward_auth": {
     "upstream": "authelia", "path": "/api/authz/forward-auth",
     "response_headers": ["Remote-User", "Remote-Groups", "Remote-Name", "Remote-Email"]}},
   "action": {"type": "forward", "upstream": "app"}}
]
```

A visitor who is not signed in is sent to `auth.example.com` and comes back afterwards. The application receives the listed headers, for example `Remote-User`. What a visitor sends under those names is always removed.

For **Authentik**, create a proxy provider in the mode "Forward auth (single application)" and:

- set `path` to `/outpost.goauthentik.io/auth/traefik` and list headers such as `X-authentik-username` and `X-authentik-groups`,
- add a second route on the protected host with `"path_prefix": "/outpost.goauthentik.io"`, to the Authentik upstream and without `forward_auth`. The sign-in returns there.

Keep the service on the same host or a private network, or give its upstream an [`https://` address](/configure/upstreams/#https-to-the-application). If the service is down, visitors get `503`, never the application.

## Make sure the gateway sees real addresses

If a load balancer or CDN is in front of the gateway, every client looks the same and one attacker bans everybody. Set `trusted_proxies` on the listener. See [Security settings](/configure/security/#trusted-proxies).

## If it does not work

| Symptom | Likely cause |
|---|---|
| Nobody is ever refused | The path in `paths` is not the path the form posts to. Check it in the browser's network tab. The comparison is on the decoded path. |
| Real users get `429` | `max_failures` is too small, or all users share one address (a proxy). |
| `503` on a route with `forward_auth` | The sign-in service cannot be reached. The gateway's log names the address it tried. |
| `403` for everyone on `/admin` | The `ip_allowlist` does not contain your address. Check what the gateway sees: `curl -s https://ifconfig.me`. |

## Next

- [Turn on the WAF](/guides/waf/)
- [Rate-limit a route](/guides/rate-limit/)
