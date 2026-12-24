---
title: Redirect www and HTTP
description: Send visitors from http to https, and from www.example.com to example.com (or the other way round), so each page has one address.
---

In this guide you set up two redirects. First, every visitor who types `http://` is sent to `https://`. Second, every visitor of `www.example.com` is sent to `example.com`, with the path and query kept. A page that has one address is better for search engines and for browsers that remember your site.

You need a gateway that serves a site over HTTPS ([Put a site behind HTTPS](/guides/https-lets-encrypt/)). A redirect is an answer such as `308 Permanent Redirect` with a `Location` header. The browser then asks for the new address.

## The two kinds of redirect

| You want | Use | Result |
|---|---|---|
| `http://...` to `https://...` on the same host | The action `redirect_https` | `308` by default. You may set `status` to `301`, `302`, `307` or `308`. |
| Another host, or another origin | The `redirect` middleware | `to` names the new origin. The query is kept, and the path unless `path` changes it. |
| One path to one fixed address elsewhere (a download, a moved page) | The action `redirect` | `to` is the full address. `302` by default; only the query is added, with `keep_query`. See [Routing](/configure/routing/#redirect-and-fixed-answers). |

Differences between the status codes: `301` and `308` are permanent, so browsers and search engines remember them. `302` and `307` are temporary. `307` and `308` keep the request method (a `POST` stays a `POST`), `301` and `302` may turn a `POST` into a `GET` in some browsers. When in doubt, use the default `308`.

## 1. Write the configuration

A complete `gateway.json` with both redirects (certificate files instead of ACME, so you can try it with any certificate; with ACME, replace the `certificates` list by the `acme` section from the HTTPS guide):

```json
{
  "version": 1,
  "listeners": [
    {"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
    {"name": "websecure", "address": "0.0.0.0:443", "protocol": "https"}
  ],
  "certificates": [{
    "name": "site",
    "hosts": ["example.com", "www.example.com"],
    "cert_path": "/etc/ployrix-gateway/tls/site.pem",
    "key_path": "/etc/ployrix-gateway/tls/site.key"
  }],
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}]}],
  "routes": [
    {"id": "http-to-https", "tenant": "me", "listeners": ["web"],
     "hosts": ["example.com", "www.example.com"], "action": {"type": "redirect_https"}},
    {"id": "www-to-apex", "tenant": "me", "listeners": ["websecure"],
     "hosts": ["www.example.com"],
     "middlewares": {"redirect": {"to": "https://example.com", "permanent": true}},
     "action": {"type": "forward", "upstream": "app"}},
    {"id": "site", "tenant": "me", "listeners": ["websecure"],
     "hosts": ["example.com"],
     "action": {"type": "forward", "upstream": "app"}}
  ]
}
```

What this does:

- `http-to-https`: every plain-HTTP request for either name is answered with `308` and the same address over HTTPS.
- `www-to-apex`: on HTTPS, a request for `www.example.com` is answered with a permanent redirect (`301`) to `https://example.com`. The `redirect` middleware answers before the request would go to the application, so the `forward` action here is only a required placeholder.
- `site`: HTTPS requests for `example.com` reach your application.

A `redirect` middleware needs an `https://` or `http://` origin in `to`, with no path (`https://example.com`, not `https://example.com/home`). `permanent: true` means `301`. You can also set `status` yourself (`301`, `302`, `307`, `308`). Setting both so that they contradict each other is refused.

`{host}` stands for the host the visitor asked for, and `path` changes the path as a rewrite does. This sends `/old/...` to `/new/...` on the same host, for a route with `"path_prefix": "/old"`:

```json
{"redirect": {"to": "https://{host}", "status": 308, "path": {"type": "replace_prefix", "with": "/new"}}}
```

The certificate files must be readable by the account that runs the gateway, which is `ployrix-gateway` with the installer. A key that belongs to another account is refused with "Permission denied". Give it to the gateway and keep it private:

```bash
sudo chown ployrix-gateway: /etc/ployrix-gateway/tls/site.key
sudo chmod 0600 /etc/ployrix-gateway/tls/site.key
```

## 2. Check and apply

```bash
ployrix-gateway --check-config gateway.json
sudo systemctl reload ployrix-gateway
```

Expected output of the check:

```text
gateway.json: ok (2 listeners, 3 routes, 1 upstreams, 1 certificates)
```

This is for a gateway that reads a file (headless mode, or one you started with `--config`). In panel and terminal mode there is no such file, and `config apply` replaces the whole configuration, the panel's own routes included. Start from the current configuration, add the parts of this guide to it, then check and apply. In terminal mode use `sudo`; in panel mode the command needs an API token ([Use the CLI with an API token](/guides/cli-token/)):

```bash
ployrix-gateway config export --output gateway.json
# edit gateway.json and add the parts shown above
ployrix-gateway config validate gateway.json
ployrix-gateway config apply gateway.json --note "redirects"
```

## 3. Test

```bash
curl -i 'http://www.example.com/a/b?x=1'
```

Expected output (first lines):

```text
HTTP/1.1 308 Permanent Redirect
location: https://www.example.com/a/b?x=1
```

Then follow it:

```bash
curl -i 'https://www.example.com/a/b?x=1'
```

Expected output (first lines):

```text
HTTP/2 301
location: https://example.com/a/b?x=1
```

A visitor who types `http://www.example.com` goes through two redirects: to HTTPS, then to the bare name. That is fine. To make it one, add a route on the `web` listener for `www.example.com` with the same `redirect` middleware and `https://example.com`, and remove `www.example.com` from `http-to-https`.

## The other way round: apex to www

Swap the names: the redirect route takes `hosts: ["example.com"]` with `"to": "https://www.example.com"`, and `site` takes `www.example.com`.

## With the command line

In panel or terminal mode one command makes the whole set, with the HTTPS redirect and the canonical name, and lets you preview it first:

```bash
ployrix-gateway domain add example.com --upstream app --dry-run
ployrix-gateway domain add example.com --upstream app
```

A gateway that the installer set up in panel mode without a panel host name has only a plain HTTP listener and no ACME settings, so `domain add` stops first with `the configuration has no HTTPS listener; add one (port 443) first`, then with `certificates are not set up: configure ACME (Certificates) first, then add the domain`. Both are prerequisites, and you do them once:

1. An `https` listener on port 443.
2. An `acme` section: the authority's `directory_url`, `agree_to_terms`, a `contact` address and a `storage_dir` (see [TLS and ACME](/configure/tls-acme/#automatic-certificates-http-01)). A document with an `https` listener is valid only with at least one certificate, so the `acme` section needs one `certificates` entry for a name this server will serve. Make it the entry for the domain you add next, for example `{"name": "example", "hosts": ["example.com", "www.example.com"]}`: `domain add example.com` then uses that entry and adds a name it lacks, so no name is listed twice. If the names are split over two entries, `domain add` stops and names them; merge them into one entry first.

In the panel use Configuration, Listeners and Certificates. There is no command that adds a listener, so on the command line edit the document:

```bash
ployrix-gateway config export --output gateway.json
# add {"name": "websecure", "address": "0.0.0.0:443", "protocol": "https"} to "listeners"
# add the "acme" section, with one certificate entry for your first domain
ployrix-gateway config apply gateway.json --note "HTTPS listener and ACME"
```

With an API token, both steps need more than `config_write`. The `acme` section sets a host path (`storage_dir`) and an outbound endpoint (`directory_url`), and `--target 127.0.0.1:8080` sends traffic to this machine. Only an owner may do either, and an owner's API token counts as the owner only when it also has the `settings` scope; HTTPS needs the `certificates` scope as well. Signed in to the panel as an owner, no token scope is involved. A token without these scopes is refused (exit code 6) with these messages:

- Without `certificates`: `domain add` (HTTPS is the default) stops with `this needs the Certificates permission`, and `config apply` of a document that adds or changes the `acme` section stops with ``changing `acme` needs the Certificates permission``.
- Without `settings`: the owner message. The `acme` section gives `/acme/directory_url: only an owner may set host paths, sockets and outbound endpoints (site roots under /var/www, /srv or the panel's sites folder excepted)`, and `--target 127.0.0.1:8080` gives `target 127.0.0.1:8080: only an owner may send traffic to this machine, link-local or cloud metadata addresses (...)`. For an owner's token the message ends with ``This API token belongs to an owner but lacks the `settings` scope: an owner's token acts as the owner only with `settings`; use one that has it, or sign in``; for the token of an account that is not an owner it ends with ``That needs an owner account: signed in, or an owner's API token with the `settings` scope``.

If you give the installer a panel host name, it adds both for you (the 443 listener and the ACME settings). Without one it adds neither. Port 443 and port 80 must be free and reachable from the internet.

By default the canonical name is `www`. `--canonical apex` redirects `www` to the bare name, `--canonical none` leaves both, and `--status 301|302|307|308` chooses the HTTP to HTTPS status. Running the same command again changes nothing: it prints `nothing to change` and records no new version. `--dry-run` runs the same checks as the real run (validation and permissions included) and records nothing, so a dry run that passes is one the real run passes.

## If it does not work

| Symptom | Likely cause |
|---|---|
| The browser says "too many redirects". | Two redirects point at each other, or your application also redirects. Choose one owner for the canonical address, and check `curl -i` step by step. |
| The redirect goes to the wrong host. | `to` is misspelled. It is an origin with no path. |
| `permanent` and `status` contradict | You set `permanent: true` with `status` `302` or `307`. Remove one. |

## Next

- [Routing](/configure/routing/)
- [Security settings](/configure/security/): HSTS tells browsers to use HTTPS only.
