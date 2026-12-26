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

With an expression, only the paths it is found in are redirected. This sends `/blog/7/title` to `/posts/7/title` and leaves every other path to the application:

```json
{"redirect": {"to": "https://{host}", "status": 308,
              "path": {"type": "replace_regex", "regex": "^/blog/([0-9]+)/", "with": "/posts/$1/"}}}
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

This is for a gateway that reads a file (headless mode, or one you started with `--config`). In panel and terminal mode there is no such file, and `config apply` replaces the whole configuration, the panel's own routes included. Start from the current configuration, add the parts of this guide to it, then check and apply. On the server itself use `sudo`; from another computer the command needs an API token ([Use the CLI with an API token](/guides/cli-token/)):

```bash
ployrix-gateway config export --output running.json
# edit running.json and add the parts shown above
ployrix-gateway config validate running.json
ployrix-gateway config apply running.json --note "redirects"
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

## With the panel or the command line

In the panel one form makes the whole set: **Routes**, then **Add a domain**. Enter the domain and where the application runs (or the website it only redirects to), and choose **Preview**. It lists what will happen; nothing changes before **Apply**. After that the form follows the certificate until it is there.

The same from a shell:

```bash
ployrix-gateway domain add example.com --target 10.0.0.5:8080 --agree-tos --dry-run
ployrix-gateway domain add example.com --target 10.0.0.5:8080 --agree-tos
```

What this does:

- `https://example.com` goes to the application. `www.example.com` and plain HTTP lead there with one redirect (308).
- The first domain also brings what HTTPS needs: a listener on port 443 beside the one on port 80, and automatic certificates from Let's Encrypt. `--agree-tos` accepts its [terms of service](https://letsencrypt.org/repository/); later domains do not need it. Add `--staging` for test certificates, which browsers do not trust ([and how to get real ones afterwards](/configure/tls-acme/#try-without-risk-the-staging-authority)).
- A name below a domain, such as `app.example.com`, gets no `www.` name. Neither does a domain whose `www.` name has no address in DNS, because nobody can visit it and its own certificate would only wait.

A target is `10.0.0.5:8080`, `app:3000`, `https://host:port`, or only a port (`3000`) for a program on the gateway's own machine. Several addresses, separated by commas, share the traffic. A folder (`/srv/www`) serves the files in it. `--upstream app` takes an upstream you already have.

To send a whole domain to another website, give its address instead of a target (in the panel: **Leads to**, **Another website**). The domain still gets its certificate, so `https://` links to it work too:

```bash
ployrix-gateway domain add old-example.com --redirect-to example.com
```

Each page leads to the same page there: `https://old-example.com/blog?page=2` goes to `https://example.com/blog?page=2`. To lead all of them to one page, give the address of that page (`https://example.com/moved`), or add `--keep none` for the first page of the site. A redirect that would lead its visitors round in circles is refused; if only some of them would go round, or if it depends on where the other name leads, the plan says so. If the `www.` name of the domain is at another server and the domain is to lead there, add `--canonical none`.

The names have to lead to this server, and ports 80 and 443 have to be open to the internet. When a name has no address in DNS yet, the preview says so. If a certificate for a name is already there, from a file, from Let's Encrypt or as a wildcard, it is used; each other name gets one of its own. If your plain HTTP listener is not on port 80, add an `https` listener yourself.

With an API token this needs more than `config_write`. Automatic certificates set a host path (`storage_dir`) and an outbound endpoint (`directory_url`), and a target of only a port sends traffic to this machine. Only an owner may do either, and an owner's API token counts as the owner only when it also has the `settings` scope; HTTPS needs the `certificates` scope as well. Signed in to the panel as an owner, no token scope is involved. A token without these scopes is refused (exit code 6) with these messages:

- Without `certificates`: `this needs the Certificates permission`.
- Without `settings`: the owner message. Automatic certificates give `/acme/directory_url: only an owner may set host paths, sockets and outbound endpoints (site roots under /var/www, /srv or the panel's sites folder excepted)`, and `--target 127.0.0.1:8080` gives `target 127.0.0.1:8080: only an owner may send traffic to this machine, link-local or cloud metadata addresses (...)`. For an owner's token the message ends with ``This API token belongs to an owner but lacks the `settings` scope: an owner's token acts as the owner only with `settings`; use one that has it, or sign in``; for the token of an account that is not an owner it ends with ``That needs an owner account: signed in, or an owner's API token with the `settings` scope``.

`--canonical www` or `--canonical apex` chooses the name that serves, whichever one you typed. `--canonical none` sets up only the typed name. Without the option, a domain that is there already keeps its main name. `--status 301|302|307|308` chooses the status of the redirects. Running the same command again changes nothing: it prints `nothing to change` and records no new version. Running it with another target changes where the domain leads and nothing else: a password, an address list or a cache you set on its routes since stays, and so do routes you made for some of its paths. An upstream the command had made and nobody uses any more is removed. `--dry-run` runs the same checks as the real run (validation and permissions included) and records nothing, so a dry run that passes is one the real run passes.

## If it does not work

| Symptom | Likely cause |
|---|---|
| The browser says "too many redirects". | Two redirects point at each other, or your application also redirects. Choose one owner for the canonical address, and check `curl -i` step by step. |
| The redirect goes to the wrong host. | `to` is misspelled. It is an origin with no path. |
| `permanent` and `status` contradict | You set `permanent: true` with `status` `302` or `307`. Remove one. |

## Next

- [Routing](/configure/routing/)
- [Security settings](/configure/security/): HSTS tells browsers to use HTTPS only.
