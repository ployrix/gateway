---
title: Routing
description: Match hosts and paths, rewrite paths, redirect and answer directly. How the gateway reads request paths.
---

A route tells the gateway what to do with a request: which hosts and paths it covers, and what happens to them. This page covers how the gateway finds the right route, how you can change the path on the way to the backend, and how it reads paths.

You need the idea of a [route and a listener](/start/concepts/#host-path-and-route). At the end you will be able to put several sites and several paths on one gateway and predict which route a request takes.

## A complete example

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [
    {"id": "site", "tenant": "me", "targets": [{"address": "127.0.0.1:3000"}]},
    {"id": "api", "tenant": "me", "targets": [{"address": "127.0.0.1:4000"}]}
  ],
  "routes": [
    {"id": "site", "tenant": "me", "listeners": ["web"],
     "hosts": ["example.com", "www.example.com"],
     "action": {"type": "forward", "upstream": "site"}},
    {"id": "api", "tenant": "me", "listeners": ["web"],
     "hosts": ["example.com"], "path_prefix": "/api",
     "action": {"type": "forward", "upstream": "api",
                "rewrite": {"type": "replace_prefix", "with": "/v1"}}},
    {"id": "maintenance", "tenant": "me", "listeners": ["web"],
     "hosts": ["*"], "action": {"type": "respond", "status": 503}}
  ]
}
```

What this does:

- A request for `example.com/` or `www.example.com/anything` goes to the application on port 3000.
- A request for `example.com/api/users` matches two routes (`site` and `api`). The `api` route has a longer path, so it wins. The request reaches port 4000 as `/v1/users`.
- A request for any other host name (`other.test`) is answered with `503` by the catch-all route `maintenance`.

## Hosts

`hosts` takes 1 to 256 entries. Each is one of:

| Entry | Matches | Does not match |
|---|---|---|
| `example.com` | exactly `example.com` | `www.example.com` |
| `*.example.com` | `a.example.com` | `example.com`, `a.b.example.com` |
| `*` alone | every host that no other route takes (a catch-all) | |

An exact name beats a wildcard, and both beat `*`. A host name belongs to one [tenant](/start/concepts/#tenant). A route of another tenant for the same host is rejected. On a listener where the host has no route, a `*` route of another tenant answers for it, unless the document says `"exclusive_hosts": true`. If you forget `"hosts"` or leave it empty the document is refused.

## Path prefixes

`path_prefix` matches on segment boundaries. `/api` matches `/api` and `/api/x`, not `/apix`. The default is `/`.

| Field | Default | What it does |
|---|---|---|
| `path_prefix` | `/` | The prefix this route covers. |
| `path_exact` | `false` | `true`: the path must equal `path_prefix`, which may end with `/` then. Exact paths are tried before prefixes. |
| `path_regex` | none | A regular expression the path must match too, for example `^/users/[0-9]+$`. |
| `priority` | `0` | A number. Higher wins among routes for the same kind of host. |
| `methods` | all | A list such as `["GET", "POST"]`. A request with another method goes on to the next route. |
| `headers` | none | A list of `{"name": "...", "value": "..."}`. The request must carry every one with exactly that value. `{"name": "...", "regex": "..."}` takes any value the regular expression is found in, for example `(?i)bot`. A header sent on several lines matches when one of them does; with `"joined": true` all its lines are one value, with `, ` between them, as NGINX reads it. |
| `query` | none | A list of `{"name": "...", "value": "..."}`. The address must have every parameter with exactly that value: `v` = `2` matches `/page?v=2`. |

A path in the configuration must start with `/`, must not end with `/` (except `/` itself), and must not contain `?`, `#`, `%`, `\` or `.` and `..` segments. A path that breaks this makes the document invalid.

Among routes that match, the gateway picks in this order:

1. Exact host, then wildcard host, then `*`.
2. Higher `priority`.
3. Exact path, then the longest prefix.
4. A route with `methods`, then a route with more `headers` conditions (exact values before expressions), then one with more `query` conditions.
5. The route `id`.

Two routes may not have the same listener, host, path prefix and priority. The document is refused.

### Path expressions

`path_regex` takes only paths of a certain form:

```json
{ "hosts": ["app.example.com"], "path_regex": "^/users/[0-9]+/orders$" }
```

- Without `^` and `$` it may match anywhere in the path. `(?i)` at the beginning ignores case. `^/admin$` is not `/admin/`: write `^/admin/?$` for both.
- Look-around (`(?!…)`) and back-references are not supported. Very large expressions are refused.
- It is as close as the text it begins with (letters of either case with `(?i)` count too): `^/api/v[0-9]+/` comes before the prefix `/api`, `\.php$` only before `/`. A rule for `/private` therefore also holds for `/private/x.php`. Give the expression a `priority` if it should come first.

## Rewrites

Change the path sent to the backend with `rewrite` on a `forward` action. The query string is kept.

```json
{
  "id": "api", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
  "path_prefix": "/api",
  "action": {"type": "forward", "upstream": "api",
             "rewrite": {"type": "replace_prefix", "with": "/v1"}}
}
```

| `rewrite.type` | Fields | Effect |
|---|---|---|
| `replace_prefix` | `with` | The route's prefix is replaced by `with`. With the route above `/api/users` becomes `/v1/users`. With `"with": "/"` the prefix is removed: `/api/users` becomes `/users`. |
| `replace` | `path` | Every request goes to this one path, for example `/maintenance`. |
| `replace_regex` | `regex`, `with` | What the expression finds is replaced by `with`, where `$1` is the first part in brackets. |

With an expression, `/api/v2/users` can go to the backend as `/users/v2`:

```json
{"type": "replace_regex", "regex": "^/api/v([0-9]+)/(.*)$", "with": "/$2/v$1"}
```

A path the expression is not found in goes on unchanged. Only the first place it is found in is replaced, so begin it with `^` when you mean the start of the path. Write `${1}0` when a digit follows a part.

The removed prefix is sent to the backend in the `X-Forwarded-Prefix` header, so an application can build correct links.

If you strip a prefix and the application still builds links without it, pages work but links point to the wrong place. That is what `X-Forwarded-Prefix` is for.

## Redirect and fixed answers

```json
{"id": "to-https", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
 "action": {"type": "redirect_https"}}
```

`redirect_https` answers with `308` by default and sends the visitor to the same host and path over HTTPS. `status` may be `301`, `302`, `307` or `308`. `301` and `302` may turn a `POST` into a `GET` in browsers. `307` and `308` keep the method.

To send one path to one fixed address elsewhere, for example a download on a code host, use the `redirect` action:

```json
{"id": "get-gateway", "tenant": "me", "listeners": ["web"], "hosts": ["get.example.com"],
 "path_prefix": "/gateway", "path_exact": true,
 "action": {"type": "redirect", "to": "https://github.com/example/gateway/raw/main/install.sh"}}
```

| Field | Default | Rule |
|---|---|---|
| `to` | required | An absolute `https://` or `http://` address, at most 2048 bytes. The host is a lower-case name, an IPv4 address or a bracketed IPv6 address, with an optional port. Printable ASCII only (percent-encode the rest): no spaces, backslashes, user name or password. |
| `status` | `302` | `301`, `302`, `307` or `308`. `301` and `308` are remembered by browsers: use them once the address is final. |
| `keep_query` | `false` | Adds the request's query string to `to` (after `&` when `to` has a query). Not allowed when `to` has a `#` fragment. |

The address is the configuration's, never the request's: nothing of the request but its query (with `keep_query`) goes into `Location`, so the route cannot be used as an open redirect. Middlewares apply, but `response_headers` may not set `Location`. In the panel, choose **Redirect to a URL** as the route's action.

`{"type": "respond", "status": 503}` answers with that status and its standard reason phrase and no application. With `"body": "..."` (plain text, at most 1024 bytes) it sends that text instead. `status` is 200 to 599 and not a redirect status (`301`, `302`, `303`, `307`, `308`): a fixed answer has no `Location` to go to, so use the `redirect` action. A configuration saved by an earlier release with one still loads, with a warning.

To send a whole host to another origin with its paths (for example `www` to the bare domain), use the `redirect` middleware: see [Redirect www and HTTP](/guides/redirects/).

## How the gateway reads paths

The gateway refuses a request instead of guessing what it means. This keeps your routes and the application behind them in agreement.

- **Repeated slashes are merged.** `/a//b` is read as `/a/b` before any rule sees it.
- **A path that starts with `//` is refused with `400`.** `//host/x` could be read as another host by what comes after the gateway.
- **Percent-encoding is read when a route is chosen.** A route for `/@admin` also takes `/%40admin`. The application gets the path as the client wrote it.
- **`;params` are not part of the segment.** A prefix also matches at a `;`. `/admin;x` is on the route for `/admin`.
- **Refused with `400`:**
  - dot segments (`.` or `..`) in any spelling, including `..;` and `.;x`,
  - an encoded slash (`%2f`) or backslash (`%5c`),
  - an encoded `;` (`%3b`),
  - NUL and control bytes,
  - percent-encoded letters, digits, `-`, `.`, `_` and `~` (for example `/%61dmin`).
- **A path through a PHP script counts twice.** `/index.php/private/x` is `/private/x` to WordPress, Laravel and others, so the rules of the route for `/private` hold for it too. The rules of the script itself hold too, so a route for `\.css$` does not open `/admin.php/x.css`. When no route has all these rules, the answer is `404`: give the route that should serve such addresses the rules of the others. The same holds for a script in a folder (`/blog/index.php/private/x`) when the folder belongs to the application of `/`.
- **Host must be unambiguous.** The URI authority and the `Host` header must agree. Otherwise `400`.
- **TLS:** the host must map to the same certificate as the connection's SNI. Otherwise `421`.
- **Methods:** `CONNECT` and `TRACE` are answered with `405`.

If a file name really contains a `;`, request it with the `;` written plainly.

You can see these refusals yourself:

```bash
curl -s -o /dev/null -w '%{http_code}\n' --path-as-is 'http://localhost:8080/a/../b'
```

Expected output: `400`.

See [Troubleshooting](/operate/troubleshooting/) for these answers.

## Explain a request

The Route Inspector shows which route a request would take, without sending it:

```bash
ployrix-gateway route explain example.com /api/users
```

It needs the management API (panel or terminal mode). On the admin API of the gateway itself the same lookup is `POST /explain`. The answer names the route and lists the middlewares in the order they run.

## Next

- [Add a second site](/guides/add-second-site/)
- [Upstreams and load balancing](/configure/upstreams/)
