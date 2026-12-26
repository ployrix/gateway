---
title: Move from NGINX, Traefik or Caddy
description: Convert an existing NGINX, Traefik or Caddy configuration into a Ployrix Gateway document with the migration assistant, and check the result before you switch.
---

The migration assistant reads the configuration of another proxy and writes the same upstreams and routes for Ployrix Gateway. It also prints a report of everything it did not convert and why. In this guide you run it in preview mode, read the report, apply the result and test it next to your old proxy before you move traffic.

You need your current configuration file and a gateway that runs. This is the only guide that names other products, because the assistant reads their files. The assistant never runs or follows the text it reads: `include`d files, certificate files and password files are not read.

## Before you start

- The gateway can be on the same server as the old proxy, on other ports until you switch: see [Beside another web server](/guides/install-server/#beside-another-web-server).
- The input is at most 256 KiB.
- NGINX: one file with all sites in it. On most servers `nginx.conf` only includes them; step 1 puts them together.
- Traefik: the dynamic configuration as JSON. If you have YAML, convert it: `yq -o=json traefik-dynamic.yml > traefik.json`.
- Caddy: JSON. Make it from a Caddyfile: `caddy adapt --config Caddyfile > caddy.json`.
- The names of HTTPS sites get certificates from Let's Encrypt, one each; from about a hundred names on, those of a site share one. A name with a `*` needs [DNS validation](/configure/tls-acme/#wildcards-and-dns-01) set up first or a certificate of your own; until then its site is left out and reported. If the gateway has no automatic certificates yet, add `--agree-tos` (in the panel: tick the box) to agree to Let's Encrypt's [terms of service](https://letsencrypt.org/repository/); the import then turns them on and adds the listener on port 443.

## 1. Preview

For NGINX, first put the main file and the sites it includes into one file. On Debian and Ubuntu:

```bash
cat /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/* > sites.conf
```

The `include` lines in the `http` block of your `nginx.conf` show where your sites are. If they are in a folder other than these two, name it in the command and delete its `include` line from `sites.conf`: a file that is not read could hold access rules, so every site would answer `403`. A message that one of the folders has no such file does no harm. The main file comes first, so that its rules (address lists, limits) hold for the sites behind it.

```bash
ployrix-gateway migrate nginx sites.conf --agree-tos --dry-run
```

Replace `nginx` with `traefik` or `caddy` and the file name with yours. `--dry-run` prints the report and the routes it would make, and applies nothing. Leave out `--agree-tos` if the source has no HTTPS sites or your gateway has automatic certificates already. `--tenant me` names the owner of the new routes (without it, the owner of your first route, or `default`). In the panel use **Routes**, then **Import…**: choose the source, paste the text or pick a file, preview, then apply.

## 2. Read the report

The report has two parts: items to review (with where they are and why), and settings that the gateway's own defaults already cover. Always read the first part. Passwords stay out of the report: it names a header, a variable or a condition without its value (`…`), and an address without the user and password in it (`***`). What is converted:

| Source | What becomes what |
|---|---|
| NGINX | `upstream` blocks (weights, `least_conn`, `ip_hash`, `hash` by one variable), `server_name`, `listen ... ssl`, `location` prefixes, `=` and regular-expression locations, `proxy_pass` (with a path: a prefix rewrite), `return` (status, HTTPS redirect, redirect to another origin), `root` and `index`, `try_files ... /index.html`, fixed `proxy_set_header` and `add_header`, `proxy_hide_header`, `allow ...; deny all`, `gzip on`, `limit_req` per client address; `if` about how a visitor came (`$scheme`, `$server_port`, `$http_x_forwarded_proto`) or by which name (`$host`), also through `map` and `set`; from the `stream` block TCP and UDP servers and `ssl_preread` maps |
| Traefik | `Host`, `PathPrefix`, `Path`, `PathRegexp` and `Method` rules, load-balancer services with their `healthCheck`, `redirectScheme`, a `redirectRegex` from HTTP to HTTPS or from www to the bare name, `stripPrefix`, `stripPrefixRegex`, `addPrefix`, `replacePath`, `replacePathRegex`, custom `headers`, `ipAllowList`, `compress`, `basicAuth` (bcrypt), `rateLimit` per client address, `forwardAuth`, `chain`; TCP and UDP routers (add a listener with the entry point's name first) |
| Caddy | host, `path` and `path_regexp` matchers, `reverse_proxy` (with `lb_policy` and active health checks), `handle_path`, `redir`, `respond`, `file_server` with `root`, `encode`, `header`, `basic_auth` (bcrypt), and HTTPS with its redirect wherever Caddy turns it on |

Always reported, never converted: regular expressions in rewrites and host names, other conditions (`if`), named locations, variables and placeholders in addresses or headers, password files, forward authentication in NGINX and Caddy, and TCP and UDP in Caddy. A TCP or UDP server with rules for who may connect is left out, and so is what would get its connections instead. A request header built from a variable or placeholder is removed, so that an application does not believe what a visitor sends in it.

## 3. What cannot be converted stays closed

A conversion is made not to serve what the source refused. Where something that may restrict access cannot be converted, the route it covered answers `403` (or `404` for an NGINX `internal` location) instead of being left out. A handler with no counterpart answers `503`. An NGINX directive the import does not know, for example one of a sign-in module, closes the block it is in. Routes behind Caddy's `forward_auth` answer `403` until you add `forward_auth` to them by hand. This means a first import can be stricter than your old setup. The report says where. Fix those items by hand, then apply, and try the pages that must stay closed before you move visitors.

For TCP and UDP there is no error page, so what is left out has no route at all. A server that listened on one address only is not put on a listener for all addresses.

What your old proxy serves over HTTPS alone is not served over plain HTTP. A visitor who types such a name without `https://` is sent to HTTPS (`308`). Caddy servers with `auto_https disable_redirects` stay without this redirect.

If another proxy or a CDN stands in front of this server, NGINX conditions about the header in which it says how a visitor came (`X-Forwarded-Proto` and the like) become routes that ask for that header, over HTTP and over HTTPS. Rules of Traefik and Caddy about it are not converted, and the report says what the gateway does instead. A visitor can send such a header too: put the proxy's addresses in the listener's [`trusted_proxies`](/configure/security/#trusted-proxies), and let only that proxy reach the port. On a host where you have routes of your own, those keep the paths they serve.

## 4. Apply and compare

```bash
ployrix-gateway migrate nginx sites.conf --agree-tos
```

The routes are applied as a new configuration version, so `ployrix-gateway config rollback <version> --yes` undoes the import. Their ids start with `import-`. Importing the same file again changes nothing and adds only what is new. A host whose imported routes are no longer what the file says, because you or the file changed since, keeps the routes it has: a password or address list you added stays, and a route for plain HTTP that is missing is not added, because you may have deleted it. The report names them. To take the file's version, delete all of the host's imported routes and import again. A host and path that one of your own routes already serves is reported, never taken.

Test the new gateway beside the old proxy on other ports before you switch DNS or ports. Send the same requests to both and compare the status codes and headers:

```bash
curl -si -H 'Host: example.com' http://old-proxy/some/path | head -5
curl -si -H 'Host: example.com' http://new-gateway/some/path | head -5
```

On the same server as the old proxy, the installer puts the gateway on other ports, and its address is `http://127.0.0.1:8080` until you [move it to port 80](/guides/install-server/#beside-another-web-server). There the import has two parts. The sites with plain HTTP come at once. Those with HTTPS are in the report as `needs a listener for HTTPS`, because Let's Encrypt asks port 80 for their certificates. That is so with a panel that has a host name too: visitors of your sites do not come to its port. After the move, import the same file again:

```bash
ployrix-gateway migrate nginx sites.conf --agree-tos
```

This adds the listener on port 443, the certificates and the sites with HTTPS. From the moment the old proxy stops until their certificates are there, these sites do not answer: choose a quiet hour. `ployrix-gateway certificate list` shows them come.

## Known differences

| Difference | Details |
|---|---|
| Request bodies | A limit of the source is taken over. Traefik and Caddy have none by themselves; the gateway stops at 100 MiB. Raise `limits.max_request_body_bytes`, for all routes or for one, where larger uploads are expected. |
| HTTPS backends | The gateway always checks the backend's certificate. NGINX does so only with `proxy_ssl_verify on`, and Traefik and Caddy can skip it. For a private or self-signed certificate, set `tls` on the upstream ([HTTPS to the application](/configure/upstreams/#https-to-the-application)); the report names the places. |
| `Host` header | The gateway sends the client's `Host` to the backend. NGINX sends the upstream's name unless `proxy_set_header Host` is set; an import keeps that for a fixed `Host`, `$proxy_host` and a `proxy_pass https://` to another site, as it does Traefik's `passHostHeader: false`. Redirects of the backend to that name are not rewritten. |
| Over the rate limit | The gateway answers `429`. NGINX's default for `limit_req` is `503`. |
| Unknown host | The gateway answers `404` to a host no route names. NGINX's default server or Caddy's HTTP to HTTPS redirect would answer differently. For the names of your HTTPS sites the import makes that redirect. |
| Response headers | Headers of a route are set on the backend's answers, not on the gateway's own refusals (`403`, `401`, `429`). One the backend sends too is replaced, where NGINX sends both; `Set-Cookie`, `Link`, `Vary`, `Server-Timing`, `Cache-Control` and `Content-Security-Policy` are added beside the backend's. |
| Prefix matching | Prefixes of NGINX and Traefik match inside names (`/admin` also covers `/admin.php`). The gateway matches whole path segments, so a restricted prefix becomes a path expression that covers the same paths. |
| A name beside a wildcard | `a.example.com` with a server of its own beside `*.example.com` answers `404` for paths its own server has nothing for. The wildcard's server does not take over. |
| Hosts with your own routes | A restricted prefix stays a prefix there, so that it takes nothing from your routes. The report names the other spellings to look at (`/admin.php` for `/admin`). |
| Several servers for one name | The source can have one on each port. One is converted, that on 80 or 443 first, and the report names the others. |
| Letter case | Caddy does not look at letter case in paths: `/Shop` and `/shop` are one there. The gateway serves a path as it is written; one that restricts access holds for every letter case. |
| Double slash | A double slash in a redirected path is kept. Traefik merges it. |
| Rate limits | A limit the source counted once for several routes is counted per route. |

## If it does not work

| Symptom | Likely cause |
|---|---|
| `no server block found` | The file only includes its sites, and included files are not read. Put them behind it in one file (step 1). |
| The report names `include` lines whose files you have put into the text | They are reported all the same, because the assistant does not look for their content. Nothing is missing. |
| The input is refused as too large | It is over 256 KiB. Split it per site. |
| The input is refused as too much work | Very many names, locations or expressions in one file. Split it per site. |
| A site answers `403` after the import | A restricting rule, or an NGINX directive the import does not know, could not be converted. Look in the report for the place. If the directive restricts nothing, remove it from the text and import again. |
| A site answers `503` | A handler had no counterpart (for example `fastcgi_pass` for PHP). Use a `php` action ([Static sites and PHP](/configure/static-php/)). |
| Nothing is converted for Traefik | The input is YAML. Convert it to JSON. |

## Next

- [Routing](/configure/routing/)
- [Command line (CLI)](/manage/cli/)
