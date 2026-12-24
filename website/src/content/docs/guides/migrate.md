---
title: Move from NGINX, Traefik or Caddy
description: Convert an existing NGINX, Traefik or Caddy configuration into a Ployrix Gateway document with the migration assistant, and check the result before you switch.
---

The migration assistant reads the configuration of another proxy and writes the same upstreams and routes for Ployrix Gateway. It also prints a report of everything it did not convert and why. In this guide you run it in preview mode, read the report, apply the result and test it next to your old proxy before you move traffic.

You need your current configuration file and a gateway that runs. This is the only guide that names other products, because the assistant reads their files. The assistant never runs or follows the text it reads: `include`d files, certificate files and password files are not read.

## Before you start

- The input is at most 256 KiB.
- NGINX: a file with an `http` block or `server` blocks.
- Traefik: the dynamic configuration as JSON. If you have YAML, convert it: `yq -o=json traefik-dynamic.yml > traefik.json`.
- Caddy: JSON. Make it from a Caddyfile: `caddy adapt --config Caddyfile > caddy.json`.
- HTTPS sites need an HTTPS listener and the `acme` section on the gateway first ([HTTPS guide](/guides/https-lets-encrypt/)). Each HTTPS site then gets its own ACME certificate.

## 1. Preview

```bash
ployrix-gateway migrate nginx nginx.conf --dry-run
```

Replace `nginx` with `traefik` or `caddy` and the file name with yours. `--dry-run` prints the report and the routes it would make, and applies nothing. Add `--tenant me` to name the tenant of the new routes. In the panel use Configuration, Routes, Import: choose the source, paste the text or pick a file, preview, then apply.

## 2. Read the report

The report has two parts: items to review (with where they are and why), and settings that the gateway's own defaults already cover. Always read the first part. What is converted:

| Source | What becomes what |
|---|---|
| NGINX | `upstream` blocks (weights, `least_conn`, `ip_hash`, `hash` by one variable), `server_name`, `listen ... ssl`, `location` prefixes, `=` and regular-expression locations, `proxy_pass` (with a path: a prefix rewrite), `return` (status, HTTPS redirect, redirect to another origin), `root` and `index`, `try_files ... /index.html`, fixed `proxy_set_header` and `add_header`, `proxy_hide_header`, `allow ...; deny all`, `gzip on`, `limit_req` per client address |
| Traefik | `Host`, `PathPrefix`, `Path`, `PathRegexp` and `Method` rules, load-balancer services with their `healthCheck`, `redirectScheme`, a `redirectRegex` from www to the bare name, `stripPrefix`, custom `headers`, `ipAllowList`, `compress`, `basicAuth` (bcrypt), `rateLimit` per client address, `forwardAuth`, `chain` |
| Caddy | host, `path` and `path_regexp` matchers, `reverse_proxy` (with `lb_policy` and active health checks), `handle_path`, `redir`, `respond`, `file_server` with `root`, `encode`, `header`, `basic_auth` (bcrypt), and the HTTP to HTTPS redirect for servers on 443 |

Always reported, never converted: regular expressions in rewrites and host names, conditions (`if`), named locations, variables and placeholders in addresses or headers, password files, forward authentication in NGINX and Caddy, and TCP and UDP. A request header built from a variable or placeholder is removed, so that an application does not believe what a visitor sends in it.

## 3. Nothing opens by accident

A conversion never serves what the source refused. Where something that may restrict access cannot be converted, the route it covered answers `403` (or `404` for an NGINX `internal` location) instead of being left out. A handler with no counterpart answers `503`. An NGINX directive the import does not know, for example one of a sign-in module, closes the block it is in. Routes behind Caddy's `forward_auth` answer `403` until you add `forward_auth` to them by hand. This means a first import can be stricter than your old setup. The report says where. Fix those items by hand, then apply.

## 4. Apply and compare

```bash
ployrix-gateway migrate nginx nginx.conf
```

The routes are applied as a new configuration version, so `ployrix-gateway config rollback <version> --yes` undoes the import. Their ids start with `import-`: importing the same file again replaces only what the previous import made. A host and path that one of your own routes already serves is reported, never taken.

Test the new gateway beside the old proxy on other ports before you switch DNS or ports. Send the same requests to both and compare the status codes and headers:

```bash
curl -si -H 'Host: example.com' http://old-proxy/some/path | head -5
curl -si -H 'Host: example.com' http://new-gateway/some/path | head -5
```

## Known differences

None of these opens something the source refused:

| Difference | Details |
|---|---|
| HTTPS backends | The gateway always checks the backend's certificate. NGINX does so only with `proxy_ssl_verify on`, and Traefik and Caddy can skip it. For a private or self-signed certificate, set `tls` on the upstream ([HTTPS to the application](/configure/upstreams/#https-to-the-application)); the report names the places. |
| `Host` header | The gateway sends the client's `Host` to the backend. NGINX sends the upstream's name unless `proxy_set_header Host` is set; an import keeps that for a fixed `Host`, `$proxy_host` and a `proxy_pass https://` to another site, as it does Traefik's `passHostHeader: false`. Redirects of the backend to that name are not rewritten. |
| Over the rate limit | The gateway answers `429`. NGINX's default for `limit_req` is `503`. |
| Unknown host | The gateway answers `404` to a host no route names. NGINX's default server or Caddy's HTTP to HTTPS redirect would answer differently. |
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
| The input is refused as too large | It is over 256 KiB. Split it per site. |
| The input is refused as too much work | Very many names, locations or expressions in one file. Split it per site. |
| A site answers `403` after the import | A restricting rule, or an NGINX directive the import does not know, could not be converted. Look in the report for the place. If the directive restricts nothing, remove it from the text and import again. |
| A site answers `503` | A handler had no counterpart (for example `fastcgi_pass` for PHP). Use a `php` action ([Static sites and PHP](/configure/static-php/)). |
| Nothing is converted for Traefik | The input is YAML. Convert it to JSON. |

## Next

- [Routing](/configure/routing/)
- [Command line (CLI)](/manage/cli/)
