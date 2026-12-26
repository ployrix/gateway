---
title: Troubleshooting
description: Symptom, likely cause, how to check and how to fix, using the messages the gateway and the installer really print.
---

Use this page when something does not work. Find the symptom in the section that matches, run the check, apply the fix. If the answer is not here, run Doctor ([Doctor](/operate/doctor/)) and see [When you ask for help](#when-you-ask-for-help) at the end.

Three habits solve most problems:

1. Check the file first: `ployrix-gateway --check-config /etc/ployrix-gateway/gateway.json`. It prints `ok` or the exact path of the problem.
2. Read the log: `sudo journalctl -u ployrix-gateway -n 50 --no-pager`. What became of a single request is in `/var/log/ployrix-gateway/access.log`.
3. Test the application directly, bypassing the gateway: `curl -i http://127.0.0.1:8080/` (use your address).

## The answer's status code

| Answer | What it means | Check and fix |
|---|---|---|
| `404` with the gateway's own page | No route matches the host and path. | `ployrix-gateway route explain example.com /path` shows which route a request takes. Check the host name spelling, the `listeners` of the route and the path. A request for an IP address or an unknown name always gets this. |
| `400` for a path with `%3B`, `%2F`, `%5C`, `%61`-style spellings, `.` or `..` segments | The gateway refuses paths it could read two ways. | Request the plain spelling. See [Routing](/configure/routing/#how-the-gateway-reads-paths). |
| `400` for an ambiguous host | The address and the `Host` header disagree, or the host is not a valid name. | Fix the client. |
| `405` for `CONNECT` or `TRACE` | The gateway never proxies these methods. | Use another method. |
| `408` | The client was too slow to send its request body. | See `request_body_idle_timeout_ms`, `min_request_body_rate` and `request_body_timeout_ms` in [Limits](/configure/limits/). |
| `414` | The address (URI) is too long. The limit is fixed. | Shorten the URL. |
| `421` | On TLS, the host does not belong to the certificate of the connection's SNI. | Use the right host name for the connection. |
| `429` | A rate limit or the login guard refused the request. | Check `rate_limit`, `login_guard` and the client address ([Rate-limit a route](/guides/rate-limit/)). |
| `431` | The request head (line and headers) is larger than `limits.max_request_head_bytes`. | Reduce cookies and headers, or raise the limit. |
| `502` | Two or more targets of the upstream were tried and none answered. | Check each target: `curl http://target/`. Look at `ployrix-gateway upstream list`. |
| `503` | The only target of the upstream is refused or marked down, or an overload limit was reached. Also: a route whose upstream has no usable target. With the text "this route needs a module that is not in this build": an AI route after an upgrade to a build without the AI gateway. | Check that the application runs and listens on that address. Check the health check path answers `2xx` or `3xx`. |
| `504` | The target accepted the request but did not answer in time. | The application is slow or hangs. Raise `timeouts.response_header_ms` if it is slow on purpose. The default is 60 seconds. |

Why `502` or `503` for the same problem: with a single target there is nothing else to try, so the gateway answers `503`. With two or more, it tries another one first and answers `502` when all fail.

## The gateway will not start

| Message or symptom | Cause | Fix |
|---|---|---|
| `Address already in use` | Another program listens on the port. | `sudo ss -ltnp 'sport = :80'` shows which. Stop it (`sudo systemctl stop <service>`) or change the listener's `address`. |
| `<file>: 1 configuration error; routes[0].action.upstream: unknown upstream 'app'` | A route names an upstream that does not exist. | Add the upstream or fix the name. |
| `<file>: 1 configuration error; certificates: an https listener needs at least one certificate` | An `https` listener, but no certificate and no `acme` section. | Add `certificates` or the `acme` section ([HTTPS](/guides/https-lets-encrypt/)). |
| `configuration is not valid JSON for the schema: unknown field ...` | A key is misspelled or does not exist. | The message lists the valid keys and ends with the place, such as `in routes[0].actoin`. Fix the spelling. |
| `trusts every peer or most of them` | `trusted_proxies` has a range such as `0.0.0.0/0`. | List the real proxy addresses, or set `trust_all_peers` if only the proxy can reach the listener ([Security settings](/configure/security/#trust_all_peers)). |
| `--admin <addr> is not a loopback address and needs --admin-token-file` | The admin listener is not on loopback and no token is set. | Add `--admin-token-file`, or bind to loopback or a socket. |
| `--admin-tls-* need --admin-token-file` | Mutual TLS does not replace the token. | Add the token file. |
| `--admin-tls-cert, --admin-tls-key and --admin-client-ca go together` | One of the three is missing. | Give all three. |
| The gateway runs, but with an older configuration | A reload was refused. The log says `reload skipped; previous configuration stays live error=...`. | Run `--check-config` on the file and fix what it names, then reload again. |

## Upstreams and backends

| Symptom | Likely cause | Check and fix |
|---|---|---|
| Always `503` for one site | The application is down or listens on another address. | `curl -i http://127.0.0.1:8080/` on the server. From a container, `127.0.0.1` is the container itself: use the application's name or address on the shared network. |
| `503` after you add a health check | The health path answers an error. The log says `target is unhealthy`, with the path (`check`) and the reason (`error`). | `curl -i http://target/health`. It must be `2xx` or `3xx`. |
| The installer says the gateway does not route to the admin panel | The panel answers on its loopback port, but the gateway's health check of it has not passed within about 30 s, so the panel's address answers `503`. | `journalctl -u ployrix-gateway -u ployrix-gateway-admin`; `curl -i http://127.0.0.1:9443/api/v1/health` on the server. |
| Works for some requests only | One of several targets is down. | `ployrix-gateway upstream list` shows health per target. |
| A target shows `unchecked` although nothing listens there | Its upstream has no health check, so nothing has probed it. | Add a `health_check` ([Upstreams](/configure/upstreams/#active-health-checks)). |
| Slow, then `504` | The application takes longer than the timeout. | Look at the application first. Raise `timeouts.response_header_ms` only if slowness is expected. |

## HTTPS and certificates

| Symptom | Likely cause | Check and fix |
|---|---|---|
| The certificate is never issued | DNS does not point at the server, or port 80 is not reachable from the internet. | `dig +short example.com`. Test port 80 from another machine. A firewall may block it. |
| A certificate does not renew | The order fails. | Look at `GET /certificates` on the admin API for `last_error` and the next attempt (see [TLS and ACME](/configure/tls-acme/)). Retry now with `ployrix-gateway certificate renew <name>`. |
| The browser shows a certificate warning right after setup | You use the staging authority, whose certificates browsers do not trust. | Switch `directory_url` to the real authority. |
| The browser says "too many redirects" | A CDN or load balancer in front of this server ends HTTPS and asks the server by plain HTTP, and everything that comes by plain HTTP is sent to HTTPS. | Let it ask by HTTPS (Cloudflare: SSL/TLS encryption mode "Full (strict)"). If it can only speak plain HTTP, add the domain without HTTPS (`ployrix-gateway domain add … --no-https`). `ployrix-gateway diagnostics run --domain <name>` shows the loop. |
| The browser shows another site's certificate | The name has no certificate yet. | `ployrix-gateway certificate list`. Add the name to the `acme` certificate. |
| A renewed file is not used | A changed pair that does not load is refused, and the old one keeps serving. | See `certificate_problems` in `GET /status`. |
| Wildcard certificate fails with HTTP-01 | Wildcard names need DNS-01. | See [TLS and ACME](/configure/tls-acme/). |
| Everything fails with a time error | The server's clock is wrong. | Check the time service: `timedatectl`. |

## Admin API and the CLI

| Symptom | Cause | Fix |
|---|---|---|
| A command exits `6`, or the answer says permission denied | The token is unknown, expired or lacks the scope. | Create a token with the needed scope ([Use the CLI with an API token](/guides/cli-token/)). Owner-only changes need an owner's token with the `settings` scope. |
| A command exits `4`, or the panel says the configuration changed | Someone applied a version after you read it. | Read again and apply on top. |
| The admin listener is refused without a token | By design: the admin API is closed without a token unless it is on loopback or a socket. | Give a token file, or use the socket. |
| `configuration rejected; the previous configuration stays live (...)` | The gateway refused the document. | Fix the reason the message names. |
| Every change says `the AI gateway is not included in this build` | The running configuration was saved by a build with the AI gateway; this one serves it without those parts and refuses edits that still hold them. | `ployrix-gateway config remove-unavailable --dry-run`, then `--yes` (or "Remove unavailable parts…" in the panel), or install a build with the AI gateway. |
| `config history` lists a version as `refused` | Every apply is stored before the gateway is asked; that one was refused and never ran. | Nothing to undo; the reason is shown with it. |
| Live traffic shows `(no route)` | Requests that matched no route. | `ployrix-gateway route explain <host> <path>`. |
| `release ... is served by the running configuration` | A site release is in use. | Serve another release first, then delete. |
| A node shows its certificate expires soon | | `ployrix-gateway-admin node renew` on that node. |
| `no valid invite or renewal for this node` | Invites are single-use and last 30 minutes. | Make a new one. |
| `node list` exits `5` | A node runs another version. | `ployrix-gateway node sync`. |
| The terminal is garbled after `kill -9` | The program did not restore the terminal. | Run `reset`. |

## The installer

| Message or symptom | Cause | Fix |
|---|---|---|
| `the installer cannot be run from ... (is that file system mounted noexec? set TMPDIR to a directory where programs may run)` | The temporary directory does not allow running programs. | `sudo mkdir -p /root/tmp`, then `curl -fsSL https://get.ployrix.com/gateway \| sudo env TMPDIR=/root/tmp sh`. |
| `openssl is required (to verify the release's signature) and was not found; install it (...)` | The script verifies the release with OpenSSL. | `apt-get install openssl`, `dnf install openssl` or `apk add openssl`. |
| `OpenSSL 3.0 or newer is required` | An old OpenSSL. | Update it. |
| `run this as root: curl -fsSL https://get.ployrix.com/gateway \| sudo sh` | Not root. | Use `sudo`. |
| `systemd is not running on this machine ...` | A container or a system without systemd. | Use [Docker](/install/docker/) or run the program yourself. |
| `there is no terminal for the interactive installer ...` | No terminal (cloud-init, a pipe). | Install without questions ([Install on a server](/guides/install-server/#install-without-a-keyboard-unattended)). |
| `curl is required ...` | No download tool. | Install `curl`. |
| `Ployrix Gateway is installed on Linux; this is ...` | Another operating system. | Use [Docker](/install/docker/) or [from source](/install/from-source/). |
| `no release for the architecture ...` | Not x86_64 or aarch64. | Build [from source](/install/from-source/). |
| `this script is incomplete (the download was cut off); nothing was done. Download it again` | The download stopped. | Run the command again. |
| `the signature of manifest.json does not verify with this key` | The release folder is not signed by the key of this script. | Download the folder again. If it keeps failing, stop and do not use it. |
| `<file>: SHA-256 X, the manifest says Y` | A file is damaged or was changed. | Download again. |
| `Ployrix Gateway is installed already; use upgrade, repair or uninstall` | An installation exists. | `curl -fsSL https://get.ployrix.com/gateway \| sudo sh` updates it, `curl -fsSL https://get.ployrix.com/gateway \| sudo sh -s -- repair` repairs it. |
| `<path> exists and is not reused: …` | Data of an earlier installation that cannot be taken over; the message says why. | Run the installation again with `install --fresh`; the message has the whole command. It moves the old folders aside (`<folder>.old-<time>`) and deletes nothing. Or move the folder away yourself. |
| `release X is older than the installed Y; downgrades are refused (pass --allow-downgrade ...)` | Safety against an older release. | Add `--allow-downgrade` only if you mean it, and see [Go back to the release before](/manage/updates/#go-back-to-the-release-before). |
| `this release has no module for N part(s) of the stored configuration, which would stop being served ...` | The new release lacks the AI gateway, which the stored configuration uses; the upgrade was rolled back. | Remove the parts first (`ployrix-gateway config remove-unavailable --yes`) and upgrade again, or upgrade with `--accept-left-out`. |
| Check `Privileges`: `uid N: run the installer with sudo` | Not root. | Use `sudo`. |
| Check `Service manager`: `systemd is not running; services cannot be installed` | No systemd. | As above. |
| Check `Port N (...)`: `in use by nginx (process 812)`, or `another program` | A port is taken. | Stop that program (`sudo systemctl stop <service>`), or take other ports: the installer offers them, and an answers file sets them with `http_port` and `https_port` ([Beside another web server](/guides/install-server/#beside-another-web-server)). |
| Warning `<server> is running` | Another web server runs on this machine. | Stop it if it uses ports 80 or 443. |
| `the gateway is not healthy: ...` or `127.0.0.1:<port>/<path> is not healthy: ...` | A service did not answer its health check within 15 seconds after the install. | The installer then undoes everything (`Everything the installer changed was undone.`). Read the reason, fix it (often a taken port), run the installer again. `sudo journalctl -u ployrix-gateway` shows why the service failed. |
| The installer quit and left nothing | Nothing is written before the install step. | Run it again. |

## Sites on disk and PHP

| Symptom | Cause | Fix |
|---|---|---|
| Every file gives `404` though it exists | The gateway's account cannot read the folder. | `ployrix-gateway status` names the folder and the reason; in headless mode the log has it (`document root cannot be opened`). Try `sudo -u ployrix-gateway ls /srv/docs` and fix the owner or the permissions. In headless mode a site under `/home` needs [a systemd drop-in](/configure/static-php/#sites-under-home) as well. |
| `<folder> is a protected location (system or Ployrix Gateway files)` | The panel and the terminal mode serve nothing from `/home`, `/etc` and other folders of the system. | Put the site's files under `/srv` or `/var/www`. |
| `/` gives `404`, and the folder has an `index.php` | A static site does not run PHP. | Make it a PHP site: `ployrix-gateway app setup domain-shop-example-com wordpress --root /srv/shop --fpm unix:/run/php/php-fpm.sock`. `ployrix-gateway route list` shows the name of the route. |
| A dotfile or `.env` gives `404` | Hidden files are never served. | By design. |
| PHP site gives `502` or `503` | PHP-FPM is not running or the socket path is wrong. | `ls -l /run/php/` and `systemctl status php*-fpm`. |
| PHP site gives `502` and the log says `cannot reach PHP-FPM` with `Permission denied` | PHP-FPM runs, but its socket is closed to the gateway's account. On Debian and Ubuntu it belongs to `www-data`. | Give the gateway's service that group, but never `root` ([Let the gateway open the socket](/configure/static-php/#let-the-gateway-open-the-socket)). |

## When you ask for help

Include the gateway version (`ployrix-gateway --version`), a time stamp with time zone, the output of `--check-config`, the relevant log lines and the Doctor finding. Remove credentials, cookies, private keys and internal addresses. Keep full configuration files private.

More: [TROUBLESHOOTING.md](https://github.com/ployrix/gateway/blob/main/docs/TROUBLESHOOTING.md).
