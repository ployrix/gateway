# Ployrix Gateway configuration reference

This document describes the configuration file, command-line flags, admin API
and signals of the standalone `ployrix-gateway` binary. It is derived from
`crates/config/src/lib.rs` (schema and validation), `crates/gateway/src/main.rs`
(flags, signals) and `crates/gateway/src/admin.rs` (admin API).

To check a document before applying it (validation, risky settings, certificate
files, client and upstream timeouts, open-files and memory limits against it),
run `ployrix-gateway-admin doctor --config <file>`; see [DOCTOR.md](DOCTOR.md).
Each Doctor finding names the setting of this reference it concerns.

## 1. Document basics

- The configuration is one JSON document. Unknown fields are rejected
  (`deny_unknown_fields` on every object), so a misspelled field is an error,
  not a silent default.
- `version` must be `1`. Any other value is rejected and no further checks run.
- `revision` is an optional opaque label (1-128 printable characters, no
  control characters). The gateway echoes it in its status so the producer can
  tell which document is live.
- Validation checks the whole document and reports every problem (at most 1,000) with a path
  such as `routes[2].action.upstream`. A field that is unknown, missing or of the wrong type
  is reported first, and alone. A document that fails validation is
  never applied; traffic keeps flowing on the last valid configuration.
- Host names (route `hosts`, certificate `hosts`, ACME certificate `hosts`,
  upstream target names) are lower-cased and a trailing dot is removed before
  validation. Header-match names are trimmed and lower-cased.
- Identifiers (`name`, `id`, `tenant`) must be 1-128 characters of `a-z`, `0-9`,
  `.`, `_`, `-`, starting with a letter or digit (upper-case is not allowed).

### How the file is read

| Event | Behaviour |
|---|---|
| Start with `--config <file>` | The file is read and applied. |
| `--config` file unusable | The last known good document from `--state-dir` is used instead. If there is none (or it is also unusable) the gateway exits with an error. |
| Start without `--config` | The last known good document in `--state-dir` is used if present, otherwise the gateway starts empty and waits for `PUT /config`. |
| `SIGHUP` | The `--config` file is re-read and applied. If it is invalid the reload is skipped and the previous configuration stays live. |
| `PUT /config` on the admin API | Replaces the whole document atomically (see section 15). There are no partial updates. |
| `--proxy <from>=<to>[,<to>...]` | Quick start without `--config`: serves `<from>` from `<to>`, repeatable. `example.com` is HTTPS with an ACME certificate (`http-01`) and a redirect from port 80; `http://name` plain HTTP; `:port` every name on that port; names a public CA cannot certify (`localhost`, `*.localhost`, `*.local`, `*.lan`, `*.test`, `*.internal`, `*.home.arpa`, `*.example`, no dot) default to plain HTTP. Targets are `host:port`, `http://host:port`, `https://host[:port]` (its certificate is checked against the system's authorities), `unix:/absolute/path` or a bare port (`127.0.0.1:<port>`); `localhost` means `127.0.0.1`. A target that starts with `/`, `./` or `../` is a folder instead, and its files are the site (a `static` action with `compress`; feature `hosting`); it must exist, be readable and hold nothing that is not meant for visitors. Folders of the system (`/etc`, `/proc`, `/boot` and what is in them), whole home folders, and `/var`, `/usr`, `/tmp` and others that many programs share are refused; a site's own folder in one of these (`/home/me/site`, `/var/www`) is fine. So is the state directory with the gateway's keys refused, with what is in it and what it is in. Addresses hold no user name or password; one that does is refused without being repeated. `example.com`, `example.net`, `example.org` and names below them are refused with Let's Encrypt, which certifies none of them: put your own domain there. After the start, applications that do not answer yet are named in the log. Not with `--config` or `--kubernetes-controller`. Companions: `--email <addr>` (ACME contact), `--acme-staging` or `--acme-ca <url>` (default Let's Encrypt production), `--acme-ca-bundle <pem>`, `--bind <ip>` (default `0.0.0.0`), `--print-config` (prints the document and exits; nothing is created). The ACME account and certificates go to `<state dir>/acme`; the state directory is `--state-dir`, else `$STATE_DIRECTORY`, else `/var/lib/ployrix-gateway` if it exists and belongs to the user running the gateway, else `~/.local/share/ployrix-gateway` (created 0700). The container image sets a state directory and `HOME`, so its state is kept in `/var/lib/ployrix-gateway` (mount a volume there). SIGHUP does nothing in this mode. |
| `--docker <endpoint>` | Feature `docker`. Routes running containers labelled `ployrix.gateway.enable=true` (labels and precedence: DOCKER.md) on top of `--config` or `--proxy`, whose routes win. `unix:///path` or `tcp://host:port`; `--docker-tls-ca <pem>` (with `--docker-tls-cert`/`--docker-tls-key` for a client certificate) for TLS. `--docker-allow-host <name or *.domain>` (repeatable) bounds the names containers may claim (recommended: labels are not authenticated); `--docker-network <name>` and `--docker-constraint <label>=<value>` (repeatable) limit which containers are read. Uses `--email`, `--acme-staging`/`--acme-ca`, `--acme-ca-bundle`, `--bind` and the state directory as `--proxy` does. `PUT /config` is refused (409); `GET /providers` reports the endpoint, connection, last sync and each container's outcome. Not with `--kubernetes-controller` or `--print-config`. |
| `--check-config <file>` | Validates the document and loads every certificate file it names, then exits `0` (usable) or `1` (not). Nothing is bound or written. ACME certificates are not checked (they are checked once issued). |

`--state-dir` holds `last-known-good.json`.

### Top-level keys

In the order the schema declares them:

| Key | Type | Default | Required |
|---|---|---|---|
| `version` | integer | none | yes (must be `1`) |
| `revision` | string | absent | no |
| `listeners` | array of Listener | `[]` | no |
| `certificates` | array of Certificate | `[]` | no |
| `upstreams` | array of Upstream | `[]` | no |
| `routes` | array of Route | `[]` | no |
| `tcp_routes` | array of TcpRoute | `[]` | no |
| `udp_routes` | array of UdpRoute | `[]` | no |
| `limits` | Limits | all limit defaults | no |
| `resolver` | Resolver | resolver defaults | no |
| `acme` | Acme | absent | no |
| `cache` | CacheSettings | absent | no |
| `cluster` | ClusterSettings | absent | no |
| `geoip` | GeoIp | absent | no (needed by routes with `middlewares.countries` or `asn`, and by `blocklist.asns`) |
| `blocklist` | Blocklist | absent | no |
| `api_gateway` | ApiGatewaySettings | absent | no (needed by routes with `middlewares.api_key`, `jwt`, `introspection`, `oidc`, `ldap`, `quota` or a `rate_limit` keyed by consumer, key or subject) |
| `ai_gateway` | AiGatewaySettings | absent | no (needed by routes with the `ai` action) |
| `waf` | WafEndpoint | absent | no (needed by routes with a `waf` policy whose mode is not `off`) |
| `certificate_watch_interval_ms` | integer | `10000` | no (`0` turns the watch of certificate files off) |
| `error_pages` | ErrorPageSettings | `{"branding": true}` (omitted) | no |
| `security_headers` | SecurityHeaders | absent (no default profile) | no (routes without their own `middlewares.security_headers` use it) |
| `exclusive_hosts` | boolean | `false` | no (`true`: a host name belongs to its tenant on every HTTP and HTTPS listener, and a route of another tenant for every host, `*`, does not answer for it where it has no route of its own; it gets 404. On an HTTP listener a `redirect_https` route for `*` still answers. The Kubernetes controller sets it; the names of the tenant `system` are always kept so) |

Document-wide counts (an over-limit document is rejected):

| Item | Maximum |
|---|---|
| `listeners` | 64 |
| `certificates` | 50,000 |
| `upstreams` | 50,000 |
| `routes` | 100,000 |
| `tcp_routes` | 10,000 |
| `udp_routes` | 1,000 |
| hosts of all routes, counted once for each listener they are on | 1,000,000 |
| distinct target names (`name:port` targets) in all upstreams | 10,000 |

(`MAX_TARGET_NAMES` is 10,000 distinct names; `MAX_ADDRESSES_PER_NAME` = 32 is a
resolver-side bound of addresses kept per resolved name.)

## 2. `listeners`

A socket the data plane accepts connections on.

| Field | Type | Default | Required | Rule |
|---|---|---|---|---|
| `name` | string | none | yes | Valid identifier; unique among listeners. |
| `address` | socket address, e.g. `"0.0.0.0:443"` | none | yes | Unique across listeners (port `0` is exempt: the OS picks a free port). |
| `protocol` | `"http"`, `"https"`, `"tcp"` or `"udp"` | none | yes | See below. |
| `trusted_proxies` | array of strings (IP or CIDR) | `[]` | no | At most 64 entries, each a valid IP or CIDR. Empty: nobody is trusted. A range that covers every address or most of them (an IPv4 prefix shorter than `/8`, an IPv6 prefix shorter than `/7`: `0.0.0.0/0`, `::/0`, `0.0.0.0/1`...) is refused unless `trust_all_peers` is `true`. |
| `trust_all_peers` | bool | `false` | no | Says that `trusted_proxies` is meant to cover every address (see below). Refused when no entry is that wide. |
| `proxy_protocol` | bool | `false` | no | Requires non-empty `trusted_proxies`. |
| `http3` | object | absent | no | Only on `https` listeners. |

Protocols:

- `http`: plain HTTP/1.1 (and h2c prior knowledge).
- `https`: TLS with ALPN `h2` and `http/1.1`; the certificate is chosen by SNI.
  If any `https` listener exists, at least one certificate must exist in
  `certificates` or `acme.certificates`.
- `tcp`: connections for `tcp_routes`. HTTP `routes` cannot attach to a `tcp`
  listener. When a route on the listener names server names, connections must
  start with a TLS ClientHello, which picks the route. TLS is passed through as
  it is, or ends at the gateway on a route with `tls`.
- `udp`: datagrams for `udp_routes`. A `udp` and a `tcp` listener may have the
  same address and port, as DNS needs; an `https` listener with `http3` has the
  UDP port too.

`trusted_proxies`: peers whose `X-Forwarded-*` headers are believed and, with
`proxy_protocol`, whose PROXY protocol v1 or v2 header names the client. A
client named in a PROXY header is never treated as a trusted proxy itself,
even when its address is in one of these ranges (clients behind a balancer
often share its private network): it is counted by the per-client limits and
its `X-Forwarded-*` headers are not believed.
CIDR entries are `ip` or `ip/prefix`; the prefix must be a plain number within
0-32 (IPv4) or 0-128 (IPv6) with no leading zeros. An IPv4-mapped IPv6 entry
(`::ffff:a.b.c.d/n`) is treated as the IPv4 range and needs a prefix of at least
96.

`trust_all_peers`: with `0.0.0.0/0` or `::/0` in `trusted_proxies`, whoever
connects to the listener chooses the client address the gateway sees: the
per-client and rate limits, IP and country rules, the login guard, the access
log and what backends are told in `X-Forwarded-For` all follow a header the
client writes. Such a range is therefore refused
(`listeners[i].trusted_proxies[j]`: "trusts every peer or most of them")
unless the listener also says `"trust_all_peers": true`. Say it only for a
listener that nothing but the proxy in front can reach (a private interface, a
firewall rule); otherwise list the proxy's own addresses or ranges. Ranges as
large as `10.0.0.0/8` or `fc00::/7` need nothing said. The field is refused
when no entry is that wide, so it never waits in a document for one.

A document the gateway or the panel stored earlier (the last known good
document, a stored version) that has such ranges without `trust_all_peers`
still loads, but that listener trusts no proxy: client addresses are the
peers' own, and with `proxy_protocol` no PROXY header is read (a connection
that sends one fails). It is logged as an error and listed in `/status`
`left_out`; `ployrix-gateway config remove-unavailable` removes those ranges.
While the listener is served this way, the real client address is unknown
(the peer may be a load balancer that relays every client): on that listener a
route with an address-based allow rule (`ip_allowlist`, `countries` with
`allow`) answers 403 to every request until `trusted_proxies` is corrected.
The same route on other listeners is not affected. Deny rules (`ip_denylist`,
`countries` with only `deny`), rate limits and the login guard keep working, but they see
the peer's address (the balancer's), so one limit is shared by every client
behind it.

`http3` (object, `deny_unknown_fields`):

| Field | Type | Default | Rule |
|---|---|---|---|
| `advertise_port` | integer (u16) | absent | Must not be `0`. UDP port clients reach, when it differs from the listener's. |

HTTP/3 over QUIC is served on the same UDP port (cargo feature
`http3`, in the released programs). HTTPS responses on TCP advertise it with `Alt-Svc`.

## 3. `certificates`

Certificate chain and key in PEM files. The certificate for a TLS connection is
chosen by matching SNI against `hosts` (exact names first, then single-label
wildcards). When loading, the gateway checks that the certificate is valid for
every listed host and that the key belongs to it.

| Field | Type | Default | Required | Rule |
|---|---|---|---|---|
| `name` | string | none | yes | Valid identifier; unique among `certificates` and not equal to an `acme.certificates` name. |
| `hosts` | array of strings | none | yes | Host names or `*.` wildcards, at most 10,000; must be non-empty unless `default` is true. A host may appear in only one certificate. |
| `cert_path` | path | none | yes | Absolute. |
| `key_path` | path | none | yes | Absolute. A key file readable by group or others is loaded with a warning in the log (make it `0600`). |
| `default` | bool | `false` | no | Answers handshakes whose SNI matches no certificate or that send no SNI. At most one certificate may be the default. |

### Changed certificate files (`certificate_watch_interval_ms`)

Files renewed by an outside tool (certbot, a mounted Kubernetes secret, a
script) are picked up without SIGHUP or an apply. Every
`certificate_watch_interval_ms` (top-level; default 10000, `0` off, else 1000
to 3600000) the gateway looks at each certificate's two files: modification
time, size and, on Unix, device and inode (a file renamed over the old one
counts even within the same second). A changed pair is loaded with the same
checks as an apply (PEM, key matches, valid for every host) and serves new
handshakes; open connections keep their session, and the document's
generation does not change.

A changed pair that does not load (half written, a key from another renewal,
not valid for a host, a file missing for a moment) is refused: the
certificate loaded before is still served, the problem is logged, listed in
the status (`GET /status`, `certificate_problems`: name, error, time) and
counted (`gateway_certificate_file_reloads_total{result="refused"}`,
`gateway_certificate_file_failing{certificate}` = 1). The pair is tried
again when either file changes again, so a tool that writes the certificate
and then the key is served once both are in place. Successful reloads count
as `result="reloaded"`. ACME certificates are the gateway's own and are not
watched; a new document resets the watch.

Both files are read the same way at an apply and by the watch: opened
without blocking, they must be regular files (a FIFO, device or directory is
refused at once, so a path swapped for a FIFO cannot hold the reading thread
or an apply) of at most 1 MiB (a long chain is a few tens of KiB), read
through the open file with that bound, and the stamp the watch compares
next is taken from the same open file.

Write the files by renaming a complete new file over the old one where the
tool allows it: a file rewritten in place can be read half written (refused
and retried, never served).

Host pattern rules (`check_host_pattern`, used for certificate hosts, route
hosts, TCP route `sni` and the health-check `host`): an IPv4 address, a
bracketed IPv6 address `[::1]`, or a lower-case DNS name (labels 1-63
characters of `a-z`, `0-9`, `-`, `_`, not starting or ending with `-`; total at
most 253). A wildcard `*.name` must cover a name with at least two labels
(`*.com` is invalid).

## 4. `upstreams`

A group of interchangeable backends.

| Field | Type | Default | Required | Rule |
|---|---|---|---|---|
| `id` | string | none | yes | Valid identifier; unique. |
| `tenant` | string | none | yes | Valid identifier. Routes may only use upstreams of their own tenant. |
| `targets` | array of Target | none | yes | 1 to 1,024 entries; no duplicate addresses; total weight at most 65,536. |
| `balancing` | `"round_robin"`, `"least_connections"`, `"consistent_hash"`, `"strict_round_robin"` | `"round_robin"` | no | See below. |
| `hash_by` | `"client"`, `"path"`, `"uri"`, `{"header": name}`, `{"cookie": name}` or `{"query": name}` | `"client"` | no | What `consistent_hash` keeps on one target; only with it. See below. |
| `sticky` | Sticky | absent | no | Keeps each visitor on one target by a cookie. See "Sticky". |
| `health_check` | HealthCheck | absent | no | Active HTTP health check. |
| `passive_health` | PassiveHealth | absent (built in with several targets) | no | Circuit breaker. |
| `timeouts` | UpstreamTimeouts | defaults below | no | |
| `protocol` | `"http1"`, `"h2c"` or `"h2"` | `"http1"` | no | `http1`: HTTP/1.1 (WebSocket upgrades work). `h2c`: HTTP/2 without TLS, prior knowledge (gRPC backends), no upgrades. `h2`: HTTP/2 over TLS, for `https://` targets only; the application has to agree to it in the handshake (ALPN). Stay with `http1` unless the application needs HTTP/2, as gRPC does: on this side it brings no speed, and it costs memory and up to half as much CPU again for small answers ([BENCHMARKS.md](BENCHMARKS.md)). Active health checks always use HTTP/1.1. Each request has a connection of its own while it runs, kept for the next one, so a visitor who does not read an answer holds up nobody else; an application has to take as many connections as it gets requests at once (`limits.max_connections` bounds them). A request that the application says it has not looked at (a GOAWAY as it stops) goes out again. An application that wants the whole of an upload has to read it before it completes its answer: what is still on its way then is cut off, with `http1` too. With `h2c` and `h2`, gRPC-Web calls are translated to gRPC ([below](#grpc-web)). |
| `tls` | UpstreamTls | absent | no | How the applications behind `https://` targets are recognized. See "HTTPS targets". |
| `fallback` | string (upstream id) | absent | no | Takes the traffic while no target of this upstream may receive it. Must exist, differ from itself, belong to the same tenant and not have a fallback itself. |
| `limits` | UpstreamLimits | absent | no | Concurrency toward the upstream (backend isolation). See "UpstreamLimits". |

Balancing:

- `round_robin`: the targets take turns, by weight (smooth weighted round robin).
  With equal weights the target whose turn it is is compared with one other, and
  is passed over when it is clearly worse: it fails (5xx, broken off, no answer
  in time) in more of its recent requests, or its recent time to an answer times
  the requests waiting for one is more than twice the other's. What was measured
  fades within seconds, so it is asked again and its recovery is noticed. A
  target's first answer after a start, often slow because its caches are cold,
  does not count, and speeds are compared from the third answer on.
  Differences below 5 ms do not count. With different weights the shares are what
  the weights say.
- `least_connections`: fewest requests in flight relative to weight; ties rotate.
- `consistent_hash`: rendezvous hashing of the client address; a client stays on
  one target while it is available; weights scale each target's share. A target
  with at least 64 open requests, and more than one and a half times its fair
  part of all, passes new ones to the next target of the same client. To keep a
  session in memory use `sticky`, which load never moves.
  `hash_by` puts something else in the address's place, for targets that keep a
  cache or data of their own: the path (`"path"`), the path with its query
  (`"uri"`), or the value of a request header, a cookie or a query parameter
  (`{"header": "X-User"}`). A request without it goes by its client's address;
  TCP routes always do. The key is only as trustworthy as who sends it: it
  spreads load and is no access rule.
- `strict_round_robin`: the targets take turns whatever they answer and however
  long they take, as long as they are available.

What holds without any setting (ADR [G0019](adr/G0019-balancing-without-settings.md)):

- **Slow start.** A target that is added to a running upstream, or comes back
  after a failed health check or an ejection, gets a tenth of its share at first
  and all of it after 30 seconds. Not with `consistent_hash`, and not when there
  is no other target to take the rest.
- **Skipping what fails.** With several targets and no `passive_health`, one
  whose requests fail five times in a row is left out for 30 seconds, then for
  longer, two minutes at most. The last ones are never taken away: when all are
  out, they are tried all the same.
- **Going on.** A request for which no connection could be made goes to the next
  target, whatever its method and with its body: nothing of it was sent. Three
  targets are tried, up to eight while they refuse within a second. `502` when
  none could be reached.

### Sticky

`"sticky": {}` keeps a visitor on the target that answered first, by a cookie
the gateway sets. For applications that keep sessions in memory.

| Field | Type | Default | Rule |
|---|---|---|---|
| `cookie` | string | `gw_` and 8 hex digits made of the upstream's id | 1-64 letters, digits, `-`, `_`, `.`; not a cookie the application uses |
| `max_age_seconds` | integer | until the browser is closed | 1-31536000, from when the target was chosen |

- `balancing` chooses the target of a visitor without the cookie. A target that
  is unhealthy, ejected, unreachable or gone gives its visitors to another one,
  with a new cookie. So does a named target whose address changed.
- The value is a hash of the target's address, not the address. It grants
  nothing.
- The cookie is `HttpOnly`, `SameSite=Lax`, `Path=/`, and `Secure` when the
  visitor uses HTTPS. The application sees it too.
- It is never stored in the response cache, and is not set on answers with a
  5xx status or with `public` or `s-maxage` in `Cache-Control`.
- It has no effect on TCP routes and on routes with `waf` (a warning).

See ADR [G0017](adr/G0017-sticky-sessions.md).

### Target

| Field | Type | Default | Required | Rule |
|---|---|---|---|---|
| `address` | string | none | yes | `ip:port`, `[ipv6]:port`, `name:port`, `https://host[:port]` or `unix:/absolute/path`. Port must not be 0. IPs must be unicast (not unspecified or multicast). Names must be valid DNS names and not start with `*`; they are resolved by the control path, never per request. A `unix:` target is an HTTP server on a Unix domain socket (Linux and macOS): the path must be absolute, at most 107 bytes (the `sun_path` limit), without control characters or NUL, and not end in `/`. See "Unix socket targets" below. |
| `weight` | integer | `1` | no | 1 to 1,000. |

#### HTTPS targets

`{"address": "https://app.internal:8443"}` reaches the application over TLS 1.2
or 1.3; without a port it is 443. All targets of an upstream are `https://`, or
none. The certificate is always checked, and there is no setting that turns the
check off. Without a `tls` block it has to come from an authority the system
trusts, be valid now, and be for the host in the address (an IP address has to
be in the certificate as one).

`upstreams[].tls`:

| Field | Type | Default | Rule |
|---|---|---|---|
| `ca` | string (PEM) | the system's authorities | The authorities that sign the applications' certificates, trusted in place of the system's; at most 64 KiB, no private key. |
| `server_name` | string | the host in the address | The name to ask for (SNI) and to find in the certificate. An IP address is allowed. |
| `pins` | array of strings | empty | At most 16 `sha256:<64 hex digits>`: the SHA-256 of the only certificates accepted, whatever their names and dates. For a self-signed certificate. Not together with `ca`. |
| `client_certificate` | object | absent | `cert_path` and `key_path` (absolute, PEM): what the gateway shows to an application that asks who it is. Changed files are picked up like those of `certificates`. |

The fingerprint of a certificate for `pins`:

```
openssl s_client -connect app.internal:8443 </dev/null 2>/dev/null | openssl x509 -outform der | sha256sum
```

Take it on the application's own machine: whoever answers this command is who
will be trusted.

- A handshake counts as connecting: `timeouts.connect_ms` covers it, a failed
  one goes to the passive breaker and to the next target like a refused
  connection, and a visitor sees the gateway's own error page, never the reason.
  The reason is in `check_error` of the target (`GET /upstreams/<id>`, the
  panel) and in the log when the upstream has a health check; without one, in
  the log at level `debug`.
- Nothing falls back to a connection without TLS.
- The `Host` sent to the application is the visitor's, as always; `server_name`
  only decides the certificate. An application that is another site needs its
  own name: set `Host` in the route's `request_headers`.
- A connection is kept and used again only for the same address and name. Two
  names of one upstream that lead to the same address are one target, by the
  name written first.
- A certificate is looked at on every full handshake. Requests resume TLS
  sessions for up to an hour, so an application whose certificate has expired
  can go on answering that much longer, and on a connection that is in use all
  the time for as long as that one lasts; a health check notices at once.
- The system's authorities are read once, when the first upstream that trusts
  them is applied. After adding or removing one there, restart the gateway.
- With a `client_certificate`, only an owner may change the upstream's targets,
  `tls` and `health_check.port` in the panel.
- UDP routes, TCP routes without `tls`, the WAF hop and `fpm` take no `https://`
  target.

See ADR [G0018](adr/G0018-https-to-applications.md).

#### Unix socket targets

`{"address": "unix:/run/app/app.sock"}` sends HTTP/1.1 (or h2c with
`protocol: "h2c"`) to a server listening on that socket. Everything else works
as for TCP targets: weights and balancing, active health checks (the probe
connects to the socket; its default `Host` is `localhost`, and `health_check.port`
is refused for an upstream with a socket target), the passive breaker, the
one retry on a refused connection, metrics and the access log. The target is
named `unix:/path` in the `target` metric label, the `target_addr` access
field and the `GET /upstreams/<id>` readback. The gateway's account must be
allowed to open the socket; `SupplementaryGroups=` in a drop-in of its unit
gives it the socket's group. `X-Forwarded-For`, `X-Real-IP` and
`Forwarded` carry the client address, never the socket path, and the request's
`Host` is passed on unchanged (unless the route's `request_headers` set it).

Limits: TCP and UDP routes connect to addresses only, so a document whose
`tcp_routes` or `udp_routes` use an upstream with a `unix:` target is refused
with a message naming the target. The Docker provider reads container addresses
from networks and does not produce socket targets. `--proxy from=unix:/path`
accepts one. On platforms without Unix sockets validation refuses `unix:`
targets. A configuration writer who is not an owner cannot add or change a
`unix:` target: the admin panel's guard treats it like a PHP-FPM socket (a host
path), and no one may point it into the gateway's own runtime or data
directories.

#### gRPC-Web
<a id="grpc-web"></a>

A browser cannot speak gRPC: scripts can neither ask for HTTP/2 nor read
trailers. They use gRPC-Web. A `POST` with the content type
`application/grpc-web` or `application/grpc-web-text` (each also with a form,
`+proto`) that goes to an upstream with `protocol` `h2c` or `h2` is translated;
there is no setting:

- to the target: the content type becomes `application/grpc` with the same form,
  `te: trailers` is set, `Accept` is dropped, and the text form's base64 is
  decoded (padding inside it is allowed, as clients encode piece by piece);
  base64 that is none, or is cut off, is `400`;
- to the client: the content type becomes the one it asked for in `Accept`
  (without one, that of its call), and the trailers are the last message (flag
  `0x80`). `grpc-status`, `grpc-message` and `grpc-status-details-bin` that a
  target sends as headers move there too, so that a script on another origin can
  read them without `expose_headers`. An answer that is not gRPC, such as an
  error page, is not changed.

Messages are passed on as they arrive and are not opened. The body limit counts
the decoded bytes. Gateway answers (`401`, `429`, `502` and so on) are plain
HTTP answers; gRPC-Web clients map the status. An `http1` upstream gets the
calls as they came. A `waf` engine is asked over HTTP/1.1 before the
translation, so it sees what the browser sent (base64 in the text form). The
rules of a route see the content type the browser sent as well: a condition or
a rule about `application/grpc` does not hold for `application/grpc-web`, so
name both. A `mirror` gets the translated call. gRPC and gRPC-Web answers are never
compressed by the gateway: gRPC compresses its messages itself.

### HealthCheck (`health_check`)

While an upstream has a health check, a target receives traffic only after it
passed `healthy_threshold` consecutive checks.

| Field | Type | Default | Required | Rule |
|---|---|---|---|---|
| `path` | string | none | yes | Valid path (see "Path rules"). |
| `host` | string | absent (the target address) | no | Valid host pattern. Host header sent with the check. |
| `port` | integer | absent (the target's port) | no | Port checked instead of the target's. |
| `interval_ms` | integer | `5000` | no | 100 to 3,600,000. |
| `timeout_ms` | integer | `2000` | no | At least 50 and not longer than `interval_ms`. |
| `healthy_threshold` | integer | `1` | no | 1 to 100. |
| `unhealthy_threshold` | integer | `2` | no | 1 to 100. |
| `expect_status` | integer or string | absent (200 to 399) | no | Statuses of a healthy answer from 200 to 599: `200`, `"2xx"`, `"200-299, 401"`; at most 16. |
| `expect_body` | string | absent (any) | no | 1 to 256 bytes, compared letter by letter. The answer's first 64 KiB must contain it: an application that sends its error page with `200` is found out. |

A target that fails says why as `check_error` in the status, such as `answered
200 without the text in expect_body`.

### PassiveHealth (`passive_health`)

A target whose requests fail `max_failures` times in a row (connection refused
or reset, no response headers in time, a broken response) gets no traffic for
`ejection_seconds`. Then one trial request is let through: success closes the
breaker, failure ejects again for twice as long (at most 64 times
`ejection_seconds`, capped at one hour). While a trial has no outcome, another
one goes out after a second, the next after two more, then four, up to a
minute. A request with a body is a trial only where no other request came for a
second, and keeps nobody else waiting before the target has all of the body:
when that is, its client decides. HTTP status codes never count, nor does
the end of a kept connection after which the request is sent once more
([`retry`](#retrypolicy-retry)), a request whose body the client broke off, or
one that ran out of `timeouts.total_ms` after a queue, other targets or a slow
client had taken most of that time.

Without this block an upstream with several targets has a breaker of its own
with the defaults below, which leaves the last target in place and never ejects
for more than two minutes. The block is for other numbers, and for a breaker
that also refuses requests (`503`) when every target is out.

| Field | Type | Default | Rule |
|---|---|---|---|
| `max_failures` | integer | `5` | 1 to 100. |
| `ejection_seconds` | integer | `30` | 1 to 3,600. |

### UpstreamLimits (`limits`)

How many requests one upstream may have at once across its targets, so one slow backend cannot take every connection of the gateway. A request takes its place before its first attempt and keeps it, over a second attempt too, until its response body has been read or dropped; an upgraded tunnel (WebSocket) keeps it until the tunnel closes. Connections of `tcp_routes` to the upstream count too, for as long as they are open. Each request in flight holds one upstream connection, with HTTP/2 applications too, so this caps the upstream connections. Over the limit a request waits in a bounded queue for at most `queue_timeout_ms`, and never beyond `timeouts.total_ms`; then **503** with `Retry-After` (a `tcp_routes` connection is closed). Other upstreams are not affected. The count survives reloads and a changed limit applies in place.

| Field | Type | Default | Rule |
|---|---|---|---|
| `protection` | string | absent | `off`, `standard` or `adaptive`: profile for the fields left unset here; beats `limits.protection` (see "Protection profiles"). |
| `max_connections` | integer | `0` (off), or the profile's | 0 to 1,000,000. |
| `max_queue` | integer | `0`, or the profile's | 0 to 1,000,000; needs `max_connections` (set here or by a profile). |
| `queue_timeout_ms` | integer | `1000` | 1 to 600,000. |

Refusals: `gateway_overload_rejections_total{kind="upstream_connections"}` (queue full) and `{kind="upstream_queue_timeout"}`. The web application firewall's hop upstream (section 11d) never inherits an application's limit.

Sizing. Off by default because any fixed limit costs something (measured on one core, raw data in [bench/results/2026-12-17-upstream-limits](../bench/results/2026-12-17-upstream-limits/)):
- A limit caps the upstream's throughput at about `max_connections` ÷ its response time: 512 places in front of a 50 ms application allow about 10,000 requests per second, whatever the gateway could do. Set it to at least your peak requests per second × the upstream's normal response time (plus headroom), so it binds only when the upstream slows down or traffic exceeds the plan.
- Below that, it turns backend overload into a queue in the gateway: a lower tail latency and less memory for many clients (at 4,096 keep-alive clients on one core, 512 lowered the p99 from 1.5 s to 0.5 s and memory by a quarter) for a higher median and about 12 % fewer requests served in that test.
- Long-lived requests (SSE, long polling, WebSockets) hold a place for their whole life: count them in.

### UpstreamTimeouts (`timeouts`)

| Field | Type | Default | Rule |
|---|---|---|---|
| `connect_ms` | integer | `5000` | 10 to 3,600,000. |
| `response_header_ms` | integer | `60000` | 10 to 3,600,000. Time from sending the request to receiving response headers. |
| `response_body_idle_ms` | integer | `300000` | `0` (off) or 10 to 86,400,000. Longest wait for the next piece of the response body once the gateway is ready for more. A target that sends nothing for that long is cut (the client's connection is closed, so it sees an incomplete body), counted as `gateway_upstream_errors_total{kind="timeout"}` and reported to passive health as a failure. Only the target's own silence counts: while a slow client is not reading, the gateway is not asking the target for more and the clock does not run. With the timeout on, passive health records a response's success when its body ends rather than at its headers. Five minutes leaves room for event streams (SSE) and long polls with a heartbeat; raise it or set `0` for streams that can be silent longer (gRPC server streams, for example). |
| `total_ms` | integer | `0` (off) | `0` or 10 to 86,400,000. Budget for one request from when it is handed to the upstream until its response headers, across every attempt: the connects, further attempts after a refused connect, sending the request body and waiting. Each attempt keeps its own `connect_ms` and `response_header_ms` inside it. When it runs out the client gets **504**, counted as `gateway_upstream_errors_total{kind="total_timeout"}` and reported to passive health; while the client is still sending its body the time is the client's (**408**, the target is not blamed). The response body is not covered (`response_body_idle_ms` governs it), so long downloads are never cut by it. |

## 5. `routes`

Matches HTTP requests and says what to do with them.

| Field | Type | Default | Required | Rule |
|---|---|---|---|---|
| `id` | string | none | yes | Valid identifier; unique. |
| `tenant` | string | none | yes | Valid identifier. |
| `listeners` | array of strings | none | yes | At least one; each must name an existing `http` or `https` listener (not `tcp` or `udp`). |
| `hosts` | array of strings | none | yes | 1 to 256 entries. Exact names or single-label wildcards (`*.example.com`), addresses (`192.0.2.1`, `[2001:db8::1]` in any spelling), or `*` alone: a catch-all for hosts no exact or wildcard route takes (it has no owner). |
| `path_prefix` | string | `"/"` | no | Matches on segment boundaries: `/api` matches `/api` and `/api/x`, not `/apix`. See "Path rules". |
| `path_exact` | bool | `false` | no | `path_prefix` must equal the whole path, and may end with `/` then. Exact paths are tried before prefixes of the same priority. |
| `path_regex` | string | absent | no | A regular expression the path must match as well as `path_prefix`; at most 1,024 bytes, not together with `path_exact`. See "Path expressions". |
| `priority` | integer (i32) | `0` | no | Higher wins among routes for the same host kind. |
| `headers` | array of HeaderMatch | `[]` | no | At most 8; all must match. See "HeaderMatch". |
| `query` | array of QueryMatch | `[]` | no | At most 8 query parameters; all must match. See "QueryMatch". |
| `methods` | array of strings | `[]` (every method) | no | At most 9 HTTP method names (letters, `-`, `_`), matched exactly after upper-casing (`HEAD` is not implied by `GET`). Among routes with the same host, priority, path and headers, one with methods is tried first; a request whose method it does not list goes on to the next route. |
| `middlewares` | Middlewares | none | no | See section 6. |
| `action` | RouteAction | none | yes | See "Actions". |
| `waf` | WafPolicy | absent | no | Requests go through the web application firewall first. See section 11d. |
| `limits` | RouteLimits | absent | no | Concurrency of the route (overload protection) and its largest request body. See "RouteLimits". |
| `retry` | RetryPolicy | absent | no | `forward` only. Retries of failed attempts. See "RetryPolicy". |
| `mirror` | MirrorPolicy | absent | no | `forward` only. A copy of sampled requests to a second upstream. See "MirrorPolicy". |

Uniqueness and ownership rules:

- Two routes may not share the same (listener, host, `path_prefix`, `path_exact`, `path_regex`, `priority`, `headers`, `query`, `methods`).
- A non-wildcard-`*` host belongs to one tenant: another tenant's route (or TCP route `sni`) naming the same host is rejected.
- A wildcard `*.parent` owned by one tenant must not cover an exact host owned by a different tenant.
- A host named by a route of the tenant `system` (the admin panel's own routes) is never answered by another tenant's `*` route, on any listener: a browser sends the panel's cookie to every port of its host. Such a request gets `404` unless a route of `system` takes it. A `*` route whose action is `redirect_https` still redirects it.
- A route that has middlewares must use a `forward`, `static`, `php`, `respond`, `redirect` or `ai` action; `redirect_https` routes cannot have middlewares.

### Path expressions (`path_regex`)

`"path_regex": "^/users/[0-9]+/orders$"` takes only paths of that form. The expression may match anywhere in the path unless it says `^` and `$`. It sees the path the other route rules see: no query string, repeated slashes as one, nothing after a `;`, percent-encoding read (`/caf%C3%A9` is `/café`); control characters and bytes that are not UTF-8 stay encoded, in capitals (`%0A`, `%FF`). An expression with any other `%XX` could never match and is refused; the message says what to write. `^/admin$` is not `/admin/`: write `^/admin/?$` for both. `(?i)` at the beginning ignores case.

- The syntax is that of Rust's `regex` and Go's `regexp`, without look-around and back-references: the time to match grows with the length of the path only, whatever the expression. `.`, `\d`, `\w` and `(?i)` mean ASCII.
- An expression whose tables would need more than 256 KiB, or all of a document together more than 32 MiB, is refused (those of `headers` included). So are expressions that together take too long to prepare, seconds instead of milliseconds: use smaller repetitions (`{1,100}`). On Kubernetes one namespace may use 4 MiB and a quarter of the time; its further routes are refused, those of others are not.
- **Order.** Among routes of the same priority the closer path wins. An expression is as close as the text it begins with after `^`, in whichever letter case (`(?i)`) (or `path_prefix`, if that is longer): `^/api/v[0-9]+/` comes before the prefix `/api` and after `/api/v2/orders`; `\.php$` comes after every prefix but `/`. So a rule for `/private` also holds for `/private/x.php`. Give the expression a `priority` to put it first.

### RouteLimits (`limits`)

How many requests of one route may be in flight at once. A request takes its place after the route's middlewares passed (requests they refuse never wait) and gives it back when its response body is sent or the client goes away; an upgraded tunnel (WebSocket) keeps it until the tunnel closes (so do the tenant's place under `max_in_flight_per_tenant`, the request's per-client slot and the connection's places in `max_connections_per_listener` and `max_connections`). Over the limit, a request waits in a bounded queue; when the queue is full, or the wait reaches `queue_timeout_ms`, it gets **503** with `Retry-After` (the wait rounded up to whole seconds, at least 1) and the gateway's error page. Other routes, also on the same upstream, are not affected. Waiting requests wait in their own connection's task: no task, timer or allocation per queued request. A route without `limits` (or with `max_in_flight` 0) has no counter at all.

| Field | Type | Default | Rule |
|---|---|---|---|
| `protection` | string | absent | `off`, `standard` or `adaptive`: profile for the fields left unset here; beats `limits.protection` (see "Protection profiles"). |
| `max_in_flight` | integer | `0` (off), or the profile's | 0 to 1,000,000. |
| `max_queue` | integer | `0`, or the profile's | 0 to 1,000,000; needs `max_in_flight` (set here or by a profile). `0`: over the limit is refused at once. |
| `queue_timeout_ms` | integer | `1000` | 1 to 600,000. |
| `max_request_body_bytes` | integer | absent (`limits.max_request_body_bytes` of the document) | 0 to 2^40. Largest request body of this route, larger or smaller than the document's limit; a larger one gets `413`. `0` takes no body. For `forward` and `php` routes. |

The count belongs to the route, across its listeners, and survives reloads: a lowered limit admits nobody new until enough requests admitted under the old one have finished; a raised one admits waiting requests at once. A limit turned on counts from the requests that arrive after it. Refusals are counted as `gateway_overload_rejections_total{kind="route_in_flight"}` (queue full) and `{kind="route_queue_timeout"}`.

### RetryPolicy (`retry`)

Retries of a forwarded request. Without it the gateway sends a request again in these cases only:

- **No connection could be made.** Nothing of the request was sent, so it goes to another target, whatever its method and with its body (three targets, up to eight while they refuse within a second). With a policy, `on_connect_failure`, `attempts` and the budget decide this for the requests the policy covers.
- **A kept connection ended before an answer.** The gateway keeps connections to a target for its next requests, for up to 90 seconds. Applications close them sooner (Node.js and Apache after 5 seconds without a request, gunicorn after 2), and that can cross with the next request. When a kept connection ends before the first byte of an answer, a request without a body and with an idempotent method (`GET`, `HEAD`, `OPTIONS`, `PUT`, `DELETE`) is sent once more, to the same target on a new connection. (Over HTTP/2 this can also happen after an interim answer, `1xx`, or a part of the headers: there the gateway learns of an answer only when its headers are complete.) This does not count as a failure of the target, takes neither an attempt nor budget from a policy, and gives the request no more time (`response_header_ms`, `total_ms`). If the new connection ends without an answer too, the client gets `502` and the target has failed. If it cannot be made, the request goes to another target, there on a new connection as well, so that without a policy it is sent twice at most. `POST`, `PATCH` and requests with a body are sent once, because the application may have acted on them: the client gets `502`.
- **An HTTP/2 target says that it has not looked at the request** (`GOAWAY`, `REFUSED_STREAM`). It goes out on another connection, whatever its method, and with its body as long as no more than 64 KiB of that have been sent.

With it:

- Only requests **without a body** and with a listed **idempotent** method are retried; a request with a body is never replayed, and POST and PATCH are refused in `methods`.
- A retry happens only **before anything of the response reached the client**: the response headers of the attempt are the gateway's own until it decides.
- Each retry picks another target when the upstream has one (the same target otherwise), and the upstream's circuit breaker, passive health and concurrency limit (`limits.max_connections`, held once for all attempts) apply to every attempt.
- The **budget** bounds retries per route: within each 10-second window, at most `budget_percent` of the route's retryable requests, or `min_retries_per_second` × 10, whichever is larger. A retry the budget refuses ends the request with the attempt's own answer.
- The wait before retry *n* is `backoff_ms` × 2^(n-1), at most `max_backoff_ms`, with jitter in its upper half, and never past the request's deadline.

| Field | Type | Default | Rule |
|---|---|---|---|
| `attempts` | integer | `2` | 2 to 5, the first included. |
| `methods` | array of strings | `["GET","HEAD","OPTIONS"]` | At least one of `GET`, `HEAD`, `OPTIONS`, `PUT`, `DELETE`. |
| `on_connect_failure` | bool | `true` | Retry when the target cannot be reached or closes the connection before answering. |
| `on_timeout` | bool | `false` | Retry an attempt that gave no response headers within `per_try_timeout_ms` (needs it). |
| `statuses` | array of integers | `[]` | At most 16; 429 or 500-599. The last attempt's answer is returned as it is. |
| `per_try_timeout_ms` | integer | absent (the upstream's `response_header_ms`) | 100 to 60,000; the shorter of the two applies. |
| `deadline_ms` | integer | absent | 100 to 300,000: all attempts together; the upstream's `total_ms`, when shorter, wins. |
| `backoff_ms` | integer | `25` | 0 to 5,000. |
| `max_backoff_ms` | integer | `250` | `backoff_ms` to 10,000. |
| `budget_percent` | integer | `20` | 1 to 100. |
| `min_retries_per_second` | integer | `3` | 0 to 1,000. |

A policy must retry something (`on_connect_failure`, `on_timeout` or `statuses`). Metrics: `gateway_retries_total{route, outcome}` with `connect`, `timeout`, `status` and `budget_exhausted`.

### MirrorPolicy (`mirror`)

A copy of sampled requests of a route goes to a second upstream, for testing a new version with real traffic. The client sees only the primary answer, which never waits for the copy: the copy is sent from a task of its own and its answer is read (at most 1 MiB) and thrown away.

- The upstream must belong to the route's tenant and differ from the route's own; its targets are operator configuration like any upstream's, so a request cannot choose where a copy goes.
- Copies never carry `Authorization`, `Cookie`, `Proxy-Authorization`, `X-Api-Key` or `X-Auth-Token`, nor the headers the route's own sign-in reads or sets (`api_key.header`, `consumer_header`, the headers of `jwt`, `introspection`, `oidc`, `ldap`, `client_certificate` and `forward_auth` that name the visitor), nor those in `exclude_headers`; the query string, and `Referer` with it, is dropped unless `include_query` (`Referer` always where `api_key.query_parameter` is set). They carry `X-Ployrix-Mirror: 1`, and a request that already has it is never mirrored (no loops). Forwarding headers the client sent (`X-Forwarded-*`, `X-Real-IP`, `Forwarded`, under any `_` spelling) are not copied: the copy carries the client's address as the gateway resolved it in `X-Forwarded-For` and `X-Real-IP`. A route behind the WAF (`waf` on) cannot be mirrored: copies leave before the WAF judges the request. A mirrored body must arrive within 30 seconds (else 408).
- By default only `GET` and `HEAD` are copied, without a body. Writes need `allow_writes`; bodies need `body` and a known length within `max_body_bytes` (the primary request's body is then read before it is sent; a larger or unknown-length body is not mirrored).
- Copies in flight are capped by `max_in_flight`; more are dropped and counted.

| Field | Type | Default | Rule |
|---|---|---|---|
| `upstream` | string | none (required) | An upstream of the route's tenant, not the route's own. |
| `percent` | integer | none (required) | 1 to 100: share of the matching requests copied (an even spread). |
| `methods` | array of strings | `["GET","HEAD"]` | `GET`, `HEAD`, `OPTIONS`; `POST`, `PUT`, `PATCH`, `DELETE` with `allow_writes`. |
| `allow_writes` | bool | `false` | Confirms that the mirror receives writes. |
| `body` | bool | `false` | Copy request bodies of a known length. |
| `max_body_bytes` | integer | `65536` | 1 to 1,048,576. |
| `include_query` | bool | `false` | Keep the query string in copies. |
| `exclude_headers` | array of strings | `[]` | At most 64 lower-case header names, never copied. |
| `timeout_ms` | integer | `2000` | 100 to 30,000 per copy. |
| `max_in_flight` | integer | `32` | 1 to 1,024. |

Metrics: `gateway_mirror_requests_total{route, outcome}` with `sent`, `failed`, `timeout`, `dropped_busy` and `skipped` (a body it could not copy).

### QueryMatch (`query`)

`{"name": "v", "value": "2"}` matches `/page?v=2`. Name (1-128 bytes) and
value (at most 256) are written decoded: `a b` matches `a+b` and `a%20b`. Case
counts in both. Without `value` the parameter must be there without one
(`?debug`). A parameter sent more than once matches with any of its values.

Do not protect something with a query condition alone: applications read
queries in different ways (other separators, other names for the same
parameter), and a request that does not match goes on to the next route.

### HeaderMatch (`headers`)

Request header conditions: the name (case-insensitive) must carry exactly
`value` (case-sensitive), or a value the expression `regex` is found in. Among
routes with the same host, priority and prefix, the one with more conditions is
tried first, then the one with more exact ones.

| Field | Type | Rule |
|---|---|---|
| `name` | string | HTTP header name (token characters, at most 64). Not duplicated within the route. `host`, `connection`, `transfer-encoding`, `content-length`, `te` and `upgrade` cannot be matched. |
| `value` | string | 1 to 256 printable ASCII characters (0x20-0x7e). This or `regex`. |
| `regex` | string | A regular expression of 1 to 1,024 bytes, such as `"(?i)bot\|crawler"`. It may match anywhere in the value unless it says `^` and `$`. Syntax and memory are those of "Path expressions"; both kinds count together. |
| `joined` | bool | A header sent on several lines matches when one of them does. With `true` its lines are one value, with `, ` between them, as NGINX reads them: the import of an NGINX configuration writes it. Left out it is `false`. |

A value longer than 8 KiB matches no expression. Do not keep anybody out with a
header condition alone: a request that does not match goes on to the next
route, and the client writes its headers itself. A proxy in front that sets such a
header has to replace what the client sent, not add to it.

### Actions

`action` is an object tagged by `type` (snake_case). Unknown fields are rejected.

#### `{"type": "forward"}`

Proxy to an upstream of the same tenant.

| Field | Type | Default | Required | Rule |
|---|---|---|---|---|
| `upstream` | string | none | yes | Must exist and belong to the route's tenant. |
| `rewrite` | PathRewrite | absent | no | Changes the path sent upstream; the query is kept. |

PathRewrite is tagged by `type`:

- `{"type": "replace", "path": "/maintenance"}`: every request goes to this fixed path (for example a maintenance or suspension page).
- `{"type": "replace_prefix", "with": "/"}`: the route's `path_prefix` is replaced by `with`. With prefix `/api`, `with: "/"` sends `/api/x` as `/x` (strip prefix) and `with: "/v1"` sends it as `/v1/x`. The removed prefix goes upstream in `X-Forwarded-Prefix`.

- `{"type": "replace_regex", "regex": "^/api/v([0-9]+)/(.*)$", "with": "/$2/v$1"}`: the first place `regex` is found in the path is replaced by `with`; `/api/v2/users` goes as `/users/v2`. A path without it goes as it is.

The target of the first two (`path` or `with`) must follow the path rules,
except that it may end with `/` (for example `/v2/`).

For `replace_regex`:

- `regex` follows the rules of `path_regex` ([Path expressions](#path-expressions-path_regex)) and sees the path the same way: with its escapes read. It has at most 32 parts in brackets.
- In `with`, `$1` or `${1}` is the first part in brackets, `${name}` a named one (`(?P<name>…)`), `$0` all of what was found, and `$$` a `$`. Write `${1}0` where a digit follows. `with` has at most 1,024 bytes and none of `?`, `#`, `%`, `;`, `\`, `<`, `>`, `` ` ``.
- Parts are put back as the client sent them: `%20` stays `%20`.
- The new path begins with one `/`, whatever `with` begins with. One with a `.` or `..` segment is answered 400, one over 64 KiB 414.
- A path the expression is found in may be only so long, as following its parts takes time; a longer one is answered 414. The more an expression has to follow, the less it takes: `^/api/v([0-9]+)/(.*)$` paths of 33,000 bytes, one with hundreds of states a few thousand.

#### `{"type": "redirect_https"}`

Redirect to the same host and path over HTTPS.

| Field | Type | Default | Rule |
|---|---|---|---|
| `status` | integer | `308` | One of 301, 302, 307, 308. |

This action cannot have middlewares.

#### `{"type": "redirect", "to": "https://..."}`

Redirect to one fixed absolute URL, for example one path of a host to a file
on a code host:

```json
{"id": "get-gateway", "tenant": "site", "listeners": ["web", "websecure"],
 "hosts": ["get.example.com"], "path_prefix": "/gateway", "path_exact": true,
 "action": {"type": "redirect", "to": "https://github.com/example/gateway/raw/main/install.sh"}}
```

| Field | Type | Default | Rule |
|---|---|---|---|
| `to` | string | none (required) | An absolute `https://` or `http://` URL (lower-case scheme), at most 2,048 bytes. The host is a lower-case DNS name (no `_`), an IPv4 address or a bracketed IPv6 literal, with an optional port 1-65535; then any path, query and fragment. Printable ASCII only (percent-encode the rest): no spaces, control characters or backslashes, and no user name or password before the host. |
| `status` | integer | `302` | One of 301, 302, 307, 308. 307 and 308 keep the request method and body. 301 and 308 are kept by browsers: use them once the target is final. |
| `keep_query` | bool | `false` | Appends the request's query string to `to` (after `&` when `to` has a query of its own). Refused when `to` has a fragment. |

The target is the document's, never the request's: the path, the host and
any header of the request are ignored, and only the query string, with
`keep_query`, is added, after the URL's own host and path. The route cannot be
used as an open redirect. The answer has no body. Middlewares apply (access
checks, `response_headers`, `security_headers`); `response_headers` may not name
`Location`. To send a whole host to another origin with its paths, use the
`redirect` middleware instead.

#### `{"type": "ai"}`

The AI Gateway's OpenAI-compatible API, answered by the gateway itself over the
providers of `ai_gateway` (section 11c). Below the route's `path_prefix`, with
or without `/v1`: `POST /chat/completions`, `POST /embeddings`,
`GET /models` and `GET /models/{name}`; other paths 404, other methods 405.

| Field | Type | Default | Rule |
|---|---|---|---|
| `models` | array of strings | `[]` (every model of the route's tenant) | At most 256 names of `ai_gateway.models`, each visible to the route's tenant. |

The route needs `middlewares.api_key`, `jwt`, `introspection`, `oidc` or `ldap` (an
open AI endpoint spends the operator's money for anyone); `cache` and
`compress` are refused. Needs the `ai_gateway` module and a build with the
`ai-gateway` cargo feature (a preview: not in the default features, so not in
the beta binaries and images; without it the action is refused, see section 11c).

#### `{"type": "respond", "status": 503}`

Answer with this status and its reason phrase (for example 500 for a
Kubernetes route whose backends do not resolve).

| Field | Type | Required | Rule |
|---|---|---|---|
| `status` | integer | yes | 200 to 599, but not a redirect status (301, 302, 303, 307, 308): a `respond` answer has no `Location`, so use the `redirect` action. A document stored by an earlier release with one still loads, with a warning. |
| `body` | string | no | Plain text sent instead of the reason phrase (`text/plain`, at most 1024 bytes). An error status with a body is sent as it is: no error page replaces it. A route whose `ai` action a build without the AI gateway leaves out answers this way (503, "this route needs a module that is not in this build"). |

#### `{"type": "static", ...}`

Serves files under `root`, addressed by the full request path (`root`
semantics, like Nginx). Nothing outside `root` is reachable: paths are resolved
beneath an open directory handle, so neither `..` nor a symbolic link can leave
it. Hidden files (a path segment starting with `.`) are never served,
`/.well-known/` excepted. Neither are, on any static or PHP site and whatever
the index, fallback or request spelling (case, percent-encoding, trailing dots
and spaces): PHP sources (`.php` and its variants `.php3`–`.php8`, `.phps`,
`.pht`, `.phtml`, `.phar`, `.inc`, `*.php.bak`, `.user.ini`; a PHP site runs
`.php` scripts in PHP-FPM instead), private keys and key stores (`.pem`,
`.key`, `.p12`, `.pfx`, `.jks`, `.keystore`, `.ppk`, `.kdbx`, `id_rsa`…;
certificates such as `.crt` are served), databases and dumps (`.sqlite`,
`.db`, `.sql`, `*.sql.gz`, `.dump`, `.mdb`, `.rdb`…), editor and backup copies
(`.bak`, `.old`, `.orig`, `.save`, `.swp`, `.tmp`, `name~`, `#name#`), logs
(`.log`), environment and secret files (`*.env`, `web.config`, `php.ini`,
`secrets.*`, `credentials.*`). A symbolic link in the last path component is
judged by what it points to (every name along the chain), so
`logo.png -> wp-config.php` is refused too; links inside a directory path are
followed only beneath `root`. These answer 404, with no single-page fallback.
The fields sit next to `type`.

| Field | Type | Default | Required | Rule |
|---|---|---|---|---|
| `root` | path | none | yes | Absolute, at most 1,024 bytes, without `.` or `..` parts. |
| `index` | array of strings | `["index.html"]` | no | At most 8 files tried in order for a directory; each a plain, visible file name (1-255 characters, no leading `.`, no `/`, `\`, NUL or control characters). |
| `fallback` | string | absent | no | Served with status 200 when nothing matches (single-page apps, e.g. `/index.html`). Without it a miss is 404. Must follow the path rules. |
| `cache_control` | string | absent | no | `Cache-Control` sent with every file; 1 to 256 printable ASCII characters. |

A file that is asked for eight times within a second is kept open, a small one
also in memory, and with `compress` its compressed forms too. This needs no
setting. An edited, replaced or deleted file still shows with the next request
(on a network share within a second), and so does a symbolic link below `root`
that is switched to another folder.
These changes take up to a second to show: a `root` that leads through a link
(`/srv/site/current/public`) which is switched to a new release, a folder that is
moved away with another put in its place, a folder that was missing (on a slow
network share it can take a little longer), and a new file that goes before the
one found so far (`index.html` where `index.php` answered).

A link on the way to `root` is followed when root made it, or when it belongs to
the same account as the folder it leads to. Otherwise the site answers 404 and
the log says why: who may write the folder a site is in could lead it to the
files of other accounts. `namei -l /srv/site/current` shows both owners, and
`chown -h` changes that of a link (noticed within ten seconds). PHP remembers for itself where a link led, for
up to two minutes (`realpath_cache_ttl`): reload PHP-FPM after a switch.

A folder on storage that does not answer (a network share whose server is gone)
gives 503 after five seconds, and the log says so. The same holds for a share that
stops answering later, and for one that is mounted below `root`: what the root's
own storage holds is served as ever. All that is mounted below one `root` counts as
one storage, though: when one of two shares there does not answer, files on the
other get 503, too. Give each a route with a `root` of its own if that matters.
Sites on other storage do not notice. Sites on the same share do when all of it
stops, and one file that takes very long can make a share that is otherwise quiet
count as silent for up to ten seconds. A change of the configuration waits for
such a folder five seconds at most, and later changes wait for their turn. When
the share is mounted anew, the site is back within about ten seconds, however long
it was silent: the gateway notices that something else is mounted there. What asked
the old share may wait for ever, though, and holds threads. So this works a few times
only while they wait: `umount -f` before `umount -l`, ending the program behind a FUSE
share, or a restart of the gateway frees them.
Files on a share are looked for by threads of their own, which costs a little more
for each request than on a local disk.

The other files a configuration names (certificates and keys, `errors.dir`, the
`geoip` databases, block lists) have five seconds to be read as well. A change that
names one on storage that does not answer is refused with an error that says so.
Such a file is tried again after ten seconds, three times, and at once when something
else is mounted there. When a link on the way leads to the storage, the gateway does
not see the last: restart it if the file stays refused although it can be read.

On file systems of Windows (FAT, NTFS, SMB shares) a path with a short name
(`/BACKUP~1.GZ`) is 404: it would get around the rules for hidden and secret files.

To change a file on a live site, write the new one beside it and rename it into
place, as deployment tools do. A file that is overwritten or cut in place while
it is being sent reaches that visitor mixed or short, as with any web server.

#### `{"type": "php", ...}`

A PHP site: existing `.php` files run in PHP-FPM over FastCGI (PHP never runs in
the gateway); other files are served like a static site; anything else goes to
the front controller. The fields sit next to `type`.

| Field | Type | Default | Required | Rule |
|---|---|---|---|---|
| `root` | path | none | yes | Document root as the gateway sees it; same rules as the static `root`. |
| `fpm` | string | none | yes | `unix:/run/php/fpm.sock` (absolute path, at most 107 bytes after `unix:`) or `host:port`. The gateway's account must be allowed to open the socket: a packaged PHP-FPM lets only its distribution's web server do so (group `www-data` on Debian and Ubuntu: `SupplementaryGroups=` in a drop-in of the gateway's unit; for a socket of the group `root`, as on Fedora and Red Hat, `listen.acl_users` in PHP-FPM's pool). |
| `fpm_root` | path | absent (uses `root`) | no | Document root as PHP-FPM sees it (`SCRIPT_FILENAME`); absolute, at most 1,024 bytes. |
| `index` | array of strings | `["index.php", "index.html"]` | no | Same rules as static `index`. |
| `front_controller` | string | absent | no | Script that handles paths with no file (e.g. `/index.php`); path rules apply and it must end with `.php`. Without it a miss is 404. |
| `no_php_under` | array of strings | `[]` | no | At most 32 path prefixes where `.php` files are never run (uploads); path rules apply. |
| `cache_control` | string | absent | no | As for static sites. |
| `timeout_ms` | integer | `60000` | no | 1,000 to 3,600,000. Longest wait for PHP's response headers. |
| `max_connections` | integer | absent | no | 1 to 4,096; at most the pool's `pm.max_children`. When set, connections to PHP-FPM are kept open and reused (FastCGI keep-conn) and requests beyond it wait. Unset: a new connection per request and no limit here. Routes using the same `fpm` address must set the same value. |

### Path rules

`path_prefix`, `bypass_paths`, rewrite targets, health-check `path`, static
`fallback`, `front_controller` and `no_php_under` entries share these rules:
start with `/`; at most 1,024 characters; printable ASCII without `?`, `#`, `%`
or `\`; no `.` or `..` segments; must not end with `/` (except the single path
`/`).

A request's path is compared with its percent-encoding read: a route for
`/@admin` also takes `/%40admin`. The application gets the path as the client
wrote it.

**Paths through a PHP script.** `/index.php/private/x` is `/private/x` to an
application with a front controller, and `/blog/index.php/private/x` is
`/blog/private/x`. The gateway cannot know how the application reads it, so such
a request goes to the closest of the routes for these paths and for the script
that has the access rules of all of them: a password, address list, firewall or
other check on any one of them holds (rate limits and the cache are those of the
route it goes to). When none has them all, the answer is 404. If
a site needs such addresses and its routes have different rules, give the route
that should serve them the rules of the others too. A route that takes the path
as it is written (`/remote.php` beside a `/` with a password) stays open.

- The script runs whatever follows it, so its own rules hold too: a route for
  `\.css$` does not open `/admin.php/x.css`. Only a route that names the script
  (`/index.php/s`, or an expression that begins so) goes before them. An
  expression for several scripts (`^/(remote|public)\.php/`) names none of them:
  write one route for each script.
- A script in a folder, `/blog/index.php/private/x`, may also be the front
  controller of the whole site. The rules for `/private` hold when the folder's
  route goes to the same application as `/` (the same upstream or address, or
  document roots one inside the other). A folder with an application of its own
  has its own paths. So an expression that refuses files of the whole site
  (`\.(sql|bak|log)$`) also refuses `/cloud/remote.php/dav/files/u/x.sql` when
  `/cloud` goes to the application of `/`; a route for `/cloud/remote.php`
  opens it.
- A path no route takes as it is written is 404, also when one takes what
  follows the script. Of several scripts in one path up to four are looked at;
  more are 404.
- Two rules are the same when their settings are, whatever the order of the
  addresses, countries or users. Give two routes the same password hashes, not
  new ones of the same passwords: bcrypt makes each different. Of a firewall
  policy the `paranoia` of a blocking one counts, and a higher one has the lower.

## 6. Route `middlewares`

Checks and changes applied to matched requests, in the gateway's phase
order: access checks (IP deny list, IP allow list, country filter, network filter, rate limit by address,
login guard, redirect; reorderable with `order`), basic auth and API
authentication (`api_key`, `jwt`, `introspection`, `oidc` or `ldap`), scopes, rate
limits by consumer, key or subject and quotas, the in-flight limits, the
cache, request headers, the WAF and the upstream, response headers, the
browser cache, compression, then error pages, CORS and security headers. See
[admin/MIDDLEWARE_ORDER.md](admin/MIDDLEWARE_ORDER.md). The object is omitted
when empty. All keys are optional.

| Key | Type | Default |
|---|---|---|
| `ip_denylist` | array of strings | `[]` |
| `ip_allowlist` | array of strings | `[]` |
| `order` | array of `ip_denylist`, `ip_allowlist`, `countries`, `rate_limit`, `login_guard`, `redirect`: these access checks run first, in this order; the others follow in that canonical order. Each set on the route, not disabled, once | `[]` |
| `disabled` | array of middleware names (`compress`, `cache`, `basic_auth`, ...): kept in the document, not run. Each set on the route, once; the route must stay valid without them | `[]` |
| `countries` | Countries | absent |
| `rate_limit` | RateLimit | absent |
| `redirect` | OriginRedirect | absent |
| `basic_auth` | array of BasicAuthUser | `[]` |
| `request_headers` | object (name to value) | `{}` |
| `response_headers` | object (name to value) | `{}` |
| `compress` | bool | `false` |
| `cache` | CachePolicy | absent |
| `browser_cache` | BrowserCache | absent |
| `security_headers` | SecurityHeaders | absent (the document's `security_headers`, else none) |
| `login_guard` | LoginGuard | absent |
| `errors` | ErrorPages | absent |
| `client_certificate` | ClientCertificate | absent |
| `api_key` | ApiKeyAuth | absent |
| `jwt` | JwtAuth | absent |
| `introspection` | JwtAuth (provider = an introspection provider) | absent |
| `oidc` | OidcAuth | absent |
| `ldap` | LdapAuth | absent |
| `forward_auth` | ForwardAuth | absent |
| `cors` | Cors | absent |
| `quota` | Quota | absent |

Middlewares apply to `forward`, `static`, `php`, `respond`, `redirect` and `ai`
routes, not to `redirect_https`. `cache` additionally needs a `forward` or `php` action;
`browser_cache` a `forward`, `static` or `php` action.

### `ip_allowlist`

Client addresses or CIDR ranges allowed (`10.0.0.0/8`, `2001:db8::1`); others
get 403. The client is the connection's peer address, or, behind a listener's
`trusted_proxies`, the address they forward (see SECURITY.md, "Trusted
proxies"). At most 256 entries, each
a valid IP or CIDR (same CIDR rules as `trusted_proxies`).

### `ip_denylist`

Client addresses or CIDR ranges refused with 403, in the form and number of
`ip_allowlist`. It wins over the allow list in every order. On a listener that
does not see its clients' addresses it matches nobody (a warning).

```json
"middlewares": {"ip_denylist": ["203.0.113.0/24"], "ip_allowlist": ["203.0.0.0/8"]}
```

### `cors`

Which other websites' scripts may read this route's answers.

```json
"middlewares": {"cors": {
  "allow_origins": ["https://app.example.com", "https://*.shop.example"],
  "allow_methods": ["GET", "PUT"],
  "allow_headers": ["Content-Type", "Authorization"],
  "allow_credentials": true}}
```

| Field | Type | Default | Rule |
|---|---|---|---|
| `allow_origins` | array of strings | required | 1-64 entries: an origin as browsers send it (`https://host[:port]`, no path, no default port), `https://*.example.com` (every subdomain at any depth, not `example.com` itself), or `*` alone. `null` is refused. |
| `allow_methods` | array of strings | `["GET", "HEAD", "POST"]` | at most 16, upper case, not `CONNECT` or `TRACE`; or `*` |
| `allow_headers` | array of strings | `[]` | at most 64 request header names; `*` is any but `Authorization` |
| `expose_headers` | array of strings | `[]` | at most 64 response headers scripts may read besides the basic ones, or `*` |
| `allow_credentials` | bool | `false` | cookies and other credentials may be sent; not with `*` in any list |
| `max_age_seconds` | integer | `600` | 0-86400: how long browsers keep the answer to a preflight |

- The gateway answers preflight requests (204, or 403 for a site that is not
  listed) after the route's access checks and before authentication. They need
  no `OPTIONS` in the route's `methods` and never reach the application. A
  preflight for a request that another route without `cors` would take gets no
  permission from this one: that route's application answers it, or the gateway
  with 404. It names custom headers but not their values, so a route
  matched by `headers` never answers one; the route without that condition
  does, and listing the header in its `allow_headers` permits such requests.
- The application's `Access-Control-*` headers are replaced on every answer,
  and the gateway's own refusals carry the policy too. `response_headers` may
  not set these headers beside `cors`.
- `Vary: Origin` is added unless the policy is `*`.
- It is no access control: requests of other websites still reach the
  application, and it does not apply to WebSocket connections.
- A wildcard on a domain where others can register names (`https://*.github.io`)
  allows all of them.
- An `http://` origin with `allow_credentials` is a warning.

See ADR [G0015](adr/G0015-cors-and-deny-lists.md).

### `countries`

Allows or blocks clients by country (needs the top-level `geoip` database and
the gateway's `geoip` feature, on by default). The client is the same address
the IP allow list and the rate limit see. A refused client gets 403 through the
usual error pages (the route's `errors`, or the built-in branded page), before
the rate limit and without reaching the upstream.

```json
"middlewares": {"countries": {"allow": ["IT", "TR"], "deny": ["IN"]}}
```

| Field | Type | Default | Rule |
|---|---|---|---|
| `allow` | array of strings | `[]` | ISO 3166-1 alpha-2 codes, two upper-case letters (`"IT"`); at most 300, no duplicates. When not empty, only these countries pass. |
| `deny` | array of strings | `[]` | Same rules. These countries never pass; `deny` wins. A code cannot be in both lists. |
| `unknown` | `"allow"` or `"deny"` | `"deny"` when `allow` is not empty, otherwise `"allow"` | What happens to an address without a country: private, loopback, link-local, unlisted or reserved addresses, and IPv6 clients of an IPv4-only database. |

At least one of `allow` and `deny` must have an entry. A route that uses
`countries` needs the top-level `geoip`; without it the document is refused.
Lookups read only the two-letter code from the database and allocate nothing.

Metric: `gateway_country_blocked_requests_total{route,country}` counts refused
requests; `country` is the two-letter code or `unknown` (at most 26 x 26 + 1
values per route).

### `asn`

Allows or blocks clients by the operator of their network: a provider or a
hosting company, named by its AS number. Works like `countries`, right after
it, and needs `geoip.asn_database`.

```json
"middlewares": {"asn": {"deny": [64496, 64511]}}
```

| Field | Type | Default | Rule |
|---|---|---|---|
| `allow` | array of integers | `[]` | AS numbers, 1 to 4294967295; at most 1,024, no duplicates. When not empty, only these networks pass. |
| `deny` | array of integers | `[]` | Same rules. These networks never pass; `deny` wins. A number cannot be in both lists. |
| `unknown` | `"allow"` or `"deny"` | `"deny"` when `allow` is not empty, otherwise `"allow"` | What happens to an address of no known network: private, loopback, link-local and unlisted addresses. |

At least one of `allow` and `deny` must have an entry. To refuse a network on
every route, use the top-level `blocklist`.

Metric: `gateway_asn_blocked_requests_total{route,asn}`; `asn` is a number the
route denies, `other` (a network that is not allowed) or `unknown`.

### `rate_limit`

Token bucket per client address: `average` requests per `period_seconds`, bursts
up to `burst`. Excess requests get 429.

| Field | Type | Default | Rule |
|---|---|---|---|
| `average` | integer | none (required) | 1 to 1,000,000. |
| `burst` | integer | none (required) | 1 to 1,000,000. |
| `period_seconds` | integer | `1` | 1 to 3,600. |
| `key` | string | `ip` | What a bucket belongs to: `ip` (the client address, IPv6 by /64), or, on routes with API authentication (section 11b), `consumer` (the consumer id, or the namespaced subject of a token that maps to no consumer), `api_key` (the key id; only with `api_key`) or `subject` (as `consumer`; not with `api_key`). Requests without that identity are not limited by it. Written back only when not `ip`. |

The same algorithm (GCRA) serves every key; at most 65,536 keys are tracked per
route (idle keys are swept when the table is full, at most once a second; keys
arriving while it stays full are still limited: they share 1,024 buckets,
chosen by a hash seeded per process, so one late key cannot spend the allowance
of every other one). A keyed limit answers 429 with
`Retry-After` (seconds, at least 1) and `RateLimit-Policy: "route";q=<average>;w=<period>`
plus `RateLimit: "route";r=0;t=<seconds>`. A route's limiter keeps its state
when the document changes while the route (tenant and id) and its `rate_limit`
settings stay the same, so applying a document does not hand every client a
fresh allowance; a changed `rate_limit` or a new route starts empty. Consumers'
own limits (section 11b) are kept the same way.

### `redirect`

Sends every request to another origin, keeping the query, and the path unless
`path` changes it. To send one path to a fixed URL elsewhere, use the
`redirect` action.

| Field | Type | Default | Rule |
|---|---|---|---|
| `to` | string | none (required) | `https://host[:port]` or `http://host[:port]`, no path. Host is an IPv4 address, a bracketed IPv6 literal or a lower-case DNS name (no `_`); port 1-65535 with no leading zeros. `{host}` in the host's place is the host the request asks for, without its port: `https://{host}:8443`. |
| `path` | object | none | The new path, as `action.rewrite` of a `forward` route: `{"type": "replace", "path": "/new"}` for every request, `{"type": "replace_prefix", "with": "/new"}` in place of the route's `path_prefix`, `{"type": "replace_regex", "regex": "^/blog/([0-9]+)/", "with": "/posts/$1/"}` in place of what the expression finds. With `replace_regex` only paths the expression is found in are redirected; the others go on to the route's action. |
| `permanent` | bool | `false` | 301 when true, 302 otherwise (when `status` is not set). |
| `status` | integer | none | 301, 302, 307 or 308; overrides `permanent`. 307 and 308 keep the request method and body. `permanent: true` with 302 or 307 is refused. |

### `basic_auth`

At most 64 users.

| Field | Type | Rule |
|---|---|---|
| `username` | string | 1-64 printable ASCII characters without `:`; listed once. |
| `hash` | string | A bcrypt hash: exactly 60 characters, prefix `$2a$`, `$2b$` or `$2y$`, cost 4 to 14, characters `[A-Za-z0-9$./]`. Use one cost for all users of a list: a wrong name then takes as long as a wrong password. |

### `client_certificate`

Lets in only clients with a certificate of your authority (mutual TLS).

```json
"middlewares": {"client_certificate": {
  "ca": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "allow": ["warehouse-7", "sha256:5f0c..."],
  "name_header": "X-Client-Name"}}
```

| Field | Type | Default | Rule |
|---|---|---|---|
| `ca` | string | required | the authorities' certificates as PEM, at most 64 KiB, no private key |
| `allow` | array of strings | `[]` (every certificate of `ca`) | at most 256: `sha256:` and the certificate's fingerprint (64 hex digits), or a name equal to the subject's common name or a DNS, e-mail or URI alternative name (case counts, no patterns) |
| `deny` | array of strings | `[]` | written like `allow` and stronger than it: these certificates are refused from the next request on, also on open connections |
| `crl` | string | absent | the authorities' revocation lists as PEM (`BEGIN X509 CRL`), at most 256 KiB |
| `name_header` | string | absent | request header that gets the common name, percent-encoded; left out if the certificate has none or several |
| `fingerprint_header` | string | absent | request header that gets the SHA-256 fingerprint, 64 lower-case hex digits |

- The certificate must chain to `ca`, be in its validity period and allow client
  authentication. Everyone else gets 403 with the route's error page.
- It is checked for every request at the route, not once per connection. A
  request that arrives on a connection opened for a name without this setting
  gets 421, and browsers then open a new one. So does a refused request on a
  connection that was made for another name.
- The handshake names the authorities of the asked name only, so a browser
  offers fitting certificates. It names none if several kinds of routes
  (exact, wildcard, `*`) may answer, or if the names are longer than 16 KiB.
- With `crl` a certificate gets in only if a list signed by its issuer covers
  it and does not name it. That holds for the whole chain: intermediates the
  client sends need the list of their own issuer too. The gateway does not
  fetch lists; put the new one into the document when the authority issues it.
  A list past its next update still counts, and applying it logs a warning.
  Of several lists by one issuer for the same certificates the newest counts;
  lists for different ones (distribution points) all count.
- To shut out one certificate without a list, put its fingerprint into `deny`.
- Clients are asked for a certificate only on names whose route wants one.
- Every listener of the route must be `https` without `http3`.
- It runs after the access checks and before other authentication, which it can
  be combined with. The client's own copies of the two headers are always
  removed.
- OCSP is not asked. Without a list, issue short-lived certificates or list
  the good ones in `allow`.

The fingerprint of a certificate file:
`openssl x509 -in client.crt -outform DER | openssl dgst -sha256`

See ADR [G0016](adr/G0016-client-certificates.md).

### `forward_auth`

Asks an external sign-in service (Authelia, Authentik, oauth2-proxy and
others that speak Traefik's `forwardAuth`) about every request. The service is
an upstream of the route's tenant, reached over plain HTTP: keep it on this
host or a private network.

```json
"middlewares": {"forward_auth": {
  "upstream": "authelia", "path": "/api/authz/forward-auth",
  "response_headers": ["Remote-User", "Remote-Groups", "Remote-Name", "Remote-Email"]}}
```

| Field | Type | Default | Rule |
|---|---|---|---|
| `upstream` | string | none | An upstream of the route's tenant. |
| `path` | string | none | The path (and query) asked, starting with `/`. |
| `response_headers` | array of strings | `[]` | At most 32. Headers of the service's 2xx answer set on the request to the application. `Authorization` may be listed; cookies, forwarding and framing headers may not. |
| `timeout_ms` | integer | `5000` | 100 to 30000, for the whole question. |
| `max_in_flight` | integer | `256` | 1 to 4096 questions at once. |

- **The question** is a `GET` without a body, with the visitor's headers and
  `X-Forwarded-Method`, `-Proto`, `-Host`, `-Uri`, `-For`, `X-Real-IP`,
  `X-Original-Method` and `X-Original-URL`. The gateway writes these itself:
  the visitor's own are never passed on.
- **The application gets the request that was judged:** headers that name
  another URL or method (`X-Original-*`, `X-Rewrite-*`, `X-Forwarded-Uri`,
  `-Method`, `-Path`, `X-HTTP-Method-Override`, `X-HTTP-Method`,
  `X-Method-Override`) are removed. An application that relies on a method
  override header cannot use it on such a route.
- **The answer:** 2xx lets the request on. A redirect or a 4xx goes to the
  visitor, with `Cache-Control: no-store`. Anything else refuses the request: 502 for a broken, 5xx or
  oversized (over 1 MiB) answer, 503 when no target can be reached or
  `max_in_flight` is used up, 504 on a timeout. Nothing is ever let through
  because the service is down.
- **Identity headers** listed in `response_headers` are always removed from the
  visitor's request first, also spelled with `_` or `.`, so the application can trust
  them, as long as it can only be reached through the gateway.
- It runs after the access checks and before the limits, the WAF and the
  action, for WebSocket upgrades too. Every request is asked about (answers are
  not kept), a CORS preflight (`OPTIONS`) included.
- Not together with `basic_auth`, `api_key`, `jwt`, `introspection`, `oidc`, `ldap` or
  `cache`. Copies to a `mirror` carry no identity headers.
- `Set-Cookie` of a 2xx answer is not passed on.
- The service's own pages need a route without `forward_auth`. Authelia: a
  route for its host name. Authentik: also, on every protected host, a route
  for `/outpost.goauthentik.io` to the same upstream, with `path`
  `/outpost.goauthentik.io/auth/traefik` in `forward_auth`.

Tested with Authelia 4.39.28 and Authentik 2026.11.1.
`gateway_forward_auth_requests_total` counts the answers by route and outcome
(`allowed`, `refused`, `failed`, `timeout`, `busy`).

### `request_headers` and `response_headers`

Maps of header name to value. `request_headers` is set on the request sent
upstream; `response_headers` on the response sent to the client. An empty value
removes the header. A `+` before the name adds the value beside those there
instead of replacing them, after the other rules: `{"+Set-Cookie": "a=b"}`
keeps the application's cookies. On a `304` a value is added only to a header
the answer has: the page it confirms has the others.

`Host` in `request_headers` is what the application is asked for (`host` or
`host:port`; `:authority` over HTTP/2); `X-Forwarded-Host` keeps the visitor's.
An application that builds its addresses from `Host` then builds them with this
one, also in redirects, which the gateway does not rewrite.

`response_headers` apply to every answer the route's action gives: the
upstream's or PHP's response (an intercepted one included), a static file and
its 404, a `respond` answer, with or without a body, and a `redirect`
answer. An error status keeps
them on the error page that replaces it, with `Cache-Control: no-store`
whatever the route sets. They are set over the gateway's own defaults, so a
`respond` route can, for example, drop `X-Content-Type-Options`. They do not
apply to the gateway's own answers on the route: the access checks before the
action (`ip_allowlist` 403, `rate_limit` 429, `basic_auth` 401, the `redirect`
middleware, overload 503) and an upstream that cannot be reached (502, 504).
`security_headers` apply to all of them.

- At most 32 headers per map.
- Names: HTTP header-name token characters, 1-64; names are unique ignoring case.
- Values: at most 1,024 characters of space, tab or printable ASCII.
- Reserved names that cannot be set or removed: `host`, `content-length`, `transfer-encoding`, `connection`, `upgrade`, `te`, `trailer`, `keep-alive`, `proxy-connection`; `x-forwarded-prefix` only in responses (in requests a route may say another prefix than the one the gateway removed).

### `compress`

Compress text-like responses with Zstandard, Brotli or gzip (a build without
the features `brotli` and `zstd` has gzip only). Off by default: a page that
reflects input next to a secret can leak the secret through its compressed size
(BREACH).

The weights in the client's `Accept-Encoding` decide first. Among codings of
equal weight, as browsers send them, an answer that is compressed while it
passes gets Zstandard: about the size Brotli makes, for much less work.
One that is kept and sent to many (a cached answer, a file that is asked for
often) gets Brotli, the smallest. While a thread spends half of its time or more
on compressing, it compresses more lightly, so that a busy gateway answers a
little larger instead of later.

Compressing takes memory until the client has read the whole answer. All
answers together get an eighth of the memory the gateway may use (at least
16 MiB, at most 1 GiB), and one client a part of that; an answer that finds no
room is sent uncompressed. Files and pages that are kept in their compressed
form need none of it.

On a route that also has `cache`, the cache stores one identity body per key
(the upstream is asked without `Accept-Encoding`, and `accept-encoding` is
dropped from the stored `Vary`) and encodes it once per coding, on the first
client that accepts it (Brotli and Zstandard at level 6, gzip at 6), then
serves that copy with `Content-Encoding`, a weak `ETag`, `Vary:
accept-encoding` and the right `Content-Length`. The encoded copies count
toward `cache.memory_bytes`. An upstream that answers with a
`Content-Encoding` anyway is passed through and not stored.

### `cache` (route cache policy)

Needs the top-level `cache` object (section 11) and a `forward` or `php`
action. Only `GET` and `HEAD` requests without `Authorization` or `Range` are
answered from the cache; only responses that allow shared caching (no
`private`, `no-store`, `no-cache` or `Set-Cookie`, a known freshness) are
stored.

| Field | Type | Default | Rule |
|---|---|---|---|
| `preset` | `"wordpress"` or `"woocommerce"` | absent | Adds bypass rules for the application: `wordpress` bypasses logged-in users, previews, admin, login, REST and cron; `woocommerce` adds carts, checkout, accounts and store sessions. |
| `default_ttl_seconds` | integer | `0` | Freshness for responses that state none (`0`: such responses are not stored). Must not exceed `max_ttl_seconds`. |
| `max_ttl_seconds` | integer | `86400` | 1 to 31,536,000. Upper bound on any freshness. |
| `stale_while_revalidate_seconds` | integer | `0` | At most 604,800. Serve a stale response while it is refreshed, when the response does not say. |
| `stale_if_error_seconds` | integer | `0` | At most 604,800. Serve a stale response when the upstream fails, when the response does not say. |
| `bypass_cookies` | array of strings | absent | Requests with a cookie whose name starts with one of these bypass the cache. Without a list (and without a preset) any cookie does. At most 64 entries, each 1-128 visible ASCII characters without `;`, `=` or `,`. |
| `bypass_headers` | array of strings | absent | Request header names whose presence keeps a request out of the shared cache, as `Authorization` always does: the request is fetched for its sender alone and its answer is not stored. Absent: the built-in credential headers `X-Api-Key`, `Api-Key`, `X-Auth-Token`, `X-Access-Token`, `X-Amz-Security-Token` and `Proxy-Authorization`. A list replaces the built-in ones (name them again to keep them); `[]` switches the rule off, for an API whose answers are the same whoever asks. At most 32 names of 1-64 letters, digits, `-` or `_`; case does not matter. Routes with API authentication (`api_key`, `jwt`...) are held by the rule in the paragraph below, not by this list. |
| `bypass_paths` | array of strings | `[]` | Path prefixes that bypass the cache; at most 64, path rules apply. |
| `bypass_query` | array of strings | `[]` | Query parameter names that make a request bypass the cache; at most 64, same character rules as `bypass_cookies`. |
| `ignore_query` | array of strings | `[]` | Query parameter names left out of the cache key, so tracking links share one entry; the upstream still gets the query as sent. A trailing `*` makes an entry a name prefix (`utm_*`). Names compare percent-decoded, like the bypass rules; the other parameters keep their order, and a key whose parameters are all dropped has no `?`. At most 64 entries of 1-64 visible characters without `&` or `=`; `*` only last. The presets add `utm_*`, `fbclid`, `gclid`, `gbraid`, `wbraid`, `msclkid`, `dclid`, `yclid`, `mc_cid`, `mc_eid`, `_ga`, `_gl`, `igshid`, `srsltid`. Bypass rules still judge the request as sent. |
| `vary_device` | bool | `false` | Keep separate entries for mobile and desktop browsers. A `User-Agent` containing (case-sensitive, as WordPress's `wp_is_mobile()` reads it) `Mobile`, `Android`, `Silk/`, `Kindle`, `BlackBerry`, `Opera Mini` or `Opera Mobi` is mobile; a missing one is desktop. Responses get no `Vary` for it. |
| `private` | bool | `false` | The private tier, for visitors who carry a bypass cookie (logged-in users). Off: such requests bypass as ever. On, a request is private only if it would otherwise be cacheable except for a bypass-list cookie (method `GET`/`HEAD`, no `Authorization` or `Range`, not under a bypass path or query: `/wp-admin`, `/wp-login.php`, `/wp-json`, `/cart`, `/checkout` and the like never are). The response is stored only if it is `200`, has no `Set-Cookie` and no `Vary: *`, and carries `X-Ployrix-Cache-Control: private, max-age=N` (N at least 1; capped by `private_max_ttl_seconds`); the page's own `Cache-Control` and `Expires` go to the client unchanged and are not consulted. The header is removed from every response on a cache route. Private entries are memory only (never on disk), never stale-served, and keyed by the shared key plus a keyed hash (HMAC-SHA256, a random per-process secret) of the request's cookies that are on the bypass list (all cookies when the route has no list), as sorted `name=value` pairs: any change of such a cookie is another visitor, their order and other cookies (analytics, consent) are not. Bypass cookie names are read as PHP reads them (percent-decoded, `.`, space and `[` become `_`, case-sensitive), so `wordpress%5Flogged_in_x` and `wordpress.logged_in_x` bypass like `wordpress_logged_in_x`. Past its freshness a private entry is removed, never served stale nor revalidated. The cookies are not stored or logged. Bounds: at most 32 entries per visitor, at most 256 visitors per cache shard (4096 in all; the least recently used goes), private bytes at most 25% of `memory_bytes` (oldest first), and the normal LRU and size limits. Hits carry `X-Cache: HIT-PRIVATE` and count as `private_hit`. |
| `private_max_ttl_seconds` | integer | `600` | 1 to 3600. Upper bound on the `max-age` of a private entry. |
| `soft_purge` | bool | on with a `preset`, else off | Purge items of the application's `X-Ployrix-Cache-Purge` that are URLs or tags mark the matching shared pages stale instead of removing them (see "Soft purge" below). An explicit `false` always wins over a preset. |
| `warm` | object | a preset: `{"paths": ["/"], "sitemap": "/wp-sitemap.xml"}`, else none | Pages the gateway fetches itself (see "Warm-up" below): `paths` (at most 64 absolute paths, each starting with a single `/`, an optional query, at most 2048 visible characters, no `#`), `sitemap` (such a path), `max_urls` (1 to 2000, default 200), `concurrency` (1 to 8, default 2). The preset's default applies only when `warm` is absent; `{"paths": []}` switches it off. |

On a route that authenticates its callers (`basic_auth`, `api_key`, `jwt`, `introspection`, `oidc`, `ldap`), which take the credential off the request, an answer is stored in the shared tier only when it says it may be shared: `Cache-Control` with `public`, `s-maxage` or `must-revalidate` (RFC 9111 §3.5); `default_ttl_seconds` and a plain `max-age` or `Expires` are not enough, so one caller's answer never reaches another. An application that reads its caller's credential from a header of its own (`X-Api-Key` and the like, see `bypass_headers`) is covered the same way from the other side: a request that carries one never reads or fills the shared cache. The host the upstream is told is part of the key when it is not the route's normalized host: `h.test:1337` or a trusted proxy's `X-Forwarded-Host` get entries of their own (an application that renders the host into links or redirects cannot poison `h.test`), and a purge by host removes them with the rest. Only the plain spelling of a host uses the cache: lower case, no trailing dot, and a port, if any, written without leading zeros. Other spellings of the same host (`H.TEST`, `h.test.`, `h.test:01337`) are answered from the upstream without the cache (`X-Cache: BYPASS`), so they cannot multiply the entries of one page.

A request whose cache key left query parameters out (`ignore_query`, the presets' tracking list) may be answered from the cache, but what it fetches is never stored, refreshed or revalidated into the entry, and it leads no coalesced fetch: an upstream that reflects such a parameter into the page cannot poison the entry everyone shares. A response that carries `X-Ployrix-Cache-Control` is never stored in the shared tier. Purges are tracked per (tenant, route): a fill is dropped only by a purge that reached its own route (or an admin purge of its tenant), and a purge of one route never drops another route's fills. Background refreshes and `304` revalidations are checked the same way, under the shard's lock. Upstream purge scans are bounded: per route 10 a second, 50 a second in all, and when the table of routes is full later purges are merged and run by the flusher (on a blocking thread), never on the request that asked. Compressing a cached body and reading the disk tier use a limited number of blocking threads (the larger of 2 and the CPU count): when none is free a client gets the identity body and a disk entry counts as a miss.

Purging from the application: any upstream response on a route with `cache` (any status, any method, hit or bypass, background refresh) may carry
`X-Ployrix-Cache-Purge`, a comma-separated list: `*` purges every entry of this
route for the request's host, an item starting with `/` is a URL (a path
without `?` covers all its query variants; with `?` only that exact path and
query, as cached), anything else is a tag. The header is removed before the
response is sent, and the purge runs before that response
is returned, so the next request misses. On a route without `cache` the header
purges nothing, and it is removed all the same, with `X-Cache-Tags`,
`X-Ployrix-Cache-Tags` and `X-Ployrix-Cache-Control`: what an application says
to the gateway's cache (its tags, its internal URLs) is not passed on to
clients. It only reaches entries of the same
tenant, the same route (whatever the device class) and the same host; a fill
that began earlier is dropped. A value of more than 8 KiB in all, more than 256
items, or an unreadable item purges the route's host entirely. Per (tenant,
route) at most 10 scans start per second; later purges are merged (a union;
over 256 items it becomes `*`) and run within about a second. At most 1024
(route, host) pairs wait; beyond that a purge is widened to its whole route
(every host of it) and waits with the others, and only when 1024 whole routes
wait as well is a purge dropped and counted (`kind="dropped"`). No purge
scans the cache on the request path past these budgets. The item `private` removes the private
entries of the visitor whose request this is (same cookies, tenant, route and
host) and nothing else; it runs at once (a single shard) and needs the route's
`private` option (a tag named `private` cannot be used). A plain purge (`*`, a
URL, a tag, the admin API) removes matching private entries too. The metric `gateway_cache_purges_total{kind}`
counts purges by source: `admin`, `upstream`, `deferred`, `dropped`.

**Soft purge is on by default with a `preset` (`wordpress`, `woocommerce`).** A purge of a URL or tag from the application (or an admin purge that asks with `"soft": true`) then no longer removes the page: visitors are served the old page (`X-Cache: STALE`) for at least 60 seconds while the gateway fetches the new one. A page that has just been unpublished or made private can therefore still be served for up to that time unless the refresh finds it gone (a `404`, `410`, `401` or `403`, or any answer that may not be cached, removes it at once). Where a purged page must disappear immediately (legal takedowns, prices), set `"soft_purge": false`: an explicit `false` always wins over a preset, and every purge then removes. After the 60 seconds (or `stale_while_revalidate_seconds`) a purged page is no longer served at all, not even as a fallback for an upstream error (`stale_if_error`).

Soft purge: with `soft_purge` on, the URL and tag items of an upstream's purge header (and of an admin purge that asks with `"soft": true`) do not remove the shared pages that match: they are marked stale and the route's purge generation still changes, so a fill that began earlier is dropped as for any purge. The next request for a marked page is answered with it at once (`X-Cache: STALE`) for at least 60 seconds (more if `stale_while_revalidate_seconds` is larger), and one background refresh renews it (the same single refresh per key as stale-while-revalidate; it asks the upstream without validators, so a purged page is never "confirmed" by a `304`). The gateway also refreshes the pages it just marked without waiting for a visitor: at most 64 per purge, at most 2 at a time per route, queued per route (256; the oldest are dropped, those pages are then refreshed by their visitors), through the route's normal upstream path and limits, as `GET` with the page's host, path and query, the request headers the page varies on and, for a `vary_device` page, a user agent of its class, and never cookies or `Authorization` (a page that varies on those is left to a visitor). Past the window a marked page is revalidated on the way like any stale page. Never soft: `*` and route purges, the item `private`, tag items of the form `user-<digits>`, a visitor's private pages (a soft purge removes matching private entries), purges of everything, and the dashboard's and the admin API's purges unless the body says `"soft": true` (only with `urls` or `tags`; the disk copies of matching pages are removed and rewritten by the refresh). Requests with ignored query parameters still never refresh. A page is queued for a refresh at most once in 30 seconds. Metric `gateway_cache_warm_total{result="refreshed"|"failed"}` counts the gateway's own refreshes.

The gateway's own requests (refreshes, warm-up fetches, sitemap reads): they are anonymous `GET`s sent to the route's own upstream through the route's header rules and rewrite, named `User-Agent: Ployrix-Cache-Warm/1` (a page that varies by device class keeps its class marker, `... Mobile Ployrix-Cache-Warm/1`) with `X-Ployrix-Cache-Warm: 1` (the gateway drops that header from visitors' requests, so an application can tell them apart) and from the documentation address `192.0.2.1` (RFC 5737 TEST-NET-1: `X-Forwarded-For` carries it, never `127.0.0.1` or `::1`). What their responses say about purging (`X-Ployrix-Cache-Purge`) is ignored and removed: these requests are not caused by a change of content, and acting on it would let an application that purges in every response make the gateway fetch in a loop. A refresh answered `404`, `410`, `401`, `403`, `304` without having asked "has it changed?", or with anything that may not be cached (`Set-Cookie`, `private`, `no-store`, a content encoding...) removes the page; a `5xx`, `408` or `429` keeps it for the rest of its window. Routes with `basic_auth` or a `redirect` are never warmed or refreshed by the gateway (a visitor's request is checked before the cache, the gateway's would not be): visitors renew those pages. Paths are held to what a visitor's request is: `..`, `%2e%2e`, an encoded `/`, `\`, NUL or a `//` in a path is refused (also in `warm.paths` and `warm.sitemap`, at configuration time). All routes together at most 16 warm-up and 16 refresh requests are in flight, a warm-up run starts after a random delay of up to 5 seconds, covers at most 8 hosts of a route and `max_urls` pages in all, and resolves the route once. A purge of everything asks for a new warm-up at most once per minute per route and host and 8 times per minute per tenant; the rest are dropped (`gateway_cache_warm_total{result="dropped"}`), never widened to other routes or tenants.

Warm-up: for each exact host of a route with `cache` and a `warm` plan (wildcard hosts and `*` are skipped) the gateway fetches the listed `paths` and the pages of the `sitemap` after it starts, after a configuration change that adds or changes the route's cache rule or hosts (a reload that leaves them as they are fetches nothing), and, debounced by 2 seconds, after a purge of everything of the route or tenant (`*`, an admin purge without `urls` or `tags`). A change of the rule cancels the run of the old one; so does shutdown. The sitemap is read from the route's own upstream with the route's host (at most 2 MiB a file and 50 files per host; a sitemap index is followed one level; a plain scan of `<loc>` values: no entities are expanded, no CDATA, DTD or other markup is read, a URL with `&`, `#`, `<`, `>` or a space is skipped) and only URLs whose scheme is http or https and whose host is the route's host are used, by path and query: the URL never chooses where a request goes. Every request is an anonymous `GET` (no cookies, no `Authorization`, no `Accept-Encoding`: the cache encodes) that fills the shared tier as a miss would, only for pages a visitor's request would cache (a path that a bypass rule or an `ignore_query` parameter keeps out is skipped, and so is a page already cached) and through the route's normal upstream path, timeouts and limits, `concurrency` at a time; at most `max_urls` pages per run in all (at most 8 hosts of the route, in order). Warm-up requests are not visitors' requests: they are not counted as `MISS` or in `cache_results`; pages stored by them count as `warmed` per host in `GET /cache/stats` and `/status`, and `gateway_cache_warm_total{result="warmed"|"skipped"|"failed"|"refreshed"|"dropped"}` counts every attempt.

Tags: an upstream names the tags of a response in `X-Cache-Tags` or
`X-Ployrix-Cache-Tags` (comma separated; at most 64 of up to 128 characters).
Both headers are removed from every response sent to clients and from the
stored copy.

### `browser_cache` (browser cache policy)

Sets `Cache-Control` and `Expires` on static assets (CSS, scripts, fonts,
images, media) whose response has no caching policy of its own, so browsers
keep them instead of asking again on every page. This is only about what the
*browser* keeps; the response cache in the gateway (`cache`) is separate and
never sees these headers (they are added after it). Applied after every other
response step (response headers, compression, the cache) and on every
listener the route is on; the configuration's normal apply path (file,
`PUT /config`, SIGHUP, the panel) switches it without a restart.

```json
"middlewares": {"browser_cache": {"preset": "wordpress"}}
```

| Key | Type | Default | Meaning |
|---|---|---|---|
| `preset` | `"static"` or `"wordpress"` | absent | Defaults for an application (below). Fields set here override the preset's values; lists are added to the preset's. |
| `ttl_seconds` | integer 0 to 31536000 | `2592000` (30 days) | `max-age` of unversioned assets. `0` leaves them alone. |
| `versioned_ttl_seconds` | integer 1 to 31536000 | `31536000` (365 days) | `max-age` of versioned assets, sent with `immutable`. |
| `class_ttl_seconds` | object (class to integer 0 to 31536000) | `{}` | `max-age` of unversioned assets of one class instead of `ttl_seconds`, e.g. `{"font": 31536000}`. |
| `classes` | array of `css`, `js`, `font`, `image`, `media`, `other` | all | The classes covered. |
| `version_query` | array of names | `[]` | Query parameters that version an asset (`ver`). |
| `paths` | array of path prefixes | `[]` (every path) | The policy covers only these. |
| `exclude_paths` | array of path prefixes | `[]` | Never covered. |
| `bypass_query` | array of names | `[]` | A request with one of these query parameters is left alone. |
| `private_cookies` | array of cookie name prefixes | `[]` | A request with such a cookie gets `private` instead of `public`. |
| `mode` | `"keep"` or `"override"` | `"keep"` | What to do with a response that has its own policy (below). |
| `debug_header` | bool | `false` | Add `X-Ployrix-Browser-Cache: immutable`, `ttl`, `upstream` or `bypass`. |

**Classes.** An asset belongs to a class only when the path's extension *and*
the response's `Content-Type` (parameters ignored) both name it:

| Class | Extensions | Content types |
|---|---|---|
| `css` | `css` | `text/css` |
| `js` | `js`, `mjs` | `text/javascript`, `application/javascript`, `application/x-javascript`, `application/ecmascript`, `text/ecmascript` |
| `font` | `woff`, `woff2`, `ttf`, `otf`, `eot` | `font/*`, `application/font-woff`, `application/font-woff2`, `application/x-font-woff`, `application/x-font-ttf`, `application/x-font-otf`, `application/x-font-opentype`, `application/font-sfnt`, `application/vnd.ms-fontobject` |
| `image` | `png`, `jpg`, `jpeg`, `gif`, `svg`, `webp`, `avif`, `ico`, `bmp` | `image/png`, `image/jpeg`, `image/gif`, `image/svg+xml`, `image/webp`, `image/avif`, `image/x-icon`, `image/vnd.microsoft.icon`, `image/bmp` |
| `media` | `mp4`, `webm`, `ogv`, `mp3`, `ogg`, `oga`, `wav`, `m4a`, `flac`, `aac` | `audio/*`, `video/*` |
| `other` | `wasm`, `webmanifest`, `map` | `application/wasm`, `application/manifest+json`; `application/json` for `.map` only |

The extension is that of the path's last segment, read raw (`/x.css;v=1` and
`/x%2Ecss` have none). HTML, JSON APIs, PDFs, archives and anything else not
listed are never touched, and neither is an asset path answered with another
type (`/account.php/x.css` answered with HTML) or an image at a path without
an extension (`/me/avatar`). A font served as `application/octet-stream` is
left alone.

**Versioned assets.** An asset is versioned when

- one `.`- or `-`-separated part of its file name (before the last
  extension) is 8 to 64 hexadecimal digits with at least one digit and one
  letter (`app.3f2a9c1b.js`, `chunk-0a1b2c3d4e5f.js`, UUIDs), or 8 to 64 of
  `A-Z a-z 0-9 _` with at least one digit, one capital and one small letter
  and never three letters of the same case in a row (`index-BxY7k2Qa.js`
  from Vite; not `Roboto400`, `OpenSans700Bold`, `IMG_20240101`); directory
  names never count (they are often ids, not content hashes); or
- the policy lists a query parameter in `version_query` and the request
  carries it with 1 to 64 characters of `A-Z a-z 0-9 . _ -`
  (`style.css?ver=6.4.2`; names compare exactly, not decoded).

Versioned assets get `max-age=<versioned_ttl_seconds>, immutable`; the
others get their class's lifetime. A hash the rule misses only gets the
shorter lifetime; a file name that looks like a hash but is reused for new
content would be kept stale, so the rule errs on the strict side.

**What is never changed.**

- Requests other than `GET` and `HEAD`; responses other than 200 and 206,
  except the gateway's own 304s (below).
- A response with its own `Cache-Control`, `Expires` or `Pragma` (with
  `mode: "keep"`, the default): `private`, `no-store`, `no-cache`,
  `max-age=0`, `s-maxage` and every other policy stay as the upstream (or the
  site's `cache_control`, or a `response_headers` entry) set them. With
  `mode: "override"` such a policy is replaced, except one that says
  `no-store` or `private`: those always stay.
- A response with `Set-Cookie`, or with `Vary` naming `Cookie`,
  `Authorization` or `*` (someone's own response), in every mode.
- A request whose path is outside `paths`, under `exclude_paths`, or that
  carries a `bypass_query` parameter.

**Private requests.** A request with `Authorization` or
`Proxy-Authorization` (checked before basic auth removes it), on a route
with basic auth or API authentication, with a cookie whose name starts with
one of `private_cookies`, or answered from the response cache's private tier
(`X-Cache: HIT-PRIVATE`) gets `private, max-age=...` instead of `public`:
the visitor's browser keeps the asset, shared caches never do.

**Expires** is the response's `Date` (or now) plus `max-age`, so the two
agree.

**Conditional requests.** `ETag` and `Last-Modified` are never changed. An
upstream's 304 is passed on exactly as it came (the browser keeps the
lifetime of the 200 it already has). The 304s the gateway makes itself (for
the files of a `static` or `php` route and for pages from its response
cache, to `If-None-Match` or, without it, `If-Modified-Since`) get the same
`Cache-Control` and `Expires` as the 200 they stand for.

**Presets.**

- `static`: every class on every path; 30 days, content-hashed names a
  year.
- `wordpress`: `paths` `/wp-content` and `/wp-includes`; `version_query`
  `ver` (WordPress changes it when core, a theme or a plugin is updated);
  `exclude_paths` `/wp-admin`, `/wp-login.php`, `/wp-json`, `/xmlrpc.php`,
  `/wp-cron.php`, `/wp-comments-post.php`; `bypass_query` `preview`,
  `preview_id`, `preview_nonce`, `customize_changeset_uuid`;
  `private_cookies` the WordPress and WooCommerce session cookies
  (`wordpress_logged_in_`, `wordpress_sec_`, `wp-postpass_`,
  `comment_author_`, `wordpress_no_cache`, `woocommerce_items_in_cart`,
  `woocommerce_cart_hash`, `wp_woocommerce_session_`). HTML is never
  touched (anonymous page caching is the response cache's job, `cache`).

**Precedence.** (1) A policy the response already has (the upstream's, the
`static`/`php` action's `cache_control`, or a `response_headers` entry for
`Cache-Control`) wins unless `mode` is `override`; (2) fields set in
`browser_cache` win over its preset; (3) Docker labels only produce a route's
`browser_cache` (section "Labels" in DOCKER.md), and a route from the
configuration file always wins over a container's route for the same host.

**Cost.** A route without `browser_cache` has nothing compiled for it and
nothing runs per request. With a policy: a look at the request path (no
allocation) and, for a covered asset, one formatted `Expires` date.

#### WordPress

For a WordPress site behind the gateway (a `php` route or a `forward` route
to a WordPress container), the preset gives core, theme and plugin assets a
year (they carry `?ver=`), uploads 30 days, and leaves every page, the admin,
the login, the REST API and previews as WordPress sends them:

```json
"middlewares": {"browser_cache": {"preset": "wordpress"}}
```

Uploads that are replaced under the same name are then kept up to 30 days by
browsers that saw the old file; set `"ttl_seconds": 86400` for a day. Check a
response with `"debug_header": true`:

```
curl -sI 'https://blog.example.com/wp-includes/js/jquery/jquery.min.js?ver=3.7.1' | grep -i -e cache-control -e expires -e x-ployrix-browser-cache
```

### `security_headers` (security header profiles)

Adds security headers to the route's responses that do not carry them yet.
Set on a route (`middlewares.security_headers`) or once for the document
(top-level `security_headers`, used by every route without its own; absent:
no default). A route's own setting wins, `{"profile": "disabled"}` included.

```json
"middlewares": {"security_headers": {"profile": "standard"}}
```

| Profile | Headers |
|---|---|
| `disabled` | none |
| `standard` | `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `X-Frame-Options: SAMEORIGIN`; on HTTPS `Strict-Transport-Security: max-age=31536000` (one year, no `includeSubDomains`, no `preload`) |
| `strict` | `standard` with `Strict-Transport-Security: max-age=63072000; includeSubDomains` (two years) and `Permissions-Policy: browsing-topics=()` |
| `custom` | `standard`, changed by the fields below |

Rules, the same for every profile:

- **Nothing is replaced.** A header the response already has (from the
  upstream, a static or PHP site, or the route's `response_headers`) is kept
  as it is. A header the route's `response_headers` names, set or removed
  (empty value), is left to that setting: `"response_headers":
  {"X-Frame-Options": ""}` keeps the header off even under a profile.
- **HSTS only on HTTPS.** `Strict-Transport-Security` goes on responses to
  TLS connections (HTTPS listeners and HTTP/3), and on plain-HTTP requests
  from a trusted proxy (`trusted_proxies`) whose first `X-Forwarded-Proto`
  is `https` (TLS ended in front of the gateway). Never on other plain HTTP.
- **The gateway's own answers on the route get the profile too:** refusals
  (403, 429, 401, 503 of overload or memory shedding), error pages (built-in
  and the route's `errors`), redirects. The built-in error page keeps its own
  `Content-Security-Policy`. Answers before a route is chosen (no route,
  bad Host, ACME challenges) get none.
- **No CSP, COOP or CORP unless `custom`.** Each can break a working page
  (inline scripts, sign-in popups, assets embedded by other sites), so no
  fixed profile sends them; `strict` never does.
- **Why `browsing-topics=()` is the whole `strict` Permissions-Policy.** It
  turns off the Topics API, which hands ad scripts interest categories
  computed from the visitor's browsing history. No page feature uses it (ads
  are still served, only without those categories), so it cannot break a
  site. Camera, microphone, geolocation, payment and fullscreen are used by
  real sites and are left alone.
- **`strict` HSTS covers subdomains** for two years: every subdomain must
  serve HTTPS before it is turned on.

Fields of `custom` (refused with any other profile; each changes the
`standard` value it names; an empty text removes that header):

| Field | Type | Default (from `standard`) | Rules |
|---|---|---|---|
| `hsts_max_age_seconds` | integer | `31536000` | 0 to 63072000; `0` sends no HSTS |
| `hsts_include_subdomains` | bool | `false` | |
| `hsts_preload` | bool | `false` | needs `hsts_include_subdomains: true` and `max-age` of at least 31536000 (the preload list's terms; hard to undo) |
| `content_type_options` | bool | `true` (`nosniff`) | |
| `frame_options` | `deny`, `sameorigin`, `off` | `sameorigin` | |
| `referrer_policy` | string | `strict-origin-when-cross-origin` | comma-separated referrer policy tokens |
| `permissions_policy` | string | none | printable ASCII, at most 1024 |
| `content_security_policy` | string | none | printable ASCII, at most 4096 |
| `cross_origin_opener_policy` | `same-origin`, `same-origin-allow-popups`, `unsafe-none` | none | |
| `cross_origin_resource_policy` | `same-origin`, `same-site`, `cross-origin` | none | |

```json
"security_headers": {"profile": "custom", "frame_options": "deny",
  "content_security_policy": "default-src 'self'; img-src 'self' data:",
  "cross_origin_opener_policy": "same-origin"}
```

Docker labels: `ployrix.gateway.security=disabled|standard|strict` (DOCKER.md).
The panel has a profile field in the route editor (Middlewares) and the
default under Settings; `custom` fields are edited in the document.

**Cost.** A route without a profile (and no document default) has nothing
compiled and pays one `Option` check per request. With one: the header list
is built once per configuration; per response, a lookup and an insert of a
shared value per header (no formatting).

### `login_guard`

Brute-force protection for login endpoints. Every `POST` to a counted path is an
attempt, and so is a request with a wrong basic-auth or LDAP password. A refused
client gets 429 with `Retry-After`.

- **Counted before it is checked.** A client never has more passwords in work
  than it has attempts left; the next one waits for them, up to ten seconds, then
  gets 429. Sending many guesses at once, or hanging up before the answer, gives
  no more of them: a question to a directory is finished and counted all the
  same.
- **The same wrong password again** for the same name counts once: a phone with
  an old password does not lock its owner's network out. Another one counts.
- **A right password** clears the wrong ones for the same user name only.
  Signing in to an account of one's own between guesses does not help.
- **Not counted:** what was not checked, because the directory did not answer or
  the request had no usable name and password.
- **LDAP:** routes that use the same directory share one count for each client,
  with the strictest numbers any of them has. Another spelling of a name
  (capital letters, spaces) is the same name. The directory is asked about the
  same wrong password again after ten seconds at the earliest, so a device with
  an old password can still use up the attempts of a directory that locks
  accounts itself.

A route with `ldap` always has this guard, with the numbers below unless it
sets its own: `disabled` does not switch it off there.

| Field | Type | Default | Rule |
|---|---|---|---|
| `preset` | `"wordpress"` | absent | Counts `/wp-login.php`; a refused client is also kept from `/xmlrpc.php`. |
| `paths` | array of strings | `[]` | Login paths compared after percent-decoding; at most 32; each starts with `/`, at most 1,024 bytes, no spaces, `?` or control characters. At least one of `preset` or `paths` is required, except on a route with `basic_auth` or `ldap`, whose passwords are counted on every path. |
| `max_failures` | integer | `10` | 1 to 1,000. |
| `window_seconds` | integer | `300` | 1 to 86,400. |
| `ban_seconds` | integer | `900` | 1 to 604,800. |

### `errors` (route error pages)

The route's own error pages, like Traefik's `errors` middleware without a
separate error service.

```json
"errors": {
  "status": ["404", "500-599"],
  "pages": {"404": "<!doctype html>…{{host}}…", "5xx": "<!doctype html>…{{status}} {{reason}}…"},
  "dir": "/srv/errors/shop",
  "intercept_upstream": false
}
```

| Field | Type | Default | Rule |
|---|---|---|---|
| `status` | array of strings | `[]` | Codes (`"404"`) or ranges (`"500-599"`), all within 400-599, at most 32. The upstream statuses replaced when `intercept_upstream` is on (required then). |
| `pages` | object (key to HTML) | `{}` | Key: an exact code within 400-599 or a class `"4xx"`/`"5xx"`. Each page 1 byte to 64 KiB, at most 512 KiB per route (inline and `dir` together), at most 32 MiB in the whole document. |
| `dir` | absolute path | absent | Files named `<key>.html` (`404.html`, `5xx.html`; other names ignored), read when the configuration is applied, never per request: a changed file takes effect at the next apply or reload. Same size limits; UTF-8; the directory and each file must not be a symbolic link or anything but a regular directory/file, else the whole document is refused with an error naming the route (`routes[i].middlewares.errors.dir`). A key both inline and in the directory is refused. |
| `intercept_upstream` | bool | `false` | Replace the upstream's own responses whose status is in `status`. |

At least one of `pages`, `dir` or `intercept_upstream` is required.

Which page answers: the exact code, then its class, then the built-in page.
Route pages are used only for clients whose `Accept` prefers HTML; API clients
get the built-in JSON, other clients the plain text line (see "Error pages"
below). The gateway's own errors on the route (upstream down 502/503, timeout
504, 413, 429 of the rate limit, 401 of basic auth, a missing static file, a
`respond` action, ...) always use the route's pages; `status` only selects
what is intercepted. The 404 for a request no route matches never uses a
route's page.

Placeholders, replaced with HTML-escaped values: `{{status}}` (`502`),
`{{reason}}` (`Bad Gateway`), `{{request_id}}` (12 hex digits, logged with the
request as `request_id`), `{{host}}` (the host the client asked for). Other
`{{…}}` text is left as it is.

With `intercept_upstream`, a matching upstream response is replaced before
response headers, compression or the cache see it: the status stays, the
upstream body is dropped (the upstream connection is closed rather than
reused) and of its headers only `Retry-After`, `WWW-Authenticate` and
`Allow` are kept; `Set-Cookie` and everything else is dropped. The route's
`response_headers` still apply. Never intercepted: `HEAD` requests, `101`
protocol switches, `304`.

Every error page is sent with `Cache-Control: no-store` and
`X-Content-Type-Options: nosniff`; the response cache never stores one.

### Error pages (top-level `error_pages`)

When the gateway answers a request itself (no route 404, upstream
unreachable 502/503, timeout 504, request errors 400/408/413/421/429), the
body follows the client's `Accept`:

- prefers `text/html` (browsers): a self-contained HTML page (inline CSS, no
  scripts, fonts or external assets, about 3.5 KiB) with the status, a short
  title and sentence, the host and a request id, light and dark by
  `prefers-color-scheme`, sent with `Content-Security-Policy: default-src
  'none'; style-src 'sha256-…'; …`;
- prefers `application/json`: `{"status":502,"error":"Bad Gateway","request_id":"3f9a1c07be42"}`;
- anything else (`*/*`, no header: curl, health checkers): the plain text line `502 Bad Gateway`.

`HEAD` gets the headers without a body. Pages never name an upstream
address, an error message, a file path or an internal name. The request id is
random per answer and written to the access log line (`request_id`), so a
visitor's screenshot can be matched to the log.

| Field | Type | Default | Rule |
|---|---|---|---|
| `branding` | bool | `true` | Show the Ployrix mark and "Served by Ployrix Gateway" (links to https://ployrix.com). `false` gives a neutral page (white label). |

Errors that hyper answers before a request reaches the gateway (malformed
request lines, oversized header blocks: 400/431) keep hyper's own empty
responses.

## 7. `tcp_routes`

Send a connection on a `tcp` listener to an upstream, byte for byte. With `tls`
the gateway ends TLS first and passes on what was inside.

| Field | Type | Default | Required | Rule |
|---|---|---|---|---|
| `id` | string | none | yes | Valid identifier; unique among TCP routes. |
| `tenant` | string | none | yes | Valid identifier. |
| `listeners` | array of strings | none | yes | At least one; each must be an existing `tcp` listener. |
| `sni` | array of strings | `[]` | no | TLS server names (exact or `*.` wildcards) read from the ClientHello; at most 256; valid host patterns; host ownership follows the same per-tenant rule as HTTP routes. Empty: the listener's catch-all (also used for every connection on a listener without named routes). Per listener, each name (and the catch-all) may be taken by only one route. |
| `upstream` | string | none | yes | Must exist and belong to the route's tenant. |
| `tls` | object | absent | no | TLS ends at the gateway (below). Absent: TLS is passed through. `{}` is enough. |
| `tls.alpn` | array of strings | `[]` | no | Protocol names the application speaks, best first (`postgresql`, `mqtt`); at most 16, each 1 to 255 characters. |
| `send_proxy_protocol` | `"v1"` or `"v2"` | absent | no | Tells the upstream who the client is with a PROXY protocol header. |
| `idle_timeout_seconds` | integer | `3600` | no | 1 to 86,400. Closes the connection after this long without a byte either way. |

#### TLS that ends at the gateway (`tls`)

```json
"tcp_routes": [
  {"id": "db", "tenant": "me", "listeners": ["postgres"], "sni": ["db.example.com"],
   "upstream": "db", "tls": {"alpn": ["postgresql"]}}
]
```

- The certificate is that of the name asked for, from `certificates` or
  `acme.certificates`, as on `https` listeners. A renewed one is used for new
  connections at once. A client that names nothing, or a name without a
  certificate, gets the one marked `default`, or is refused.
- Routes with and without `tls` may share a listener: each server name is ended
  here or passed through, as its route says.
- PostgreSQL works: its clients ask in clear text whether the server has TLS
  (`SSLRequest`), and the gateway answers yes on listeners where a route ends
  TLS. Clients of version 17 may also start with TLS (`sslnegotiation=direct`).
  A client that wants no TLS is closed. MySQL cannot be served this way: its
  server speaks first, before TLS. Protocols that change to TLS later in the
  conversation (SMTP, IMAP and FTP with STARTTLS) are for their own servers.
- `https://` targets get TLS of their own, with the upstream's `tls` settings
  (section 5). `host:port` targets get what was inside as it is: use a network
  you trust.
- **Name the protocol in `alpn` when clients can.** A client that offers only
  other protocols is refused, so nobody can lead a browser's HTTPS request for
  the same name into a mail or database server. A client that offers none is
  served.
- Client certificates (`client_certificates`) are for HTTP routes.
- Without `sni`, the route shows the certificate of any name a client asks for.
  Names that another tenant's HTTP routes have are left out of it with
  `exclusive_hosts`, and those of the panel always.

## 7a. `udp_routes`

Send the datagrams of a `udp` listener to an upstream, and its answers back.

```json
"listeners": [{"name": "dns", "address": "0.0.0.0:53", "protocol": "udp"}],
"upstreams": [{"id": "ns", "tenant": "me", "targets": [{"address": "10.0.0.5:53"}]}],
"udp_routes": [{"id": "dns", "tenant": "me", "listeners": ["dns"], "upstream": "ns"}]
```

| Field | Type | Default | Required | Rule |
|---|---|---|---|---|
| `id` | string | none | yes | Valid identifier; unique among UDP routes. |
| `tenant` | string | none | yes | Valid identifier. |
| `listeners` | array of strings | none | yes | At least one; each must be an existing `udp` listener with no other route: a datagram says nothing to choose by. |
| `upstream` | string | none | yes | Must exist and belong to the route's tenant; `host:port` targets only. |
| `idle_timeout_seconds` | integer | `60` | no | 1 to 86,400. Forgets a client after this long without a datagram either way. |

- A client (its address and port) keeps its target for as long as datagrams go
  either way. A new one gets a healthy target by the upstream's balancing. When
  a target refuses datagrams (nothing listens there) or never answers a client
  while others get answers, that client moves to another.
- Only a refused datagram counts against a target. Silence does not: a client
  can cause it by asking something no service answers. To take a target that
  hangs out of use for everybody, give the upstream a `health_check`. It asks
  over HTTP or TCP: name the `port` of something that answers there.
- **Anyone can write any sender address on a datagram**, and nothing in UDP
  proves who a client is. So no client has a place of its own to keep. One that
  has not sent again after an answer is forgotten after 30 seconds at most and
  is the first to make room for others; then goes the one that has been quiet
  for longest. A flood of false senders can therefore cost real clients their
  place, and they start again with their next datagram. One that keeps sending
  from many false addresses looks like clients that talk, and new clients find
  no place while it lasts (`outcome="overloaded"`). What needs more than that
  has to be filtered in front of the gateway.
- UDP clients together take at most three quarters of `max_connections`, three
  quarters of the ports the system gives out by itself and half of the files the
  gateway may open, so that a flood of them leaves room for your websites. The
  first clients get in while less than three quarters of `max_connections` are
  in use, by connections too; later ones take the place of others. When you
  lower the limit, UDP clients over the new part are ended at once: always
  one of the listener that has the most, there unproven ones first, then those
  that have been quiet for longest.
- `max_connections_per_listener` and the `blocklist` count for UDP clients as
  for connections. `max_connections_per_client` counts a client's UDP sessions
  apart from its connections: false datagrams with its address do not lock it
  out of your websites.
- The application sees the gateway's address as the sender. No PROXY header is
  sent.
- A datagram from one of the gateway's own UDP sockets, or from a target of any
  UDP route or of its upstream's `fallback`, starts nothing: the two could
  answer each other for ever. The log and `outcome="loop"` say so. A target that
  is also a client of a `udp` listener needs another address or port for that,
  also when the two routes belong to different tenants.
- Do not publish services that answer a small question with a much larger answer
  to anyone (open DNS resolvers, memcached): they are used to attack others.
- In a container, publish the port for UDP: `-p 53:53/udp`.
- Metrics: `ployrix_gateway_udp_sessions_total{listener,route,outcome}` and
  `ployrix_gateway_udp_datagrams_total{listener,kind}` (`received`, `sent`,
  `dropped`).

## 8. `limits`

Resource limits of the data plane. Connection limits (`max_connections_per_listener`,
`max_connections`) apply to running listeners when a configuration is applied: a raised
limit accepts at once, a lowered one accepts nobody new until enough connections have
closed. The others apply to new connections and requests. All fields are optional.

| Field | Type | Default | Allowed range |
|---|---|---|---|
| `max_connections_per_listener` | integer | `10000` | 1 to 1,000,000 |
| `max_connections` | integer | absent (no total) | 0 (off) to 10,000,000; open connections across all listeners: HTTP, HTTPS, TCP and HTTP/3, an upgraded tunnel (WebSocket) included until it closes (so does `max_connections_per_listener`). At the limit TCP listeners stop accepting (the kernel backlog holds new connections; at most one accepted connection per listening socket waits for a place; on Linux a listener has one socket per connection worker, so one per core) and HTTP/3 refuses new connections. Counted all the time, so a limit turned on is exact at once. Each proxied connection may hold an upstream connection too: keep it well under the process's open-file limit (`LimitNOFILE`, `ulimit -n`). |
| `protection` | string | `off` | Protection profile: `off`, `standard` or `adaptive`; fills the overload limits left unset here and on routes and upstreams. See "Protection profiles" below. |
| `max_in_flight_per_tenant` | integer | absent (no limit) | 0 (off) to 1,000,000; requests one tenant may have in flight at once across all its routes and domains, from when a request passed its route's middlewares (and route limit) until its response body is sent. Over it the request gets **503** with `Retry-After: 1` at once (no queue, so one tenant's backlog never waits in front of another's), counted as `gateway_overload_rejections_total{kind="tenant_in_flight"}`. A fair share by cap: with N tenants, no tenant can hold more than this many of the gateway's requests, whatever its traffic. |
| `tenant_in_flight` | object (tenant → integer) | `{}` | Exceptions per tenant: a tenant listed here gets its own limit instead of `max_in_flight_per_tenant`; `0` exempts it. Keys must be valid tenant identifiers; at most 10,000 entries, values 0 to 1,000,000. |
| `memory_shedding` | object | absent (off) | Memory-aware load shedding, see below. |
| `max_request_body_bytes` | integer | `104857600` (100 MiB) | 0 to 2^40 |
| `request_header_timeout_ms` | integer | `10000` | 100 to 600,000; time for a whole request head: from the connection's start for its first request, from the first byte of the head for later ones. Then the connection is closed |
| `tls_handshake_timeout_ms` | integer | `10000` | 100 to 600,000 |
| `max_request_headers` | integer | `100` | 8 to 1,000 |
| `max_request_head_bytes` | integer | absent (HTTP/1: hyper's 417,792-byte read buffer; HTTP/2: 65,536) | 8,192 to 1,048,576; see below |
| `max_connections_per_client` | integer | `256` | 0 to 1,000,000; open connections one client (an IPv4 address or an IPv6 /64) may hold across the gateway's listeners (HTTP/3 included); a connection over the limit is closed at accept. `0` turns the limit off. Trusted proxies are not counted, the clients they name in a PROXY header are; behind a trusted proxy that forwards with `X-Forwarded-For` only, connections are not limited per client (the client is known only per request: use `max_requests_per_client`). 256 is 2.5 % of a listener's 10,000 slots, so one address cannot fill a listener, and leaves room for about 40 browsers on HTTP/1.1 (6 connections each) or 256 on HTTP/2 behind one office or carrier-grade NAT address. The default was `0` before the production-readiness changes (see the migration notes in CHANGELOG.md). Clients that reach the gateway through a hop that hides their address share that hop's address and its limit: Docker's userland proxy (IPv6 clients of a container without IPv6, rootless Docker), a Kubernetes Service with `externalTrafficPolicy: Cluster`, an L4 load balancer without the PROXY protocol. Preserve the address (host networking, `externalTrafficPolicy: Local` as in `deploy/kubernetes/ployrix-gateway.yaml`), have the hop send a PROXY header and trust it, or set `0`. Do not list such a hop in `trusted_proxies` only to exempt it: its clients' `X-Forwarded-For` would then be believed. Watch `gateway_client_limit_rejections_total{kind="connections"}`. |
| `max_requests_per_client` | integer | absent: `0` (off), or `256` under a protection profile | 0 to 1,000,000; requests in flight at once per client (an IPv4 address or an IPv6 /64; HTTP/2 streams included); `0` turns it off, also under a profile. Over the limit: 429 (`gateway_client_limit_rejections_total{kind="requests"}`). The profile sets it because the gates a profile turns on (route, tenant) are shared: without a per-client bound one address multiplexing HTTP/2 streams could hold every place of a route or tenant and turn everyone else away. 256 leaves room for an office or carrier-grade NAT address: a browser holds at most 6 HTTP/1.1 connections or one HTTP/2 connection (at most 100 streams) per site and rarely more than a handful of requests open at once. Behind a trusted proxy that forwards with `X-Forwarded-For`, the client is the address it names. An upgraded tunnel (WebSocket) counts as a request in flight while it is open. |
| `request_body_idle_timeout_ms` | integer | `30000` | 100 to 3,600,000; longest wait for the next piece of a request body. After an answer that comes before the end of the body, an HTTP/1.1 connection is closed on the gateway's side and what still arrives is read and dropped, for at most 30 s in all and 5 s without a byte (1 s in all after the gateway's own 408 or 503, or while it stops), so that the client can read the answer. |
| `min_request_body_rate` | integer | `1024` | 0 to 2^30 bytes per second; slowest average body rate tolerated after the first 10 seconds; `0` turns the check off. |
| `request_body_timeout_ms` | integer | `600000` | 1,000 to 86,400,000; longest a request body may take in all. |
| `idle_connection_timeout_ms` | integer | `75000` | `0` (off) or 100 to 86,400,000; how long a client connection may stay open with no request in flight before it is closed (HTTP/2 with a GOAWAY), freeing its listener slot. Requests in flight, long responses and upgraded tunnels (WebSocket) are never cut by it. The clock starts at the last answer; a request whose head has begun by then has `request_header_timeout_ms` to finish it. A connection that has not sent any request yet is bounded by `request_header_timeout_ms` instead. 75 s is nginx's keep-alive timeout and above the 60 s idle timeout of common cloud load balancers: keep it longer than the idle timeout of a load balancer in front, or the balancer may send a request on a connection that is just being closed and answer 502. It holds for HTTP/3 connections as well. |
| `client_write_timeout_ms` | integer | `60000` | `0` (off) or 100 to 86,400,000; longest a piece of a response may wait for the client to take it. A client that stops reading (its TCP window full) or keeps an HTTP/2 stream's window shut is dropped with its connection, and the upstream connections its responses were reading are released (counted as `gateway_client_limit_rejections_total{kind="slow_reader"}`). The clock runs only while the gateway has data the client has not taken, never while the response waits for the upstream, so slow upstreams and quiet streams are unaffected and downloads at any steady speed are not cut. 60 s is nginx's `send_timeout`. On its own it cuts a reader slower than one response piece (up to tens of KiB) per timeout; `min_response_rate` catches readers that take a piece just often enough. On HTTP/2 the rule covers the connection: a stream kept shut while other streams of the same connection keep moving is not detected. Upgraded tunnels (WebSocket) are not covered. The clock goes on while the gateway stops or a connection is being closed. An HTTP/3 client makes room in steps of up to half its window (megabytes in a browser), so one that has taken a lot has up to ten times as long for the next; with a value of a few seconds a slow line can still be cut. With `0` a client that stops reading in the middle of an answer keeps its connection until it goes away. |
| `min_response_rate` | integer | `0` (off) | 0 to 2^30 bytes per second; slowest rate at which a client may take responses while the gateway has data waiting for it. The time during which some piece of a response on the connection waits for the client is summed with the bytes the client's socket takes; from 10 seconds of such waiting on the rate over them is checked, and a client that is behind it by more than a minute's worth (1 MiB at most) is dropped with its connection like a slow reader (`gateway_client_limit_rejections_total{kind="slow_response_rate"}`), releasing the upstream connection and the places its responses held. Time spent waiting for the upstream is not counted, so slow upstreams and quiet streams are unaffected, and a client that keeps up is never measured long enough to be cut. The minute is there because a kernel takes in bursts: a client that reads 3 KB a second can seem to take nothing for half a minute. The end of an answer, which the gateway holds itself, counts as well. Off by default like nginx (which has no such check); set it on gateways facing the internet directly, well under your slowest real clients (for example 4096 for phones on poor links), to stop readers that take a few KiB just before each `client_write_timeout_ms` deadline and so hold a connection, an upstream connection and the route's places for the whole of a large response. Covers the connection, like `client_write_timeout_ms`; not upgraded tunnels. |
| `tunnel_idle_timeout_ms` | integer | `300000` | `0` (off) or 1,000 to 86,400,000; an upgraded tunnel (WebSocket) that passes no byte in either direction for this long is closed. A tunnel holds what its request held (its connection's per-client slot and places in the listener's and the gateway's connection limits, its per-client request slot, the route's, tenant's and upstream's places) until it closes, so an abandoned one is not kept for ever. Five minutes is far above the heartbeat of common WebSocket libraries (Socket.IO 25 s, SignalR 15 s, Phoenix 30 s) and above nginx's 60 s `proxy_read_timeout`, which already closes quieter tunnels; raise it or set `0` for applications that stay silent longer without pings. Applies to tunnels opened after a change. |

`max_request_head_bytes` is the largest HTTP/1 request head (request line and
headers together); a larger one gets 431 with the error page and the
connection is closed. It is hyper's read buffer limit (`max_buf_size`), so it
also caps how much of a request body is read in one go (bodies of any size
still pass, in pieces of at most this size), and it is the HTTP/2 header list
limit (`SETTINGS_MAX_HEADER_LIST_SIZE`; HTTP/2 counts decoded names and values
plus 32 bytes per field), there at most 256 KiB whatever the HTTP/1 value, so
a connection's 100 streams hold at most 25 MiB of headers. It applies to
connections opened after the change. HTTP/3 keeps its own limit (64 KiB).

**HTTP/2 streams.** One HTTP/2 connection carries at most 100 requests at
once (`SETTINGS_MAX_CONCURRENT_STREAMS`; nginx's default, the minimum RFC 9113
recommends, and what browsers are built for). It was 256 before a security
review lowered it; further requests wait in the client until a stream ends.

**URI length.** The URI is part of the head, so it is bounded by
`max_request_head_bytes` (431 past it). A separate URI limit with 414 is not
configurable: hyper answers 414 only past its fixed 65,534 bytes and offers
no setting for it, and the gateway does not parse requests itself.

#### Protection profiles

`limits.protection` (and `protection` in a route's or an upstream's `limits`) turns on the overload limits as a set, with values for every field left unset:

| Setting | `standard` | `adaptive` |
|---|---|---|
| route `max_in_flight` / `max_queue` / `queue_timeout_ms` | 2048 / 256 / 1000 | same |
| upstream `max_connections` / `max_queue` / `queue_timeout_ms` | 1024 / 512 / 1000 | same |
| `limits.max_in_flight_per_tenant` | 4096 | same |
| `limits.max_connections` (all listeners) | 50,000 | same |
| `limits.max_requests_per_client` | 256 | same |
| `limits.memory_shedding` | off | on, at its defaults (90 % / 80 %) |

The values sit well above what one host serves normally, so they bind only under overload; set a field to tune it. `adaptive` here means the static limits plus memory shedding; concurrency limits learned from latency are later work (G-PROT-08).

Precedence, highest first: a field set explicitly (`0` turns that limit off under any profile) → the route's or upstream's `limits.protection` → the global `limits.protection` → off. A route or upstream with `protection: "off"` gets no profile values even when the global profile is on. Docker labels set the route's and upstream's `protection` and the upstream's fields (DOCKER.md), so they follow the same order.

#### `limits.memory_shedding`

Refuses new requests while the gateway is close to its memory limit, so the kernel's OOM killer does not end the process (and every connection with it). A background task samples memory every `interval_ms`:

- in a cgroup v2 container or unit: the cgroup's working set (`memory.current` less the reclaimable `inactive_file` from `memory.stat`) against the smallest `memory.max` of the cgroup and those above it that the process can see (a `MemoryMax=` on its systemd slice);
- in a cgroup without a limit, or without cgroup v2: the process's resident set (`VmRSS`) against the host's memory (`MemTotal`; where the unit hides `/proc/meminfo`, the kernel's own figure, on 64-bit Linux and with the `hosting` feature);
- `limit_bytes` replaces the detected limit in either case. Set it in a system container (LXC, Proxmox) whose limit is not visible inside: the host's memory would be taken there. The limit found and where it came from are logged once (`memory shedding: limit`) and are in `gateway_memory_limit_bytes`.

At `high_percent` of the limit shedding starts; it stops only once use is at or below `low_percent` (hysteresis, so it does not flap around one mark). While shedding, requests to routes get **503** with `Retry-After: 1` before any work is done for them (`gateway_overload_rejections_total{kind="memory"}`), and the response cache stores nothing new (entries already stored are still served). ACME HTTP-01 challenges are answered before routing and the admin API is a separate listener, so neither is refused, but while shedding only challenges this node holds are answered: the `cluster.challenge_peers` are not asked about other tokens (any client can make up tokens, and each would be outbound work); such a request goes on to routing and is shed like any other. Active health checks are the gateway's own outbound requests and keep running. Gauges: `gateway_memory_shedding` (0/1), `gateway_memory_used_bytes`, `gateway_memory_limit_bytes`. The memory files are opened once and kept, so a reading needs no file descriptor when a connection flood has left none. A reading that fails all the same keeps the last state: shedding must not stop exactly under overload. Only after 3 failed readings in a row is shedding given up (with a warning, once per run of failures) until a reading succeeds again; where memory cannot be read at all (not Linux), the warning comes after the first three samples and nothing is shed. Off by default; when off, requests never look at it.

| Field | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `true` | `false` keeps the settings but turns shedding off. |
| `high_percent` | integer | `90` | 2 to 99; start shedding at this share of the limit. 90 leaves room for the requests already admitted to finish. |
| `low_percent` | integer | `80` | 1 to below `high_percent`; resume at this share. |
| `interval_ms` | integer | `1000` | 100 to 60,000; time between samples (one file read each). |
| `limit_bytes` | integer | absent | 16 MiB to 1 PiB; measure against this instead of the cgroup's or host's limit. |

## 9. `resolver`

How target names (`app:8080`) are turned into addresses. Names are resolved when
a document is applied and again every `refresh_ms`; requests only see resolved
addresses.

| Field | Type | Default | Allowed range |
|---|---|---|---|
| `refresh_ms` | integer | `5000` | 500 to 3,600,000 |
| `timeout_ms` | integer | `2000` | 100 to 30,000 |

## 10. `acme`

Certificates the gateway obtains and renews itself. `http-01` is validated on
the gateway's `http` listeners (port 80), `tls-alpn-01` in a TLS handshake on
its `https` and `tcp` listeners (port 443), `dns-01` through `dns_hook` or
`dns_provider`.

| Field | Type | Default | Required | Rule |
|---|---|---|---|---|
| `directory_url` | string | none | yes | `https://` URL, at most 2,048 characters, printable ASCII, no user name or password before the host (e.g. `https://acme-v02.api.letsencrypt.org/directory`). |
| `agree_to_terms` | bool | none | yes | Must be `true`. |
| `contact` | array of strings | `[]` | no | At most 4 `mailto:` addresses. |
| `storage_dir` | path | none | yes | Absolute directory for the account key and issued certificates (created with owner-only permissions). |
| `ca_bundle` | path | absent | no | Absolute; PEM file of the roots trusted for the CA's own HTTPS endpoint (a private CA). Every certificate of the file is trusted, and with it only those: the system roots are used when it is absent. A regular file of at most 1 MiB with at least one certificate; anything else fails the account step with the path named. The import of stored certificates (`POST /acme/import`) trusts the system roots and every certificate of the file. |
| `renew_before_days` | integer | `30` | no | 1 to 60. Renew when the certificate expires within this many days (plus a stable per-name offset of up to a day). A certificate that lasts less than twice that (a short-lived profile, a private CA issuing for a day) renews at half its lifetime instead, never on every pass. |
| `dns_hook` | DnsHook | absent | no | One of `dns_hook` and `dns_provider` is required when any certificate uses `dns-01`; not both. |
| `dns_provider` | DnsProvider | absent | no | A DNS provider's API the gateway calls itself (below). |
| `certificates` | array of AcmeCertificate | `[]` | no | At most 10,000. |

If any ACME certificate uses `http-01` (the default), at least one `http`
listener must exist and be reachable on port 80. Wildcard names need `dns-01`.

`tls-alpn-01` is for a server whose port 80 the CA cannot reach. It needs an
`https` or `tcp` listener that is reachable on port 443, and the CA's connection
has to arrive with its TLS untouched: a CDN or load balancer in front that ends
TLS breaks it. The answer is given only to a handshake that offers the protocol
`acme-tls/1` and nothing else, only for a name with an order under way, and the
connection is closed after it; no request can be sent over it. On a `tcp`
listener a validation for a name this gateway has no order for goes on to the
route's target, so an application behind a passthrough route can still get its
own certificates. With `cluster.challenge_peers` it is refused: nodes pass on
`http-01` validations only.

A failed order (a challenge the CA rejects, a DNS hook or provider error)
leaves the certificate in use serving, reports `failing` with the error and
the next attempt in `/status` and `GET /certificates`, sets
`gateway_acme_certificate_failing` to 1, and is retried after 5 minutes,
doubling to 24 hours (not configurable); `POST /acme/renew/<name>` retries
once at once. The wait belongs to the certificate's host names, not to its
entry: an entry that is removed and added again (under the same or another
name) within 24 hours of its last failure waits as if it had stayed, and its
next failure waits longer. At most 1,024 removed entries are remembered (the
oldest failures are forgotten first); the memory is the process's and ends
with it. Certificates that a label source added (Docker, Swarm, Consul,
Nomad; not those of the base document) may start 60 orders an hour together,
and each of them (a service or container, by its certificate's name) 10 of
those, so one service whose names keep failing or changing does not hold up
the others' certificates; a further one waits until an hour after the oldest
(the source's own, or of all), is logged as a warning,
and `GET /providers` reports `docker.acme_orders` (`limit`, `limit_per_source`,
`window_seconds`, `used`, `deferred_total`). `POST /acme/renew/<name>` is not held by that
limit, and counts toward it. Changing an ACME certificate's `hosts` orders a replacement at
once; until it is issued, the previous certificate keeps serving the names it
lists that are still configured, and no longer serves removed ones. The
replacement's key and chain overwrite the previous ones in
`certs/<name>/`; a failed order writes nothing. Each stored certificate
records the `directory_url` it was issued by (`certs/<name>/directory`).
Changing `directory_url` (for example from staging to production) orders a
new certificate for every stored one at once, as a renewal: the previous
certificate keeps serving until the new one is issued, and a failing order
backs off as above. Until then the certificate's state is
`reorder_pending`. URLs are compared with the scheme and host in any case
and one trailing `/` ignored. A certificate stored by a build that did not
record the directory gets the configured one recorded at the next issuance
pass when its chain is valid and from a CA the gateway trusts (system roots
and `ca_bundle`), so an upgrade does not reorder it and the CA's rate limits
are not hit; one that is not trusted (staging, self-signed) is ordered again
at once, as a renewal.

### AcmeCertificate (`acme.certificates[]`)

| Field | Type | Default | Required | Rule |
|---|---|---|---|---|
| `name` | string | none | yes | Valid identifier; unique and distinct from top-level `certificates` names. |
| `hosts` | array of strings | none | yes | 1 to 100 DNS names; no IP addresses; wildcards (`*.example.com`) only with `dns-01`; a host may not also appear in top-level `certificates` or another ACME certificate. |
| `challenge` | `"http-01"`, `"tls-alpn-01"` or `"dns-01"` | `"http-01"` | no | Above. |

### DnsProvider (`acme.dns_provider`)

The gateway publishes and removes the `_acme-challenge` TXT records through the
provider's API itself, without a hook service.

| Field | Type | Default | Required | Rule |
|---|---|---|---|---|
| `provider` | string | none | yes | One of the providers below. |
| `api_token_file` | path | none | yes | Absolute path of the credentials file (below), read for every call, never logged. A regular file of at most 64 KiB of text (a FIFO, a device or a larger file fails the call, never holds or fills the gateway); one that group or others can read is used with a warning. |
| `zone` | string | found | no | The zone's apex name (`example.com`), lowercase. Absent: the longest suffix of the record's name that the account holds, asked of the API (or of the name server). Not for `acme_dns`. |
| `server` | string | none | for `rfc2136` | The name server that takes the updates: a host name or an address, with `:port` when it is not 53 (`ns1.example.com`, `192.0.2.1:5353`, `[2001:db8::1]:53`). Only for `rfc2136`. |
| `zone_id` | string | found | no | Cloudflare only: 1-64 letters and digits. |
| `api_url` | string | the provider's | for `acme_dns` | `https://`, or `http://` to a loopback address (tests); no credentials, query or fragment. |
| `propagation_seconds`, `propagation_check` | | | no | As in DnsHook. |

| `provider` | API | Credentials file | TTL | Notes |
|---|---|---|---|---|
| `cloudflare` | API v4 | API token (Zone:Read, DNS:Edit) | 120 | |
| `digitalocean` | API v2 | personal access token (domain read and write) | 60 | |
| `hetzner` | Cloud API (DNS in Hetzner Console) | project API token (read and write) | 60 | Changes are actions; each is followed until it ends (at most 60 s). Zones of the old `dns.hetzner.com` API are not supported. |
| `desec` | API v1 | API token | the domain's minimum (usually 3600) | |
| `gandi` | LiveDNS v5 | personal access token | 300 | |
| `vultr` | API v2 | API key | 120 | |
| `linode` | API v4 | personal access token (Domains read and write) | 300 | Linode publishes zone changes every few minutes: use `propagation_check`. |
| `porkbun` | API v3 | `API_KEY:SECRET_API_KEY` (API access on for the domain) | 600 | |
| `hostinger` | DNS API v1 | API token | the set's (not changed) | Tokens have every permission of the user who made them (Hostinger has no scopes): make the token as a user given access to the domain only, with an expiry. Only the challenge's value is added (`POST …/records`) and removed (`DELETE` naming the value); zone-wide calls are never made. 429 answers are waited out. |
| `route53` | Route 53 (SigV4) | `ACCESS_KEY_ID:SECRET_ACCESS_KEY` | 60 (or the set's) | IAM: `ListHostedZonesByName`, `ListResourceRecordSets`, `ChangeResourceRecordSets`, `GetChange`. Public hosted zones only; publishing waits until the change is `INSYNC` (at most 120 s). |

| `rfc2136` | DNS UPDATE (RFC 2136) signed with TSIG (RFC 8945), over TCP to `server` | the key as `tsig-keygen` writes it, or one line `ALGORITHM:NAME:SECRET` (`hmac-sha256`, `hmac-sha384`, `hmac-sha512`; secret in Base64, 16 bytes or more) | 60 | BIND, Knot, PowerDNS and others. Give the key the right to change TXT records of `_acme-challenge` names only (BIND: `update-policy`). An answer counts only when it is signed with the same key; the clocks may be 5 minutes apart. |
| `acme_dns` | acme-dns `POST /update` at `api_url` | the JSON answer of `POST /register`, or an object of such answers by domain (the file lego writes) | the server's | For providers without an API: each name needs one CNAME, `_acme-challenge.<name>` to the registration's `fulldomain`. acme-dns keeps two values for a registration, so give each domain its own; a third value at a time is refused by the gateway. |

When `_acme-challenge.<name>` is a CNAME, the record goes to the name it leads
to, in whichever zone of the account that is: one zone can take the records of
all others. The CNAME is looked up through the `resolvers` of
`propagation_check`, or those of the system (feature `dns-check`, in the
released programs). A wildcard's CNAME does not count: a record of its own
comes before it. When no resolver answers, the log says so and the record goes
to the name itself. `dns_hook` and `acme_dns` are given the name as it is.
Let the CNAME lead to a name made for this, such as
`_acme-challenge.example.net`, best in a zone without wildcards. At any other
name a record is written only if nothing else is there: a new record at
`app.example.net` would take that name out of a wildcard `*.example.net` for as
long as it exists. So would one at `_acme-challenge.app.example.net`. It is
written only if no wildcard reaches there, or `app.example.net` surely exists
by itself: names beside it do not answer, or names below it do not, or it has
no records and only a wildcard of its own does (A, AAAA, MX, TXT and CNAME
records are looked at). If the name has other records, or that cannot be looked
up, the order fails and says why.

Every provider follows the same contract: other TXT values at the same name
stay (a certificate for `example.com` and `*.example.com` needs two at once);
publishing a value that is already there is not an error; cleanup removes only
the challenge's value. Providers that store a name's values as one set (deSEC,
Gandi, Route 53) read, change and write it back; the gateway runs one DNS
change at a time, so it never races with itself. Against other clients writing
the same set (another gateway, another ACME client): Route 53 changes are one
atomic batch that deletes the set exactly as read, refused and made again from a
fresh read if the set changed; deSEC and Gandi read the set again after writing
and write once more if the value is gone. Lists stop at 10 pages and report an
error beyond. Each call times out after 30 s; the API's error messages, never
the credentials, are reported. Route 53 takes long-lived access keys only (no
session token).

Tested against a miniature of each API (paths, fields and quoting as
documented), Cloudflare and Hostinger also through a full issuance by Pebble,
and `rfc2136` against a real PowerDNS (`scripts/rfc2136-e2e.sh`); not yet
against the live services.

### DnsHook (`acme.dns_hook`)

An HTTP endpoint that publishes DNS-01 records in the form of lego's `httpreq`
provider: `POST <endpoint>/present` and `POST <endpoint>/cleanup` with JSON body
`{"fqdn": "_acme-challenge.<name>.", "value": "<digest>"}` and HTTP basic
authentication.

| Field | Type | Default | Required | Rule |
|---|---|---|---|---|
| `endpoint` | string | none | yes | `http://` or `https://` base URL, at most 2,048 characters, with no credentials, query or fragment. |
| `username` | string | none | yes | 1-64 printable characters without `:`. |
| `password_file` | path | none | yes | Absolute path of a file holding the password; read for every call, so a rotated password needs no reload. A regular file of at most 64 KiB of text, as `dns_provider.api_token_file`. |
| `propagation_seconds` | integer | `10` | no | At most 600. Wait after publishing before asking the CA to validate; with `propagation_check`, the longest wait for the records to show (1-300, within the 600 s an order may take). |
| `propagation_check` | object | none | no | Look the records up instead of waiting a fixed time (feature `dns-check`, in the released programs; a build without it refuses the document). |

`propagation_check` fields. Every 2 s each `_acme-challenge` TXT record is asked
of every authoritative nameserver of its zone (the closest enclosing name with
NS records, found through the resolvers; CNAMEs followed, at most 8; TCP when a
UDP answer is truncated; 3 s per question); validation is asked for once all
serve the value, and the order fails with the record and the reason when
`propagation_seconds` passes first (the limit holds inside a round as well).
A nameserver counts as serving the record when one of its addresses (one IPv4
and one IPv6 at most) answers with it. The nameservers and their addresses come
from DNS, so whoever runs a certificate name's zone decides where these
questions go (fixed-form TXT questions for `_acme-challenge` names, nothing
else); errors name the resolvers and nameservers asked. An order's challenges
are limited to 540 s, so the published records are always cleaned up within
the order's 600 s.

| Field | Type | Default | Required | Rule |
|---|---|---|---|---|
| `resolvers` | list of `ip:port` | `/etc/resolv.conf` | no | At most 8. Recursive resolvers that find the zone and its nameservers' addresses. |
| `nameservers` | list of `ip:port` | none | no | At most 8. Asked instead of the zone's own nameservers (a hidden primary, a split-horizon setup). |
| `nameserver_port` | integer | `53` | no | The port of the zone's nameservers; not 0. |

## 11. `cache`

The process-wide response cache. Routes opt in with `middlewares.cache`.

| Field | Type | Default | Rule |
|---|---|---|---|
| `memory_bytes` | integer | `67108864` (64 MiB) | 1 MiB to 1 TiB. When it is full, what was asked for only once goes first; pages that were asked for again are kept apart from it, so a crawler or a scan does not push out the popular ones. |
| `max_object_bytes` | integer | `8388608` (8 MiB) | At least 1 and at most a quarter of `memory_bytes`. Larger responses pass through without being stored. |
| `disk` | DiskCache | absent | Second tier on disk. |

`disk`: every stored response is also written there, survives restarts, and
answers when memory has evicted it.

| Field | Type | Default | Required | Rule |
|---|---|---|---|---|
| `path` | path | none | yes | Absolute, at most 1,024 bytes; a directory only the gateway uses (created with mode 0700). |
| `max_bytes` | integer | `1073741824` (1 GiB) | no | 16 MiB to 16 TiB. |

## 11a. `geoip`

The databases that `middlewares.countries`, `middlewares.asn` and
`blocklist.asns` look clients up in. The gateway does not ship them; download
them under their provider's licence (see SECURITY.md).

| Field | Type | Default | Rule |
|---|---|---|---|
| `database` | path | none | The country of an address. Absolute, at most 1,024 bytes; a MaxMind DB (`.mmdb`) regular file of at most 128 MiB, opened without following a link in its last part and without waiting (a FIFO is refused at once): GeoLite2-Country, DB-IP Country Lite, IPinfo country, or a city database. The country is read from `country.iso_code`, else `registered_country.iso_code`, else a top-level `country_code`. |
| `asn_database` | path | none | The network operator of an address, with the same rules for the file: GeoLite2-ASN, DB-IP ASN Lite or IPinfo. The number is read from `autonomous_system_number`, else from a top-level `asn` (`"AS64496"`). It is read only while a running rule names an AS number, so it costs no memory otherwise. |

At least one of the two is set. A file is read into memory every time a configuration is applied (also when
the document is unchanged), so replacing the file and applying again loads the
new data. An apply is refused, and the previous database stays live, when the
file cannot be opened, is not a regular file, is not a valid MaxMind DB
(search tree and data section are verified) or has no country records (AS
numbers); the error is reported at `geoip.database` or `geoip.asn_database`. A gateway built without the `geoip`
cargo feature refuses any document that has `geoip` (message: "built without
country filtering"). The feature adds about 49 KB to the release binary.

### Automatic updates (admin panel)

With the admin panel, Settings → Country and network databases can keep the
DB-IP Lite Country and ASN files (CC BY 4.0) current without any manual
download. It is a setting of the panel (`geoip_auto_update`, off by default),
not a field of the document; what it changes in the document is
`geoip.database` and `geoip.asn_database`.

- The panel checks on start, when the setting is turned on, and daily. When no
  file of the current UTC month is installed it downloads
  `https://download.db-ip.com/free/dbip-country-lite-YYYY-MM.mmdb.gz` and
  `dbip-asn-lite-YYYY-MM.mmdb.gz` from the same place (the URL is built from the date alone; the previous month is used when the new
  month's file is not published yet, which is the case on the 1st). A
  download is at most 64 MiB compressed and 256 MiB unpacked, has a deadline,
  uses TLS with the bundled root certificates and follows no redirect.
- The file is unpacked next to its place, flushed, checked (a MaxMind DB that
  verifies, has country records and answers 8.8.8.8 with a two-letter code, or
  with an AS number) and only then renamed into
  `<geoip dir>/dbip-country-lite-YYYY-MM.mmdb` or `dbip-asn-lite-YYYY-MM.mmdb`
  (mode 0644). When the ASN file cannot be had, the country file is put to use
  all the same and the panel shows the error. The gateway is then pointed at it through the usual versioned path
  (validate, record, apply) as a new configuration version with the note
  "geoip database updated to YYYY-MM" and audit entries `geoip.downloaded` and
  `geoip.updated`. The previous file stays until the gateway has accepted the
  new one; then only the two newest files of each kind are kept.
- The configuration is changed when the setting is on (a missing `geoip` section
  is created), or when `geoip` already names one of the panel's files.
  A database you set up yourself (GeoLite2, IPinfo) is never replaced while the
  setting is off; while it is on, the path is managed by the panel (shown
  read-only).
- A failed download, a bad file or a refused apply keeps the database in use,
  is logged, and is shown in the panel (last error and time); the next try is a
  day later. "Update now" checks at once (one request per five minutes).
- Where the files live: the panel's `--geoip-dir`. The installer creates
  `/var/lib/ployrix-gateway-geoip` (owner the panel's account, group the
  gateway's, mode 0750), passes it to the panel and lets the panel's unit write
  there. The panel's own data directory is 0700 and cannot be read by the
  gateway, so it is not used. Without `--geoip-dir` the updates are not offered.
- API (config writers; CSRF on every write): `GET`/`PUT /api/v1/settings/geoip`
  (`{"enabled": true}`), `GET /api/v1/geoip/status` (`enabled`, `available`,
  `source`, `installed_month`, `installed_asn_month`, `path`, `asn_path`, `managed`, `last_check`, `last_error`,
  `next_check`, `attribution`), `POST /api/v1/geoip/update-now`. The two paths
  are for accounts with `settings`.

**Attribution (CC BY 4.0).** DB-IP asks for a link to <https://db-ip.com> where
its data is used. The panel shows "IP geolocation by DB-IP" with that link in
Settings → Country and network databases whenever the database in use is DB-IP's. If you
show results of country lookups to your own visitors or publish them, add the
same notice (for example "IP geolocation by DB-IP", linked to https://db-ip.com)
to your site. The gateway's built-in 403 page carries none: it does not show
the data, only acts on it.

## 11a-2. `blocklist`

Clients no route answers, whatever the route says. HTTP requests that match a
route get 403 through the usual error pages, before any middleware runs; on
TCP routes the connection is closed, and on UDP routes the datagram is dropped. The client is the same address the IP
deny list sees. ACME challenges are not affected.

```json
"blocklist": {
  "sources": ["spamhaus-drop", "/etc/ployrix-gateway/bad.txt"],
  "addresses": ["203.0.113.0/24"],
  "asns": [64496],
  "except": ["203.0.113.7"]
}
```

| Field | Type | Default | Rule |
|---|---|---|---|
| `sources` | array of strings | `[]` | At most 16 lists: `spamhaus-drop`, an `https://` address, or the absolute path of a file. |
| `addresses` | array of strings | `[]` | Your own addresses and CIDR ranges; at most 4,096. |
| `asns` | array of integers | `[]` | AS numbers; at most 1,024. Needs `geoip.asn_database`. |
| `except` | array of strings | `[]` | Addresses and ranges that are never refused by the three above; at most 4,096. |

At least one of `sources`, `addresses` and `asns` must have an entry.

A list is text with one address or CIDR range a line; what follows a space,
`;` or `#` is a comment. JSON Lines with a `cidr` field (the format of
Spamhaus) are read too.

- `spamhaus-drop` is the DROP list of [The Spamhaus
  Project](https://www.spamhaus.org/blocklists/do-not-route-or-peer/)
  (IPv4 and IPv6): networks hijacked or run by spam and malware operations.
  It is free of charge under Spamhaus's terms; the data stays © The Spamhaus
  Project SLU. The gateway downloads it once a day. Nothing about your
  visitors is sent.
- An `https://` list is downloaded once a day. After a failure it is tried
  again after a minute, then less often, at least every hour. The certificate
  is checked, redirects are not followed, and the server must have a public
  address. The last good copy is kept in `<state dir>/blocklists` and is used
  at the next start.
- A file is looked at every 5 seconds and read again when it changed. A new
  document whose file cannot be read is refused; a file that disappears later
  leaves the last good list in use.
- An apply does not wait for a download: until the first one is there, that
  list blocks nobody.
- Entries of downloaded lists that are not public addresses, or wider than
  a `/8` (IPv4) or `/16` (IPv6), are skipped. A downloaded list that is empty,
  mostly unreadable, or holds more than a sixteenth of the public IPv4
  addresses (or 2^115 IPv6 ones) is refused and the list before it stays in
  use. To block that much on purpose, use a file of your own or the routes'
  `countries`. The same bound holds for all downloaded lists together: when they
  pass it, the widest is left out, its `error` says so, and the others stay in
  use. A list holds at most 500,000 entries and 16 MiB.
- Put a key to a list in the query (`?key=…`): the query is left out of logs,
  metrics, `GET /blocklist` and what panel viewers see. The path is not.

`GET /blocklist` on the admin API answers how each list is doing:
`{"sources": [{"source", "entries", "skipped", "updated_at", "error"}]}`.

Metric: `gateway_blocklist_refused_total{list}`; `list` is the source (an
address without its query), `addresses` or `asns`.

Downloads need the `api-gateway` cargo feature (on by default); a gateway built
without it refuses `https://` lists and `spamhaus-drop`. See ADR
[G0021](adr/G0021-networks-and-bad-addresses.md).

## 11b. `api_gateway`

Consumers, their API keys and JWT subjects, the JWT issuers, token
introspection endpoints and OpenID Connect clients that routes use, quotas,
rate limits and analytics (ADR G0011). Needs the `api_gateway` module (on by default) and a
build with the `api-gateway` cargo feature (default); a build without it refuses
any document that has this section or the route middlewares below ("built
without the API gateway"). The document never holds a key: only
`sha256:<hex>` of the whole key. Keys are issued by the admin panel (below) or
by any tool that follows the same format.

| Field | Type | Default | Rule |
|---|---|---|---|
| `consumers` | array of Consumer | `[]` | At most 10,000; ids unique. |
| `jwt_providers` | array of JwtProvider | `[]` | At most 16. |
| `introspection_providers` | array of IntrospectionProvider | `[]` | At most 16. |
| `oidc_clients` | array of OidcClient | `[]` | At most 16. |
| `ldap_directories` | array of LdapDirectory | `[]` | At most 16. |
| `analytics` | Analytics | see below | Bounds of the in-memory usage analytics. |
| `quotas` | QuotaSettings | see below | Persistence of quota counters. |

Ids of JWT providers, introspection providers, OIDC clients and LDAP
directories are unique across the four lists ("duplicate provider or client id"); a consumer's
`jwt_subjects` may name any of them.

Files a provider or client reads (`client_secret_file`, `cookie_key_file`,
`ca_bundle`) are absolute paths; the admin panel refuses paths in system
directories (`/etc`, `/root`, `/home`, ...) and in the gateway's and panel's own
directories for everyone, so keep such secrets in a directory of their own
(for example `/srv/ployrix-gateway/secrets`, mode 0700, owned by the
gateway's account). The panel judges a path both as written and with every
symbolic link resolved, so a link into a protected place is refused too.
The gateway opens `client_secret_file` and `cookie_key_file` without
following a link (`O_NOFOLLOW`) and reads them only when they are regular
files of mode 0600 or 0400 (no permission for group or others) of at most
4 KiB; anything else is an error (the document is refused for a cookie key,
the login or introspection call fails for a client secret). On Kubernetes,
mount the secret with `defaultMode: 0400` and name the file under
`..data/` (the mounted name itself is a link). A secret file holds the
secret on its first line; it is read when first needed and again after
60 s, so a rotated secret is picked up without a reload. Secrets never
appear in the document, in the admin API or in logs.

### Consumer

| Field | Type | Default | Rule |
|---|---|---|---|
| `id` | string | none | An id (1-128 of `a-z`, `0-9`, `.`, `_`, `-`, starting with a letter or digit); sent upstream in the consumer header. |
| `name` | string | none | 1-128 characters without control characters. |
| `tenant` | string | absent | An id. A consumer with a tenant is accepted only on routes of that tenant (key or token of another tenant's consumer: 401 / not a consumer); without one it is accepted on any route that uses `api_key` or `jwt`, and `scopes` are the only way to keep its callers apart. |
| `tags` | array of strings | `[]` | At most 16, each 1-64 characters of `a-z`, `0-9`, `.`, `_`, `-`. |
| `enabled` | bool | `true` | `false` refuses every key and token of the consumer (401 / 403). |
| `api_keys` | array of ApiKey | `[]` | At most 16; key ids unique across all consumers. |
| `jwt_subjects` | array of `{"provider", "subject"}` | `[]` | At most 16; the provider (a JWT or introspection provider, an OIDC client or an LDAP directory) must exist; a (provider, subject) pair belongs to one consumer. |
| `quota` | Quota | absent | The consumer's requests per calendar window, over all its keys and tokens. |
| `rate_limit` | RateLimit | absent | The consumer's own token bucket (`average`, `burst`, `period_seconds` as in section 6; `key` must be `ip` or absent), on every route it calls. Its state survives document changes while these settings stay the same. |

### ApiKey

A key is `pgk_<id>_<secret>`: `<id>` 16 lowercase hex characters (8 random
bytes, used for lookup and shown in listings), `<secret>` 64 lowercase hex
characters (32 random bytes), 85 characters in all.

| Field | Type | Default | Rule |
|---|---|---|---|
| `id` | string | none | The key's 16 hex id. |
| `hash` | string | none | `sha256:` followed by the 64 hex SHA-256 of the whole key. |
| `scopes` | array of strings | `[]` | At most 32, each 1-128 visible ASCII characters without spaces, quotes or backslashes. |
| `label` | string | absent | 1-128 characters without control characters. |
| `created_at` | integer | absent | Unix seconds; informational. |
| `expires_at` | integer | absent | Unix seconds; the key is refused from that second on (rotation sets it). |
| `revoked` | bool | `false` | `true` refuses the key. |
| `quota` | Quota | absent | The key's own quota, counted besides its consumer's (both must allow a request). |

### Quota

| Field | Type | Default | Rule |
|---|---|---|---|
| `per_minute` | integer | absent | 1 to 10^12. |
| `per_hour` | integer | absent | 1 to 10^12. |
| `per_day` | integer | absent | 1 to 10^12. |
| `per_month` | integer | absent | 1 to 10^12. |

A consumer's or key's quota names at least one window. Windows are calendar
windows in UTC (the minute, hour, day and month that contain the request); a
counter starts again at the window's start. A refused request is not counted.
Which quotas apply to a request on an authenticated route: the route's own
`quota` middleware if it has one (counted per caller; `{}` exempts the route),
otherwise the key's and the consumer's. A request over a quota gets 429 with
`Retry-After` (seconds until the refusing window ends) and the
draft-ietf-httpapi-ratelimit-headers fields, which also go on every answer
counted against a quota:

```
RateLimit-Policy: "minute";q=100;w=60, "day";q=10000;w=86400
RateLimit: "minute";r=37;t=23
```

(`RateLimit` names the window with the fewest requests left: `r` requests
remaining, `t` seconds until it resets). With further nodes the panel keeps
the counts of all its gateways together, about once a second and without a
setting; so it does with rate limits (ADR G0020: how exact this is, and what
is not shared). A gateway that has no contact with the panel counts alone.
Counters are kept in two budgets: 200,000 for consumers, keys and route
quotas of consumers, and 100,000 for route quotas of callers that are no
consumer (token subjects, tokens without a subject), so a flood of
made-up subjects never takes room from consumers. A counter is idle once every
window it is limited in has passed (a minute quota does not keep its counter
for the month). When a budget is full, idle counters are swept at most every
10 s; a new subject that still finds no room is counted in its route's shared
overflow counter against the same quota (fail closed: such callers share one
budget instead of going unlimited; a warning is logged once). They survive
document changes; with `quotas.persist` and a state directory (`--state-dir`)
the day and month counters also survive a restart (overflow counters are not
saved).

### Analytics

| Field | Type | Default | Rule |
|---|---|---|---|
| `max_consumers` | integer | `500` | 10 to 10,000. Consumers (and token subjects) tracked one by one; later ones are counted together as consumer `_other`. |
| `max_series` | integer | `1,000` | 100 to 20,000. (route, consumer, key) combinations tracked; later ones go to `_other`. |
| `prometheus_consumer_label` | bool | `false` | Also export `gateway_api_consumer_requests_total{route,consumer,code}` (`code` is the status class). Off by default: a label per consumer multiplies the series Prometheus stores. |

Every request on a route with API authentication (refused ones included) is
counted per route, consumer (`-` when none) and key id: requests by status
class, a latency histogram (p50/p95/p99), and the 16 most frequent error
statuses. The last hour is kept in minute buckets and the last 24 hours in hour
buckets, in memory (lock-free counters; at most `max_series` series of about
1 KiB). Analytics start empty when the gateway starts. Refusals are also
exported as `gateway_api_refusals_total{route,reason}` (`unauthorized`,
`forbidden`, `unavailable`, `rate_limited`, `quota_exceeded`).

### QuotaSettings

| Field | Type | Default | Rule |
|---|---|---|---|
| `persist` | bool | `true` | Write day and month counters to `api-quotas.json` in the state directory (when the gateway has one): every `flush_seconds` when something changed, and at shutdown. The file is written to a temporary file, synced and renamed (mode 0600); counters of past days and months are dropped; a missing or damaged file starts from zero (logged). At most `flush_seconds` of counts are lost on a crash. |
| `flush_seconds` | integer | `30` | 5 to 3,600. |

### JwtProvider

| Field | Type | Default | Rule |
|---|---|---|---|
| `id` | string | none | An id. |
| `tenant` | string | absent | An id. A route of another tenant that names the provider is refused when the document is validated; without a tenant any route may use it (separate by `scopes` then). |
| `issuer` | string | none | Compared exactly with the token's `iss`; 1-2,048 characters. |
| `audiences` | array of strings | none | 1-16; the token's `aud` (string or array) must contain one. |
| `jwks_url` | string | absent | `https://` URL without credentials or fragment, at most 2,048 characters. Absent: discovered from `<issuer>/.well-known/openid-configuration` (OpenID Connect Discovery), which needs an `https://` issuer without a query. |
| `ca_bundle` | path | absent | PEM roots that replace the system roots for this URL (private CA), at most 1 MiB. Read at apply (an unreadable file refuses the document) and again at every scheduled refresh; a file that cannot be read then keeps the previous roots and is logged. |
| `allow_private_addresses` | bool | `false` | Allow `jwks_url` to resolve to loopback, private, link-local, site-local, shared, documentation, Teredo, 6to4, NAT64 local-use, discard or other non-public addresses (64:ff9b::/96 is judged by the IPv4 address it embeds). |
| `algorithms` | array | `["RS256"]` | 1-9 of `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `EdDSA`. HMAC (`HS*`) and `none` do not exist here. |
| `leeway_seconds` | integer | `30` | 0-300; clock skew allowed for `exp`, `nbf`, `iat`. |
| `refresh_seconds` | integer | `3600` | 60-86,400; how often the keys are fetched again. |
| `min_refetch_seconds` | integer | `30` | 1-3,600; a token with an unknown `kid` fetches the keys at most this often. |
| `max_stale_seconds` | integer | `86400` | 60-604,800 and at least `refresh_seconds`; how long fetched keys are used while the issuer cannot be reached. Afterwards tokens of this provider get 503 until a fetch succeeds. |
| `consumer_claim` | string | `sub` | The claim mapped through `jwt_subjects`. |
| `scope_claim` | string | `scope` | A space-separated string or an array of strings (at most 64 scopes). |

The JWKS is fetched by a background task per provider (at apply and every
`refresh_seconds`), never while holding a request longer than 5 s (a request
whose token names an unknown `kid` while another fetch is running does not wait
for it when keys are cached: it is answered from the cache, 401 for an unknown
key): the host is
resolved once, every address is checked (see `allow_private_addresses`), the
connection goes to the checked address with the host name for TLS, no
redirects, at most 10 s, 64 KiB and 64 keys. Keys of type `oct`, keys with
`use` other than `sig`, and keys whose own `alg` differs from the token's are
never used. An issuer that is down never refuses a document; its state is in
`GET /api-gateway/jwt-providers` and the module's health (`degraded`).

Discovery (no `jwks_url`): the discovery document is fetched under the same
rules (64 KiB) before each key fetch; its `issuer` must equal the provider's
`issuer` exactly (OpenID Connect Discovery §4.3; a trailing `/` of the
configured issuer is not added or removed), and its `jwks_uri` (and, for OIDC
clients, `authorization_endpoint`, `token_endpoint`) must be `https://` URLs.
A document naming another issuer is refused and the provider stays without keys
(`last_error` says why). The JWKS URL in use is shown with `"discovery": true`.

### IntrospectionProvider

OAuth 2.0 token introspection (RFC 7662) for opaque access tokens.

| Field | Type | Default | Rule |
|---|---|---|---|
| `id` | string | none | An id. |
| `tenant` | string | absent | As for JwtProvider. |
| `introspection_url` | string | none | `https://` URL. |
| `client_id` | string | none | 1-256 printable characters. |
| `client_secret_file` | path | none | The client secret (see above). |
| `client_auth` | string | `basic` | `basic` (HTTP Basic, RFC 6749 §2.3.1) or `post` (`client_id` and `client_secret` in the form). |
| `issuer` | string | absent | When set, the answer's `iss` must equal it. |
| `audiences` | array of strings | `[]` | 1-16; the answer's `aud` must contain one. Required unless `accept_any_audience`: an authorization server answers `active` for tokens of every resource it serves, so without it a token issued for another API would pass. |
| `accept_any_audience` | bool | `false` | Accept active tokens whatever their `aud`; only for a server that issues tokens for this API alone. Not together with `audiences`. |
| `ca_bundle`, `allow_private_addresses` | | | As for JwtProvider. |
| `cache_seconds` | integer | `60` | 0 to 3,600. An active answer is reused this long, never past the token's `exp`; 0 asks every time. |
| `negative_cache_seconds` | integer | `5` | 0 to 30. An inactive answer is reused this long. Failures (timeouts, errors) are never cached. |
| `max_cache_entries` | integer | `10,000` | 100 to 100,000, for active and for inactive answers each (kept apart: junk tokens fill only the inactive side and never push out an active answer). Answers are cached by SHA-256 of the token, never the token. |
| `timeout_ms` | integer | `3,000` | 100 to 10,000. The whole call (at most 64 at a time per provider); longer is 503. |
| `leeway_seconds` | integer | `30` | 0 to 300, for `exp` and `nbf`. |
| `consumer_claim` | string | `sub` | Mapped through `jwt_subjects` (provider = this id). |
| `scope_claim` | string | `scope` | Space-separated string or array. |

A token is active only when the answer is `200` JSON with `"active": true` (the
boolean), `exp` (if present) in the future and `nbf` (if present) past, and the
`iss`/`aud` checks pass. Answers are at most 64 KiB; redirects are not
followed; the endpoint's address is checked like a JWKS URL. Every token
that is not cached costs a call, and anyone can make tokens up: give
introspection routes a `rate_limit` by address (key `ip`, which runs before
authentication). A document with an introspection route without one is
accepted with a warning in the gateway's log (`routes[i].middlewares.rate_limit`).

### OidcClient

OpenID Connect login for browsers (authorization code flow with PKCE), used by
the route middleware `oidc`.

| Field | Type | Default | Rule |
|---|---|---|---|
| `id` | string | none | An id; also part of the cookie names. |
| `tenant` | string | absent | As for JwtProvider. |
| `issuer` | string | none | `https://`, no query; discovered as above. |
| `client_id` | string | none | 1-256 printable characters; also the ID token's required audience. |
| `client_secret_file` | path | absent | Absent: a public client (PKCE only). |
| `client_auth` | string | `basic` | As for IntrospectionProvider. |
| `scopes` | array of strings | `["openid"]` | Must contain `openid`. |
| `redirect_path` | string | `/_oidc/callback` | The callback path on the route's host; register `https://<host><redirect_path>` at the provider. A path starting with one `/`, printable ASCII without `?`, `#` or `\`. |
| `logout_path` | string | `/_oidc/logout` | Ends the session here, and at the provider (`provider_logout`). |
| `provider_logout` | bool | `true` | After a logout, send the browser to the provider's `end_session_endpoint` when its discovery document names one, with `client_id`, the ID token as `id_token_hint` and, when `post_logout_path` is set, `post_logout_redirect_uri`. Without it the next visit logs the same user in again unasked. |
| `post_logout_path` | string | absent (`/`) | Where logout sends the browser; a local path as above. When set, register `https://<host><post_logout_path>` at the provider as well: it is where its logout page leads back to. |
| `groups_claim` | string | `groups` | Where the ID token names the user's groups: a claim (one whose name has dots is found first) or a path into one, `realm_access.roles`. A list of texts, or one text that is one group; the first 256 names of at most 256 bytes are read. |
| `cookie_key_file` | path | absent | 32 to 4,096 bytes (a secret file, mode 0600 or 0400, see above): the session cookie's HMAC key, and through HKDF-SHA256 the login cookie's AES-256-GCM key. Set it so a login that has begun can finish after a restart or on another node. Sessions themselves are in one gateway's memory: after a restart, or on another node, the browser is sent to the provider, which as a rule sends it straight back. Absent: a random key per start. |
| `session_seconds` | integer | `28,800` | 300 to 604,800; how long a session lasts at most. In that time it is confirmed at the provider, when that gave a refresh token (see below). |
| `max_sessions` | integer | `10,000` | 10 to 100,000. When full, expired sessions go; when it is still full of live sessions a new login is refused with 503 (`Retry-After: 60`): nobody is logged out to make room. |
| `max_sessions_per_subject` | integer | `5` | 1 to 100 sessions per user; a further login ends that user's oldest session. |
| `max_pending` | integer | `1,000` | 10 to 10,000 used logins remembered (each until its 10 minutes end) so a replayed callback is refused. Logins in progress are not kept by the gateway (see below). |
| `algorithms`, `leeway_seconds`, `ca_bundle`, `allow_private_addresses` | | | As for JwtProvider (for the ID token and the provider's endpoints). |

The flow: a request without a valid session (GET or HEAD; other methods get
401) is redirected (302) to the provider's `authorization_endpoint` with
`state`, `nonce` and an S256 `code_challenge`, all 256-bit random values. The
login in progress (state, nonce, code verifier, return path, redirect URI, an
expiry 10 minutes ahead) travels in the `__Host-pgw_<id>_login` cookie, sealed
with AES-256-GCM (random nonce per cookie): the gateway keeps nothing per
login, so unauthenticated requests cannot push out a real user's login. The
callback needs that cookie, unexpired and opening with the gateway's key, the
same `state`, and a state not used before (used states are remembered until
they expire, at most `max_pending`; a login is used once, whatever the code
exchange answers). The code is exchanged with the verifier at the
`token_endpoint` (10 s, same outbound rules) and the ID token verified with the
provider's discovered keys: signature, `iss`, `aud` = `client_id`, `exp`,
`nonce`, and `azp`: when present it must be `client_id`, and an ID token with
several audiences must have it (OpenID Connect Core §3.1.3.7). Then the session
cookie `__Host-pgw_<id>` is set and the browser goes back to the path it asked
for (only a local path; anything else, or one too long for the cookie, becomes
`/`). Cookies: `Path=/; Secure; HttpOnly; SameSite=Lax`; the session cookie's
value is a random session id with an HMAC-SHA256 tag; the session itself
(subject, e-mail) stays in the gateway's memory. A cookie whose tag does not
verify is no session. The e-mail is kept (and sent in `email_header`) only when
the ID token's `email_verified` is the boolean `true`. The gateway's cookies
are removed before the request goes upstream. A route with `oidc` must listen
only on `https` listeners.

A provider that gives a refresh token at login (most do for the scope
`offline_access`; Keycloak without it) is asked with it whether the session
still stands: as often as the access token runs out (`expires_in`), at most an
hour apart, by the first request that comes after that and before that request
goes on. When it answers `invalid_grant`, `access_denied` or
`unauthorized_client` (the user was disabled, or logged out there) the session
ends and the browser is sent to log in. `invalid_client`, or
`unauthorized_client` with status 401, says that the gateway's own secret is
wrong: sessions go on for 15 minutes, time to put it right, and end then. An ID token in the
answer must be the same user's, is checked as at login, and brings the current
groups and e-mail address; one that names no groups any more also leads to a
new login. A provider that cannot be reached, or fails otherwise, leaves the session as
it is, is asked again a minute later, and is named in the log. Refresh tokens
are used once, kept in memory only and never logged or sent on. Without one,
the groups and the user's being there are those of the login until
`session_seconds` end.

Logout (`logout_path`) is a `POST` from the site itself: the request's
`Origin` must be `https://<host>` of the request (port included when not 443),
or, when the browser sent no `Origin`, `Sec-Fetch-Site` must be `same-origin`.
`GET` and other methods get 405 (`Allow: POST`), a POST from elsewhere 403;
neither ends the session. A logout answers 303 to the provider's logout page
(`provider_logout`), or to `post_logout_path`. An application logs out with a
form (`<form method="post" action="/_oidc/logout">`); a page with a
Content-Security-Policy that has `form-action` must allow the provider there.
With `fetch(logout_path, {method: "POST"})` only the session here ends: a
script cannot follow to another site, so the answer (told by
`Sec-Fetch-Mode`) stays on this one.

### LdapDirectory

A directory that checks names and passwords (OpenLDAP, Active Directory and
others that speak LDAP v3), for routes with the middleware `ldap`. The design
is in ADR G0022.

| Field | Type | Default | Rule |
|---|---|---|---|
| `id` | string | none | Unique across the four lists. |
| `tenant` | string | absent | Only this tenant's routes may use it. |
| `urls` | array of strings | none | 1 to 4 servers of the same directory: `ldaps://host` (port 636) or `ldap://host` (port 389), with `:port` if it is another. Private addresses are allowed, as directories are nearly always on one. |
| `start_tls` | bool | `true` | Encrypt `ldap://` servers with StartTLS before anything is sent. `false`: passwords cross the network readable; the gateway then connects to private addresses only. |
| `ca_bundle` | absolute path | absent | PEM roots that alone are trusted; without it, the system's. The server's certificate must name the host in `urls` and be issued by a CA. A self-signed certificate that is itself marked as a CA (`openssl req -x509` makes such ones) is refused. |
| `bind_dn` | string | absent | The account that looks users up. Absent, without `user_dn`: the directory is asked without signing in. |
| `bind_password_file` | absolute path | absent | Its password, on the first line. Goes with `bind_dn`. |
| `user_dn` | string | absent | Try the visitor's password under this name, `{user}` being what they typed: a DN (`uid={user},ou=people,dc=example,dc=com`) or a login (`{user}@corp.example.com`). Instead of `bind_dn`. |
| `base_dn` | string | absent | Where users are looked up, with everything below it. Required except with a DN in `user_dn`. |
| `user_filter` | string | `(uid={user})` | The visitor's entry. More than one match is refused. Active Directory: `(sAMAccountName={user})`. |
| `user_attribute` | string | `uid` | Names the user to the application, in limits and in quotas. Active Directory: `sAMAccountName`. |
| `email_attribute` | string | `mail` | |
| `group_attribute` | string | `memberOf` | The user's groups in their entry. |
| `group_base_dn` | string | absent | Look the groups up below this entry instead, for directories that keep no list with the user. |
| `group_filter` | string | `(\|(member={dn})(uniqueMember={dn})(memberUid={user}))` | Which groups are the user's; `{dn}` is their entry. Active Directory, groups within groups: `(member:1.2.840.113556.1.4.1941:={dn})`. |
| `cache_seconds` | integer | `60` | 0 to 3600. How long a right password is remembered: a changed password or a disabled account may get in that much longer. |
| `timeout_ms` | integer | `5000` | 100 to 30000, over all servers together. |

What a visitor types is one value of a filter or a name, whatever characters
it has. Names of more than 256 bytes and empty passwords are refused without
asking (a directory takes an empty password as "not signing in" and says yes).

A server that does not answer goes last for 30 seconds. A wrong password is
remembered for 10 seconds, and equal questions at the same time are asked once,
so a page with many pictures does not use up the directory's own lockout. When
the directory refuses `bind_dn`, it is not tried again for a minute. Up to
1,000 groups are read. Referrals are not followed. In Active Directory the
primary group (usually `Domain Users`) is not in `memberOf`.

### Route `api_key` (ApiKeyAuth)

| Field | Type | Default | Rule |
|---|---|---|---|
| `header` | string | absent | Read the key from this header only (a header name; not `Cookie`, `Host` or other connection headers). Absent: `Authorization: Bearer <key>` or `X-API-Key: <key>`; both at once, or a repeated header, is refused. |
| `query_parameter` | string | absent | Also accept the key as this query parameter (`[A-Za-z0-9_.-]`, 1-64). Off by default: URLs end up in browser history and other proxies' logs. The gateway's own access log shows the parameter as `name=***`. |
| `scopes` | array of strings | `[]` | Every one must be in the key's `scopes`. |
| `consumer_header` | string | absent | Send the consumer id upstream in this header (e.g. `X-Consumer-Id`). Any copy the client sent is removed first, on every request of the route, including spellings that differ only by `_` for `-` (`X_Consumer_Id`), which CGI, FastCGI, WSGI and nginx with `underscores_in_headers` fold to the same name. The same goes for the key header (`X-API-Key`). |

### Route `jwt` (JwtAuth) and `introspection`

| Field | Type | Default | Rule |
|---|---|---|---|
| `provider` | string | none | A `jwt_providers` id. The token is read from `Authorization: Bearer`. |
| `scopes` | array of strings | `[]` | Every one must be in the token's scopes. |
| `require_consumer` | bool | `false` | Refuse (403) tokens whose subject is no enabled consumer's. A subject of a disabled consumer is always refused. |
| `consumer_header` | string | absent | The consumer id; for a subject that maps to no consumer `jwt:<provider id>:<subject>` (never the bare subject, so an identity provider's user named `acme` cannot pass for consumer `acme`; consumer ids cannot contain `:`). Client copies, `_` spellings included, removed first. |
| `forward_token` | bool | `false` | Keep `Authorization` for the upstream (it is removed otherwise). |

`introspection` has the same fields; `provider` names an
`introspection_providers` entry and unmapped subjects are sent as
`oauth:<provider id>:<subject>`.

### Route `oidc` (OidcAuth)

| Field | Type | Default | Rule |
|---|---|---|---|
| `client` | string | none | An `oidc_clients` id (of the route's tenant, or of none). |
| `consumer_header` | string | absent | The consumer id the subject maps to, else `oidc:<client id>:<subject>`. Client copies removed first. |
| `email_header` | string | absent | The ID token's `email`, only when its `email_verified` is `true` (left out otherwise, and when it does not fit a header). Client copies are always removed. Must differ from `consumer_header`. |
| `groups` | array of strings | `[]` | At most 64. A user in none of them gets 403; empty: everybody who can log in. Compared exactly (case, and the leading `/` of Keycloak's group paths, count) with the names in the client's `groups_claim`. |
| `groups_header` | string | absent | The user's groups upstream, separated by commas; `%`, commas and anything but printable ASCII in a name are percent-encoded, and names that do not fit 8 KiB are left out. Client copies are always removed. Must differ from the other two. |

### Route `ldap` (LdapAuth)

| Field | Type | Default | Rule |
|---|---|---|---|
| `directory` | string | none | An `ldap_directories` id (of the route's tenant, or of none). |
| `groups` | array of strings | `[]` | At most 64. A user in none of them gets 403; empty: everybody in the directory. A name (`ops`), which any group of that name has wherever it is, or a whole entry (`cn=ops,ou=groups,dc=example,dc=com`). Capital letters do not matter. |
| `user_header` | string | absent | The user's name (`user_attribute`, so always the directory's spelling; of several values the one in the entry's own name, else the first in alphabetical order). Client copies are always removed. |
| `email_header` | string | absent | Their e-mail address. |
| `groups_header` | string | absent | The names of their groups (`ops`, not the whole entry), separated by commas, written as with `oidc`. Two groups of the same name in different places look the same here: tell them apart with `groups`. |

The browser asks for a name and a password (HTTP Basic authentication) and
sends them with every request: use `https` listeners only (a warning says so
otherwise). `Authorization` is removed before the request goes on. In quotas,
limits and analytics the user is `ldap:<directory id>:<name>`, and a
consumer's `jwt_subjects` may name them.

A wrong name or password is a failure for `login_guard`, which such a route
always has, counted over all routes of the directory. Without a directory that answers, nobody gets in (503); who was
let in within `cache_seconds` still does.

### Route `quota`

A Quota (see above) counted per caller of this route instead of the key's and
consumer's quotas; `{}` exempts the route from them. Needs API authentication on
the route. The caller is the consumer, else the token's subject; a token without
a usable subject (none, or longer than 256 bytes) is counted by its SHA-256, so
a route quota or a `rate_limit` keyed by consumer, key or subject always
applies (it never falls back to "no limit").

Answers: no or bad credential `401` with `WWW-Authenticate: Bearer realm="api"`
(tokens: `error="invalid_token"`); a missing scope `403` (`insufficient_scope`);
(`ldap`: `Basic realm="restricted"`); JWT keys, the introspection endpoint or
the LDAP directory not available `503` with `Retry-After: 30`; over a rate limit or quota `429` (above). A refused request
never reaches the upstream. One route has at most one of `api_key`, `jwt`,
`introspection`, `oidc` and `ldap`, none together with `basic_auth` or `cache`; `quota`
and a `rate_limit` keyed by consumer, key or subject need one of them; the route
action must be `forward` or `php`. Order on a request: address allow list and
countries, rate limit by address, redirect, basic auth, API authentication,
rate limit by consumer/key/subject, the consumer's own rate limit, quotas.
Routes without these middlewares run exactly as before (nothing of the module
is compiled into them).

Example:

```json
{
  "api_gateway": {
    "consumers": [
      {"id": "acme", "name": "Acme Corp", "tags": ["partner"],
       "api_keys": [{"id": "6f1c0a9e3b2d4c58", "scopes": ["orders:read"],
                     "hash": "sha256:<64 hex>", "created_at": 1765584000}],
       "jwt_subjects": [{"provider": "keycloak", "subject": "service-account-acme"}]}
    ],
    "jwt_providers": [
      {"id": "keycloak", "issuer": "https://sso.example.com/realms/main",
       "audiences": ["orders-api"],
       "jwks_url": "https://sso.example.com/realms/main/protocol/openid-connect/certs",
       "algorithms": ["RS256", "ES256"]}
    ]
  },
  "routes": [
    {"id": "orders", "tenant": "t", "listeners": ["web"], "hosts": ["api.example.com"],
     "middlewares": {"api_key": {"scopes": ["orders:read"], "consumer_header": "X-Consumer-Id"}},
     "action": {"type": "forward", "upstream": "orders"}},
    {"id": "orders-sso", "tenant": "t", "listeners": ["web"], "hosts": ["sso-api.example.com"],
     "middlewares": {"jwt": {"provider": "keycloak", "scopes": ["orders:read"], "require_consumer": true,
                             "consumer_header": "X-Consumer-Id"}},
     "action": {"type": "forward", "upstream": "orders"}}
  ]
}
```

### Admin panel

`/api/v1/api-gateway/consumers` lists consumers with their keys' ids, prefixes,
scopes and states (`active`, `expired`, `revoked`), never a digest (any account
that may read). Accounts that may change the configuration (owners,
administrators, operators) create (`POST .../consumers`), update (`PATCH
.../consumers/{id}`: `name`, `tags`, `enabled`, `jwt_subjects`) and delete
(`DELETE .../consumers/{id}`) consumers, and issue (`POST
.../consumers/{id}/keys` with `scopes`, `label`, `expires_at`), rotate (`POST
.../keys/{key}/rotate` with `overlap_seconds`, default 86,400, at most 30 days;
0 revokes the old key at once; the new key keeps the old one's scopes) and
revoke (`POST .../keys/{key}/revoke`) keys. The new key's secret is in the
issuing answer only. Each change is a new configuration version (optional
`base` for optimistic locking, 409 on a stale one), CSRF-checked and audited
(`api_gateway.consumer_created`, `_updated`, `_deleted`, `key_issued`,
`key_rotated`, `key_revoked`, `key_updated`, `change_refused`,
`change_conflict`, `change_failed`; key ids only). Changing
`api_gateway.jwt_providers`, `introspection_providers`, `oidc_clients` or
`ldap_directories` is for owners only (outbound endpoints and secret files).

Quotas, rate limits and analytics in the panel API (paths under
`/api/v1/api-gateway`):

| Method and path | Permission | Body or query | Answer |
|---|---|---|---|
| `POST /consumers` | config write | adds optional `quota` (Quota) and `rate_limit` (`{average, burst, period_seconds}`) | `{"consumer": Consumer, "version"}` |
| `PATCH /consumers/{id}` | config write | adds `quota` and `rate_limit`: absent = unchanged, `null` = removed, an object = replaced | `{"consumer": Consumer, "version"}`; audited `api_gateway.consumer_updated` with `fields`, `quota`, `rate_limit` |
| `POST /consumers/{id}/keys` | config write | adds optional `quota` | adds `"quota"` to the answer |
| `PATCH /consumers/{id}/keys/{key}` | config write | `{"quota"?: Quota or null, "label"?: string or null, "base"?}` | `{"consumer": Consumer, "version"}`; audited `api_gateway.key_updated` |
| `GET /analytics` | read | `window` (`1h` default, or `24h`), `route`, `consumer`, `limit` (1-500, default 50); bad values 400 | the gateway's `GET /api-gateway/analytics` (below) |
| `GET /quotas` | read | `consumer` | the gateway's `GET /api-gateway/quotas` |
| `GET /providers` | read | | the gateway's `GET /api-gateway/providers` |

A listed Consumer now also carries `"quota"` and `"rate_limit"` (`null` when
unset), and each of its `api_keys` a `"quota"`.

Changes after the API Gateway security review (for the panel): an
IntrospectionProvider needs `audiences` or the new `accept_any_audience: true`
(a document without either is refused); an OidcClient has the new
`max_sessions_per_subject` (default 5, 1-100), and `max_pending` now bounds
remembered used logins; in `GET /providers` each OIDC client's
`pending_logins` is replaced by `used_logins`; an introspection provider's
`cached` counts active and inactive answers together. `logout_path` takes only
a same-origin `POST` (303). Secret and cookie key files must be mode 0600 or
0400 and not links. Rotation keeps the old key's
quota. Answers of the three `GET`s are relayed unchanged (502 when the gateway
cannot be reached or answers an error).

## 11c. `ai_gateway`
<a id="ai-gateway"></a>

The AI Gateway (ADR G0012): one OpenAI-compatible endpoint (routes with the
`ai` action) over OpenAI, Anthropic, Gemini, Ollama and any OpenAI-compatible
server, with model aliases, weighted routing, fallbacks, token accounting,
budgets and cost estimates. Callers are API Gateway consumers (section 11b):
the route's `api_key`, `jwt`, `introspection`, `oidc` or `ldap` middleware says who
calls, and budgets name consumers, keys and tenants. Needs the `ai_gateway`
module (depends on `api_gateway`) and the `ai-gateway` cargo feature (no extra
dependency).

**Preview: not in the beta builds.** The `ai-gateway` feature is not a default
feature, so the release binaries and images do not have the AI Gateway. Such a
build refuses a document with a top-level `ai_gateway`, a route with the `ai`
action or `"modules": {"ai_gateway": {"enabled": true}}`, with this message at
each place: `the AI gateway is not included in this build (preview; build with
the `ai-gateway` feature)`. It reports the module with `"compiled": false`, and
the panel hides its pages. A document that is already stored (the gateway's
last known good document at start, the panel's running version) is not
refused: it is served without those parts, which are logged as errors and
listed as `left_out` (`[{"path", "what"}]`, at most 50, with `left_out_total`)
in `GET /status` and `GET /modules`, where the module's health is `degraded`,
until another document is applied; the stored document is left as it is.
Everything below needs a build with the feature:
`cargo build --release --features ployrix-gateway/ai-gateway,ployrix-gateway-admin/ai-gateway`. What is translated for each provider:
[AI_COMPATIBILITY.md](AI_COMPATIBILITY.md).

| Field | Type | Default | Rule |
|---|---|---|---|
| `providers` | array of AiProvider | `[]` | At most 32; ids unique. |
| `models` | array of AiModel | `[]` | At most 256; names unique. |
| `pricing` | array of ModelPricing | `[]` | At most 512; one per (provider, upstream model). |
| `budgets` | array of AiBudget | `[]` | At most 10,000; ids unique. |
| `currency` | string | `USD` | Three capital letters. Every price and budget is in it; nothing is converted. |
| `limits` | AiLimits | see below | |
| `persist` | bool | `true` | Save the day's and month's spend in the state directory (`--state-dir`, file `ai-budgets.json`, mode 0600, atomic replace), so a restart does not reset budgets. |
| `flush_seconds` | integer | `30` | 5-3600. How often changed spend is written; also written at shutdown. |

Money values (prices, budgets) are decimal strings with at most 6 decimals
(`"2.50"`, `"0.000150"`), at most 1,000,000,000.

### AiProvider

| Field | Type | Default | Rule |
|---|---|---|---|
| `id` | string | none | Required; letters, digits, `-`, `_`, `.`. |
| `kind` | string | none | `openai`, `anthropic`, `gemini`, `ollama` or `openai_compatible`. |
| `base_url` | string | per kind | `openai` `https://api.openai.com/v1`, `anthropic` `https://api.anthropic.com/v1`, `gemini` `https://generativelanguage.googleapis.com/v1beta`, `ollama` `http://127.0.0.1:11434/v1` (needs `allow_private_addresses`); required for `openai_compatible`. `https://`, or `http://` only with `allow_private_addresses`. No user info, query or fragment. |
| `api_key_file` | path | absent | Required for `openai`, `anthropic`, `gemini`. Absolute; read like the API Gateway's secret files: not following a link, a regular file of mode 0600 or 0400, at most 4 KiB, first line, re-read after 60 s (rotation without reload). Sent as `Authorization: Bearer` (OpenAI kinds, Ollama), `x-api-key` (Anthropic) or `x-goog-api-key` (Gemini). |
| `ca_bundle` | path | absent | Extra roots (PEM) for the provider's TLS. |
| `allow_private_addresses` | bool | `false` | Needed for loopback, private and link-local addresses (Ollama, vLLM on the LAN). Without it every resolved address must be public; with it, a plain-`http` provider may only resolve to non-public addresses. |
| `connect_timeout_ms` | integer | `5000` | 100-60,000. Connection and TLS. |
| `first_byte_timeout_ms` | integer | `120000` | 1,000-600,000. Until the answer's headers. |
| `idle_timeout_ms` | integer | `120000` | 1,000-600,000. Longest pause inside an answer or stream. |
| `max_concurrency` | integer | `64` | 1-10,000 calls in flight; a full provider is skipped (fallback) or answered 503. |

Health is passive: 3 failures in a row (not reached, 429, 5xx, a broken
answer) make a provider unhealthy for 30 s; unhealthy targets are tried after
healthy ones, never skipped entirely. A success resets it.

### AiModel

| Field | Type | Default | Rule |
|---|---|---|---|
| `name` | string | none | The name clients send as `model`; letters, digits and `._:/@-+`, at most 128. |
| `tenant` | string | absent | Only routes of this tenant serve it (absent: every tenant). |
| `capabilities` | array | none | Some of `chat`, `embeddings`, `tools`, `vision`, `streaming`, `json`. A request using one the model lacks is refused (400 `model_capability`). |
| `targets` | array of `{provider, model, weight}` | none | 1-8. `model` is the provider's model name; `weight` 1-1000 (default 1) for weighted round robin. |
| `fallbacks` | array of model names | `[]` | At most 4, tried in order after every target failed before anything billable happened; one lacking a capability the request uses is never tried. |
| `max_output_tokens` | integer | `4096` | 1-10,000,000. The output limit sent when the client sets none, the most a client may ask for, and the reservation for budgets. |

Fallback rules: another candidate is tried (at most 4 calls per request)
only when the request was not sent (connection, TLS, concurrency limit, key
file), or the provider answered 429 or 5xx before any body. "Not sent" means
the HTTP client handed the request back unwritten; anything else after the
write began (timeout, reset, the provider reading the request and closing)
is answered 504 and never resent, because the provider may have processed and
billed it. Each candidate's request body is built only when that candidate is
tried and its provider has a free slot (one copy of the request at a time). A
stream that started is never switched: a failure inside it ends the stream
with an error event and `data: [DONE]`. A 4xx is the request's fault and is
answered as it is.

### ModelPricing

`{"provider", "model", "versions": [{"since", "input", "output", "cached_input"?, "note"?}]}`:
prices per million tokens for one (provider, upstream model). `since` is a
Unix time; versions (1-32) start at different times, in any order, and a
call is priced with the newest version not after it, so a new price does not rewrite the
past. `cached_input` defaults to `input`. Costs are estimates from these
tables, never invoices: providers round, discount and bill extras (search,
images, batch) differently.

### AiBudget

| Field | Type | Rule |
|---|---|---|
| `id` | string | Required, unique. |
| `scope` | string | `consumer`, `key` or `tenant`. |
| `subject` | string | A consumer id, an API key id, or a tenant; consumers and keys must exist in `api_gateway`. |
| `daily_spend`, `monthly_spend` | money | Optional limits in `currency` (UTC day and month). |
| `daily_tokens`, `monthly_tokens` | integer | Optional token limits (prompt + completion). |

At least one limit. Every budget that applies to a call (its consumer, its key,
its route's tenant) must have room. Before the call the gateway reserves the
most it can cost on any candidate (targets and fallbacks), each with its own
output limit and price: input counted as 1 token per request byte, output as
`max_tokens` or, when the client set none, that candidate's model's
`max_output_tokens`. A budget whose spend or tokens reached its limit is
closed for every later call until its window resets, a free one included; a
call that cost more than was left is still recorded in full. The reservation is all-or-nothing under one lock, so
parallel calls cannot together pass a limit; after the call it is replaced
by the real use (estimated where the provider reported none). When the
outcome is unknown, the provider may still have done and billed the whole
call: sent but not answered, the client gone during a call, an answer over
`max_response_bytes` or stalled past `idle_timeout_ms`, an answer that is not
JSON or cannot be translated, and any stream that did not end normally (cut by
the client, broken, stalled or refused by the provider mid-way). Such a call
is charged its full reservation on the provider that had it (every request
byte as a prompt token, the full output limit), or what the provider reported
or streamed when that is more, and counted as an estimated error. A call without
room is answered `429` with `{"error": {"type": "insufficient_quota", "code":
"budget_exceeded", "budget", "window", "limit": "spend" | "tokens"}}` and
`Retry-After` until the window resets; a lower `max_tokens` may fit. While a
spend budget applies, a candidate without a price is not tried; when no
candidate has one the call is answered `403` (`unpriced_model`).

Callers authenticated by `jwt`, `introspection`, `oidc` or `ldap` whose subject maps
to no consumer have no consumer or key budget: only their route's tenant
budget limits them (a shared limit for every such caller). Give such routes a
`tenant` budget, map subjects to consumers (section 11b), or use API keys
when each caller needs its own limit. A per-subject budget is not in this
phase.
Uncertainty that remains: the reservation is an upper bound for the output
and a generous one for the input; spend of calls in flight during a crash is
lost up to the last flush (at most `flush_seconds`); budgets are per gateway
node, not shared in a cluster.

### AiLimits

| Field | Default | Rule |
|---|---|---|
| `max_request_bytes` | 4 MiB | 1 KiB-32 MiB; a larger request is answered 413. |
| `max_response_bytes` | 16 MiB | 1 KiB-64 MiB; a larger non-streamed answer is a 502. |
| `max_event_bytes` | 1 MiB | 1 KiB-8 MiB per streamed event. |
| `max_series` | 1000 | 10-20,000 usage series (tenant, consumer, key, model, provider, upstream model); later ones are counted as `_other`. About 5 KiB each. |

### Token accounting and privacy

Usage comes from the provider (prompt, completion, cached and reasoning
tokens, streamed usage included: OpenAI-format streams are asked for
`include_usage`). A reported count above 10^12 tokens is taken as 10^12;
sums saturate, never wrap. Where a provider reports nothing (an Ollama build without
usage, Gemini embeddings), tokens are estimated as
1 per 4 bytes of text and counted as `estimated_token_requests`. Usage is kept
per tenant, consumer, key, model, provider and upstream model in 48 hourly and
62 daily buckets plus totals (`GET /ai-gateway/usage`). Prompts, answers and
keys are never stored or logged; one log line per call (`target: "ai"`) carries
ids and token counts only. A provider's refusal is logged with its status and
a category (`auth`, `rate_limit`, `server`, `request`), never its body.

### Requests the gateway refuses for every provider

`n` other than 1, `service_tier` other than `auto`/`default`, `modalities`
other than `["text"]`, `audio`, `prediction`, `web_search_options`, and
`reasoning_effort` on a candidate without a price are answered `400
unsupported_parameter` (they make a call cost more than its reservation, or
are priced apart from tokens). `max_tokens` and `max_completion_tokens` may
both be sent only with the same value; exactly one of them goes upstream, in
the name the provider reads. Details per provider:
[AI_COMPATIBILITY.md](AI_COMPATIBILITY.md).

### In the panel API

`GET /api/v1/ai-gateway` and `GET /api/v1/ai-gateway/providers/state` show
providers in full only to owners. Other readers get `api_key_file_set: true`
instead of `api_key_file` (when one is set) and `base_url` cut to
`scheme://host[:port]` (no path, query or user part).

### Example

```json
"api_gateway": {"consumers": [{"id": "team-a", "name": "Team A",
  "api_keys": [{"id": "0123456789abcdef", "hash": "sha256:..."}]}]},
"ai_gateway": {
  "providers": [
    {"id": "oai", "kind": "openai", "api_key_file": "/srv/ployrix-gateway/secrets/openai.key"},
    {"id": "claude", "kind": "anthropic", "api_key_file": "/srv/ployrix-gateway/secrets/anthropic.key"},
    {"id": "local", "kind": "ollama", "allow_private_addresses": true}
  ],
  "models": [
    {"name": "smart", "capabilities": ["chat", "streaming", "tools"],
     "targets": [{"provider": "oai", "model": "gpt-4o", "weight": 3},
                 {"provider": "claude", "model": "claude-sonnet-4-5"}],
     "fallbacks": ["cheap"]},
    {"name": "cheap", "capabilities": ["chat", "streaming"],
     "targets": [{"provider": "local", "model": "llama3.1:8b"}]},
    {"name": "embed", "capabilities": ["embeddings"],
     "targets": [{"provider": "oai", "model": "text-embedding-3-small"}]}
  ],
  "pricing": [
    {"provider": "oai", "model": "gpt-4o", "versions": [
      {"since": 0, "input": "2.50", "output": "10.00", "cached_input": "1.25"}]}
  ],
  "budgets": [
    {"id": "team-a-month", "scope": "consumer", "subject": "team-a", "monthly_spend": "100"},
    {"id": "team-a-day", "scope": "consumer", "subject": "team-a", "daily_tokens": 2000000}
  ]
},
"routes": [{"id": "llm", "tenant": "t", "listeners": ["websecure"], "hosts": ["llm.example.com"],
            "middlewares": {"api_key": {}}, "action": {"type": "ai"}}]
```

Clients use any OpenAI SDK with `base_url = https://llm.example.com/v1` and
their `pgk_...` key.

### Admin panel

Paths under `/api/v1/ai-gateway` (session CSRF token for changes; every change
is a new configuration version with optional `base`, 409 on a stale one,
validated by the gateway's rules, audited as `ai_gateway.<item>_created`,
`_updated`, `_deleted`, `change_refused`, `change_conflict`, `change_failed`):

| Method and path | Permission | Body or query | Answer |
|---|---|---|---|
| `GET ""` (the scope itself) | read | | `{"version", "ai_gateway": section}` (key files by path; no key is read) |
| `PUT /providers/{id}` | config write, **owner only** | an AiProvider (its `id` equal to the path), `base`? | `{"provider", "version"}` |
| `DELETE /providers/{id}` | owner only | query `base`? | `{"deleted", "version"}` |
| `PUT /models/{name}` (name may contain `/`) | config write | an AiModel, `base`? | `{"model", "version"}` |
| `DELETE /models/{name}` | config write | query `base`? | `{"deleted", "version"}` |
| `PUT /pricing` | config write | a ModelPricing (whole history), `base`? | `{"pricing", "version"}` |
| `DELETE /pricing` | config write | query `provider`, `model`, `base`? | `{"deleted", "version"}` |
| `PUT /budgets/{id}` | config write | an AiBudget, `base`? | `{"budget", "version"}` |
| `DELETE /budgets/{id}` | config write | query `base`? | `{"deleted", "version"}` |
| `GET /usage` | read | `window`, `group_by`, `tenant`, `consumer`, `limit` (as the gateway's) | the gateway's `GET /ai-gateway/usage` |
| `GET /budgets` | read | `consumer`? | the gateway's `GET /ai-gateway/budgets` |
| `GET /providers/state` | read | | the gateway's `GET /ai-gateway/providers` |
| `POST /providers/{id}/test` | config write | | the gateway's test answer (`"billable": false`); audited `ai_gateway.provider_tested` |

The panel's guard refuses provider changes by anyone but an owner, and key
files or CA bundles in protected places for everyone (as for 11b).

## 11d. `waf`
<a id="waf"></a>

The web application firewall (module `waf`, ADR G0009): OWASP CRS 4.25.2 in
Coraza, run as its own container (`ployrix/waf:4.25.2-r1`, the image Ployrix
uses) beside the gateway. The gateway does **no inspection**: a route with a
`waf` policy is compiled into primitives it already has, so the WAF is one
more hop and routes without a policy pay nothing.

```
client -> gateway (TLS, routing, middlewares) -> WAF :8080 -> the route's upstream
                                   \-- health check on WAF :8081
```

When a snapshot is compiled, every route whose policy has a mode other than
`off` gets:

- its `forward` upstream replaced by a synthesized upstream
  `<upstream>~waf` (fails closed) or `<upstream>~waf-open` (fails open) whose
  target is `waf.address` (`~` is not allowed in document ids, so the names
  never collide);
- a health check on `waf.health_port` (path `/`, every `check_interval_ms`,
  timeout half the interval but at least 500 ms and at most 1 s, down after 3
  failures, up after 2 passes: one slow or lucky probe never flips the route);
- when the route fails open (`detect`, or `fail_mode: open`), `fallback` to
  its own upstream: while the WAF is down, requests go to the application
  uninspected. A blocking route that fails closed answers **503** instead;
- the site header (`X-Ployrix-Waf-Site` by default) set to the route's `id`
  after removing every client value of it, in any case and with any mix of
  `-` and `_` (`X_Ployrix_Waf_Site` and friends are removed, never passed).

Readback (`GET /config`), the panel and `GET /upstreams/<id>` keep showing the
document as written; the hop upstreams appear only in the live status
(`GET /upstreams/<upstream>~waf`) and in the `waf` module's health. The
module's health is `degraded` while any hop's health check fails.

The WAF itself (Coraza directives per route, the 403 page with a reference,
the health listener) is configured by the admin process from these policies
and loaded through the WAF's Caddy admin API on a Unix socket (see "Admin
panel" below). Standalone setup: STANDALONE.md, "Web application firewall".

### WafEndpoint (top-level `waf`)

| Field | Type | Default | Rule |
|---|---|---|---|
| `address` | `ip:port` or `name:port` | none (required) | The WAF's sites listener (8080 in the image). A name is resolved like target names (and so needs `service_discovery`). Not a Unix socket: the WAF proxies on to the applications itself. |
| `health_port` | integer | `8081` | Port of the WAF's health listener on the same address. Not 0. |
| `fail_mode` | `"closed"` or `"open"` | `"closed"` | What a **blocking** route does while the WAF is down, unless the route says otherwise: `closed` answers 503, `open` sends requests to the application uninspected. Detection always fails open. |
| `site_header` | string | `"X-Ployrix-Waf-Site"` | The header that names the route to the WAF. `x-` followed by letters, digits and single hyphens, 3 to 64 characters, at most 5 hyphens; not a reserved header, not `X-Forwarded-*`, `X-Real-IP` or another client-address, URL or identity header (`X-Client-IP`, `X-Original-URL`, `X-Api-Key`, `X-Consumer-Id` ...), and not a consumer, e-mail or API key header of a route's API authentication. |
| `check_interval_ms` | integer | `5000` | How often the WAF's health is checked, 500 to 60000. |

### WafPolicy (route `waf`)

| Field | Type | Default | Rule |
|---|---|---|---|
| `mode` | `"off"`, `"detect"` or `"block"` | none (required) | `off` keeps the settings without inspecting (the route goes straight to its upstream); `detect` logs matches and never blocks; `block` answers 403 at the anomaly threshold. |
| `paranoia` | 1 to 4 | `1` | CRS blocking paranoia level. |
| `detection_paranoia` | 1 to 4 or absent | absent | A higher level whose matches are only logged; not below `paranoia`. |
| `inbound_threshold` | 1 to 100 | `5` | Inbound anomaly score that blocks (CRS's default is 5; lower blocks more). |
| `profile` | `"none"` or `"wordpress"` | `"none"` | CRS application exclusion profile. |
| `fail_mode` | `"closed"` or `"open"` | the top-level `fail_mode` | Only for `block` (a detecting route always fails open). |
| `exclusions` | array of WafRuleExclusion | `[]` | At most 100; no two alike. |

### WafRuleExclusion

Exclusions are typed: each value stays in its slot and the WAF's
configuration is generated from these types, never from text a user wrote.

| Field | Type | Rule |
|---|---|---|
| `rule_id` | integer | A CRS rule id. CRS's setup, scoring and reporting rules (900000-901999, 949xxx, 959xxx, 980xxx) cannot be excluded. The admin checks new ids against the CRS 4.25.2 table; a rule that is not in the pinned CRS is skipped and reported when the WAF's configuration is rendered. |
| `path_prefix` | string | Optional; a canonical path: starts with `/`, no trailing `/`, no empty, `.` or `..` segments, segments of `[A-Za-z0-9._~-]` only, at most 256 bytes. Without it the exclusion applies to the whole route. |
| `target` | object | Optional `{"collection": "args" \| "args_names" \| "request_cookies" \| "request_headers", "name": "..."}`; `name` is 1 to 64 letters, digits, `_`, `.` or `-` (header names lowercase). Without it the whole rule is excluded. |
| `comment` | string | Optional, at most 200 characters without control characters, for people only. |

Validation (each refusal names its path):

- a policy that is on needs the top-level `waf` section and a `forward` action;
- the route's upstream must not use `h2c` and must not have a Unix socket
  target (the WAF reaches applications over TCP/HTTP 1.1);
- a route that fails open falls back to its own upstream, so that upstream
  must not have a `fallback` itself;
- `middlewares.request_headers` on a protected route must not name the site
  header in any spelling: the gateway sets it;
- with the module off, the `waf` section and every route `waf` are refused
  (`waf is disabled but the configuration uses it`), each use named.

Example:

```json
{
  "waf": {"address": "127.0.0.1:18080", "fail_mode": "closed"},
  "routes": [{
    "id": "shop", "tenant": "acme", "listeners": ["web"], "hosts": ["shop.example.com"],
    "action": {"type": "forward", "upstream": "shop"},
    "waf": {"mode": "block", "paranoia": 2, "profile": "wordpress",
            "exclusions": [{"rule_id": 942100, "path_prefix": "/wp-admin",
                            "target": {"collection": "args", "name": "content"}}]}
  }]
}
```

### Admin panel

The admin process (`ployrix-gateway-admin`) manages the WAF when started with
`--waf-admin-socket <path>` (the WAF's Caddy admin socket; a Unix socket only),
optionally `--waf-log <file>` (its JSON log, for events), `--waf-bind <ip>`
(the address the WAF's listeners bind, default `0.0.0.0`) and
`--waf-trusted-proxy <ip[/bits]>` (repeatable: the gateway's address as the
WAF sees it, the only client whose `X-Forwarded-For` it believes). It renders
the WAF's configuration from the document (listeners on `--waf-bind` with the
ports of `waf.address` and `waf.health_port`), loads it before each apply with
the sites of both the running and the new document, then with the new one's
only (the running one's again when the gateway refused), and every 10 s when
the WAF runs something else (it restarted). A configuration the WAF refuses
fails the apply (`422`, nothing changes); an unreachable WAF does not.

Paths under `/api/v1/waf`; changes are new configuration versions made under
the apply lock, conditional on `base` (409 on a stale one) and on the gateway's
generation, CSRF-checked, guarded and validated like any change. Changing the
top-level `waf` or any route's `waf` through the general configuration editor
needs the Settings permission too.

| Method and path | Permission | Body or query | Answer |
|---|---|---|---|
| `GET ""` | read | | `{"version", "module_enabled", "endpoint": WafEndpoint or null, "managed", "engine": {"image", "crs_version"}, "sync": {"state": "not_managed" \| "pending" \| "in_sync" \| "unreachable" \| "refused", "last_error"?, "loaded_at"?, "sites", "skipped_rules"?: {route: [rule ids]}, "log_error"?}, "health": the gateway's `waf` module health or null, "routes": {"detect", "block", "off"}}` |
| `GET /policies` | read | | `{"version", "routes": [{"route", "tenant", "hosts", "path_prefix", "upstream" (null unless forward), "policy": WafPolicy or null, "effective": null or {"fail_mode": "closed" \| "open", "active"}}]}` |
| `PUT /policies/{route}` | settings | `{"policy": WafPolicy or null, "base"?}`; new exclusions must name a rule of the pinned CRS that may be excluded | `{"version"}`; audited `waf.policy_changed` (`before`, `after` modes, `exclusions` count) |
| `PUT /endpoint` | settings | `{"endpoint": WafEndpoint or null, "base"?}` | `{"version"}`; audited `waf.endpoint_changed` |
| `GET /events` | read | `limit` (1-200, default 50), `route` (a route id) | `{"events": [{"reference" (the id on the block page), "time", "route", "client_ip", "method", "path" (no query), "action": "blocked" \| "detected", "score", "rules": [{"id", "message", "target" (`ARGS:id`, a variable name, never its value)}]}]}`, newest first; at most 1,000 kept in memory |
| `POST /sync` | settings | | loads the running document's configuration again: `{"sync"}`; 409 when the panel manages no WAF; audited `waf.resynced` / `waf.resync_failed` / `waf.resync_refused` |

Refused and conflicting changes are audited `waf.change_refused`,
`waf.change_conflict`, `waf.change_failed`. Settings = owners and
administrators; read = every role.

## 12. `cluster`

Settings for several gateway nodes serving the same names: a CA's HTTP-01
validation may reach any of them, while only the node that ordered the
certificate knows the answer.

| Field | Type | Default | Rule |
|---|---|---|---|
| `challenge_peers` | array of socket addresses | `[]` | HTTP listener addresses of the other nodes; at most 16; each a unicast address with a non-zero port (not unspecified, not multicast); no duplicates. A challenge this node does not know is asked of them in turn (plain HTTP, the client's Host kept, 2 s each, 10 s for all of them); a request already forwarded by a node is never forwarded again. An answer counts only if it is exactly `<token>.<thumbprint>` for the token asked (43 base64url characters after the dot, nothing else). A node answers a forwarded challenge only for the host name its order is for. A node asks about at most 32 unknown challenges at once; a further one is answered `404` without asking. Whoever sets this list decides which machines may answer a CA for every host the node serves: it is the gateway owner's setting. |

## 12a. `modules`
<a id="modules"></a>

Capability modules: switches for what the gateway runs. Every module that is
not required and is available is **on by default**, so a document without
`modules` behaves as before. A module is switched off with
`"modules": {"<id>": {"enabled": false}}`; entries equal to the default are
dropped when the panel writes the document. Cargo features still decide what a
build contains (compile-time weight); `modules` decides what runs.

| Module | Kind | Needs | Used by (in the document) | What switching it off stops |
|---|---|---|---|---|
| `core_proxy` | required | | | (cannot be disabled) |
| `load_balancing` | optional | | an upstream with more than one target, a non-default `balancing`, `health_check`, `passive_health`, `fallback` | the active health-check tasks and their HTTP client |
| `http_cache` | optional (feature `cache`) | | top-level `cache`, a route's `middlewares.cache` | the cache's refresh worker, scheduler and warm-ups; the memory tier and the open disk tier (files stay on disk); `/cache/*` admin endpoints answer 404 |
| `api_gateway` | optional (feature `api-gateway`, default) | | top-level `api_gateway`, a route's `middlewares.api_key`, `jwt`, `introspection`, `oidc`, `ldap`, `quota` and keyed `rate_limit` | the consumer table, every JWKS refresh task and its HTTPS client, introspection clients and caches, OIDC sessions, LDAP directories and sign-ins, quota counters (and their flush task), analytics; `/api-gateway/*` admin endpoints answer 404 |
| `waf` | optional | `load_balancing` | top-level `waf`, a route's `waf` | nothing runs in the gateway for it: the routes' WAF hops are no longer compiled (a document that still has them is refused) |
| `advanced_auth` | optional | | a route's `basic_auth`, `login_guard`, `forward_auth` | the login-guard counters, the questions to sign-in services |
| `ai_gateway` | optional (feature `ai-gateway`, a preview that is not in the default build) | `api_gateway` | top-level `ai_gateway`, a route's `ai` action | the providers (their connections, concurrency slots and health), the spend flush task, usage analytics; `/ai-gateway/*` admin endpoints answer 404 |
| `mcp_gateway` | planned (ROADMAP step 7) | `advanced_auth` | | |
| `service_discovery` | optional | `load_balancing` | a target `address` that is a name (`host:port`); process flags `--docker`, `--consul`, `--nomad`, `--kubernetes-controller` | the re-resolving task |
| `cluster` | optional | | top-level `cluster` | `GET /acme/certificates/<name>` (certificate export to other nodes) answers 404 |
| `observability` | optional | | process flag `--otlp-endpoint` | `GET /metrics` answers 404. The log of requests goes on |
| `request_debugging` | planned (ROADMAP Part VIII) | `observability` | | |
| `admin` | required | | process flags `--admin`, `--admin-socket` | (cannot be disabled) |

Rules (each refusal names its path, the document is not applied, traffic stays
on the live configuration):

- an unknown module name is refused, with the known names listed; at most 32
  entries;
- a required module cannot be disabled; a planned module cannot be enabled
  (`is not available in this version`);
- a disabled module that the document still uses is refused with every use
  listed (`http_cache is disabled but the configuration uses it: cache (the
  cache settings), routes[0].middlewares.cache (route 'r'); remove these
  settings or enable the module`). Disabling `advanced_auth` therefore never
  opens a protected route: the route's `basic_auth` must be removed first;
- an enabled module whose dependency is disabled is refused
  (`service_discovery needs load_balancing: disable service_discovery too, or
  keep load_balancing enabled`). An optional module that the document does not
  switch itself follows its dependencies: with `api_gateway` disabled,
  `ai_gateway` is off too unless the document enables it explicitly (which is
  then refused as above);
- the gateway also refuses a document that disables a module its own flags run
  (`--docker`, `--otlp-endpoint`, ...): restart it without them first.

Runtime: a module creates its tasks, clients and storage only when the document
uses it, and switching it off stops what is left. The request path does not
check modules: disabled modules are absent from the compiled configuration
(the snapshot also carries the set as a 2-byte bit set for later per-request
use). `scripts/bench-gate.sh` is the regression gate for the request path: it
runs the build before and the build after in turns; a change to modules must
not move requests per second or the p99 latency beyond the run-to-run spread.

`GET /modules` (admin API) reports each module: `id`, `title`, `description`,
`availability`, `depends_on`, `cargo_feature`, `resources`, `docs`,
`navigation` (the panel sections it owns: `path` and, where the section is
shared, the `fields` that belong to the module), `planned`, `version`,
`compiled`, `enabled`, `state` (`enabled`, `disabled`, `planned`,
`not_compiled`), `health` (`status`: `ok`, `idle` (on but unused), `degraded`,
`disabled`, `unavailable`; `detail`), `used_by` (at most 50 `{path, what}`) and
`used_by_total`, `process_users`, `required_by` and `runtime`
(`tasks`, `clients`, `storage`, read from the live handles).

The admin panel's API: `GET /api/v1/modules` (accounts that may read) relays it
and adds `panel_version`; `PUT /api/v1/modules/<id>` with
`{"enabled": bool, "base"?: version, "dry_run"?: bool}` (accounts with the
Settings permission, that is owners and administrators; operators and viewers
can read but not switch, and cannot change `modules` through the general
configuration either; session CSRF token as for every change) switches a
module by writing a new configuration version from the current one, guarded
and applied like any other version (`409` on a stale `base`). `404` for an
unknown module; `422` with `error`, `errors` (`path`, `message`) and `used_by`
when refused; `dry_run` answers `valid`, `reason` (the guard's refusal, if the
real switch would be a `403`), `errors`, `used_by`, `process_users` and
`changes` without applying. The version's note is `module <id> enabled|disabled`;
the audit log records `module.enabled` or `module.disabled`, and
`module.change_refused` (403, 422), `module.change_conflict` (409) or
`module.change_failed` (anything else); a dry run is not recorded. An audit
entry that cannot be written is logged and never changes the answer.

Concurrent changes: the panel applies one change at a time (base check, record,
push, mark), so two editors from the same version get one `200` and one `409`
(reload and apply again). The panel also sends `X-Expected-Generation` (the
generation of `GET /status` it read under that lock) with `PUT /config`; the
gateway answers `409` and changes nothing when it runs another generation
(someone applied outside the panel). The header is optional and callers that
do not send it are unaffected.

Startup with flags: a configuration file or last known good document that
disables a module the process's flags run (`observability` with
`--otlp-endpoint`, `service_discovery` with `--docker`, `--consul`, `--nomad`,
`--kubernetes-controller`) cannot start. The gateway
says which module, which flag and the two ways out (start without the flag, or
enable the module in that document). If the document came from `--config` and
a different last known good document starts with these flags, that one is used
and the fallback is logged as a warning; otherwise (and always with `--docker`,
whose base must be the file) the gateway exits with that error.

## 12b. Optional health rollback in the panel

A configuration writer can add this field alongside `document`, `base` and
`note` in the panel's authenticated `PUT /api/v1/config` request. Omit
it for ordinary applies. This field belongs to the panel request only.

```json
{"health_rollback": {"window_seconds": 60, "min_requests": 100, "error_percent": 20}}
```

The panel checks permissions for both the change and its reversal. It needs a
current base version, working gateway metrics and observability left enabled.
Only one observation can run at a time (409 on overlap). Ordinary edits can
still proceed. The apply response returns immediately after sampling the
baseline. Check the audit log for the later outcome.

After 1–600 seconds the panel compares the increase in gateway-wide HTTP
responses with the increase in 5xx responses and, separately, upstream
`no_healthy_target` events. If at least `min_requests` responses were observed
(positive integer) and either share reaches `error_percent` (1–100), the
panel reapplies the previous document as a new version, through the same
generation check, WAF sync and version history. It records
`config.health_rollback` on success or `config.health_rollback_failed` on failure.
A new generation, missing metrics, decreasing counters or too few requests
skip rollback. An in-progress window ends if the panel stops and is not
resumed on restart. A `config.health_requested` entry alone does not establish
that monitoring finished.

Choose the sample size for your traffic. Existing errors, requests already
in flight and unrelated routes can affect the decision. Avoid enabling this
option for changes that must stay active even if traffic triggers errors.

## 12c. Dry runs and unchanged applies in the panel

`"dry_run": true` in the same `PUT /api/v1/config` request runs every check
of the apply that changes nothing and stops before anything is recorded or
sent to the gateway or the WAF: the caller's permissions and the owner-only
rules, the gateway's own validation of the document (the same
`ployrix-gateway-config` check the gateway runs, in the panel's process),
that `base` is still the current version, that a served release exists and
can get its content manifest (listed, not written), and, with a managed WAF,
that its configuration renders and that the WAF's admin API answers while
its health listener does (asked, nothing loaded). It answers
`{"dry_run": true, "version": <current>, "unchanged": <bool>, "not_checked": [...], "warnings": [...]}`,
or the refusal the real apply would give (403, 409, 422, 503). The command
line's `--dry-run` uses it, prints a sentence for each name in `not_checked`,
and has both lists in its answer with `--json`. `config apply` and
`config rollback` with `--dry-run` and a token that may only read end before
it, after the validation and the differences, and say so (`not_checked` then
begins with `permissions`).

`not_checked` names what only the real apply can find out, because it needs
the apply's effect: `gateway_activation` (the gateway compiles the routes
and may refuse one it cannot place, checks that the releases its content
folder serves are stamped, checks the generation again, and refuses when
another controller owns its configuration) and, with a managed WAF,
`waf_load` (whether the WAF accepts the configuration it is sent). The
gateway has no check-only endpoint for these. A dry run connects only to
the running document's WAF health listener, never to an address or port in
the submitted document: when the WAF's admin API does not answer and the
document names another WAF endpoint, `not_checked` also lists `waf_health`;
`content_manifests` when a release has no manifest yet and an upload is being
unpacked, which it does not wait for.
Every dry run is recorded in the audit log as `config.dry_run`, with its
outcome (`ok`, or the refusal's status and reason). `warnings` lists what the
real apply only warns about (a served release that cannot get its
manifest; the gateway then refuses it if its content folder is the sites
folder).

A document equal to the version the gateway runs is not recorded again: the
apply answers that version with `"unchanged": true`, and no empty version
appears in the history (the command line prints "nothing to change"). It is
still sent to the WAF and the gateway, so applying the current document
again brings a WAF or gateway that drifted back in line; a failed resend
leaves the current version as it was.

## 13. Examples

Forward with a health check, passive health, a rate limit and a prefix rewrite:

```json
{
  "version": 1,
  "revision": "2026-12-10-1",
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [{
    "id": "app", "tenant": "me",
    "targets": [{"address": "127.0.0.1:8080", "weight": 2}, {"address": "app2:8080"}],
    "balancing": "least_connections",
    "health_check": {"path": "/health", "interval_ms": 5000, "timeout_ms": 2000},
    "passive_health": {"max_failures": 5, "ejection_seconds": 30}
  }],
  "routes": [{
    "id": "api", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
    "path_prefix": "/api",
    "middlewares": {"rate_limit": {"average": 50, "burst": 100}},
    "action": {"type": "forward", "upstream": "app",
               "rewrite": {"type": "replace_prefix", "with": "/"}}
  }]
}
```

Static site and PHP site (the PHP route uses `fpm` and a front controller):

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "routes": [
    {"id": "docs", "tenant": "me", "listeners": ["web"], "hosts": ["docs.example.com"],
     "action": {"type": "static", "root": "/srv/docs", "fallback": "/index.html",
                "cache_control": "public, max-age=300"}},
    {"id": "blog", "tenant": "me", "listeners": ["web"], "hosts": ["blog.example.com"],
     "action": {"type": "php", "root": "/srv/blog", "fpm": "unix:/run/php/fpm.sock",
                "front_controller": "/index.php", "no_php_under": ["/wp-content/uploads"]}}
  ]
}
```

Response cache for a WordPress site (top-level `cache` plus a route policy; the
upstream `wp` must exist):

```json
{
  "cache": {"memory_bytes": 134217728, "max_object_bytes": 4194304,
            "disk": {"path": "/var/cache/ployrix-gateway", "max_bytes": 2147483648}},
  "routes": [{
    "id": "wp", "tenant": "me", "listeners": ["web"], "hosts": ["blog.example.com"],
    "middlewares": {
      "compress": true,
      "cache": {"preset": "wordpress", "default_ttl_seconds": 300, "stale_if_error_seconds": 3600},
      "browser_cache": {"preset": "wordpress"},
      "login_guard": {"preset": "wordpress"}
    },
    "action": {"type": "forward", "upstream": "wp"}
  }]
}
```

(The third snippet shows only the relevant keys; combine it with `version`,
`listeners` and `upstreams` as in the first.)

## 14. Command-line flags

```
ployrix-gateway [options]
```

| Flag | Meaning |
|---|---|
| `--config <file>` | JSON configuration; re-read on SIGHUP. |
| `--check-config <file>` | Validate a configuration and load its certificates, then exit (0: usable, 1: not). Nothing is bound or written. Prints `<file>: ok (<summary>)` on success. |
| `--state-dir <dir>` | Keeps `last-known-good.json` (used when `--config` is broken). |
| `--admin <addr>` | Admin API address (default `127.0.0.1:9901`). An address that is not loopback needs `--admin-token-file` (the gateway does not start without it) and logs a warning unless `--admin-tls-*` is set as well (the token travels in clear). |
| `--admin-token-file <file>` | Bearer token (at least 32 characters, surrounding whitespace trimmed) for the protected admin endpoints. A regular file of at most 64 KiB; one that group or others can read is used with a warning. |
| `--drain-seconds <n>` | Grace period for open connections on SIGTERM (default 30). |
| `--log-format <text\|json>` | Default `text`. `RUST_LOG` sets the filter (default `info`; `info,access=off` with `--access-log-file`, so requests are not logged twice). |
| `--access-log-query` | Keeps query strings in the access log file. Off: `RequestPath` ends before the `?`, because links can carry secrets there. |
| `--access-log-file <file>` | One JSON object per request, Traefik's field names (and `request_id` where the gateway answered with an error page), written when the body of the answer has ended. The per-request `access` lines in the process log are then off unless `RUST_LOG` turns them on. Created with mode 0640, less the umask. A file that cannot be opened (no folder, no permission) ends the start; a full or read-only disk does not: requests are served without their lines, and the log begins when there is room. A file that somebody moved or removed is noticed within 5 s. |
| `--access-log-max-mib <n>` | Begins a new file when this one has `n` MiB: the full one becomes `<file>.1`, the one before it `<file>.2` and so on. Absent or 0: never (up to 1048576). The file's name may then be no link. When the files cannot be renamed, the log grows on and a warning says why. Not together with logrotate. |
| `--access-log-keep <n>` | How many full files are kept with `--access-log-max-mib` (0 to 1000, default 5). After a smaller number than before, files with higher numbers stay until you remove them. |
| `--node-id <name>` | This node's name in `/status` (several nodes). 1-128 characters of `A-Za-z0-9._-`. |
| `--content-dir <dir>` | Static site releases the management panel copies to this node (absolute, an existing folder reached without a link; give the same path as the panel's `--sites-dir`). Enables the `/content` admin endpoints, and every applied document's `static` and `php` roots inside this folder must then be releases committed here (`<site>/releases/<id>` with its `<id>.digest` stamp), else the document is refused with `422` and the previous one stays. Reported as `content_dir` in `GET /status`. The folder must be owned by the gateway's account and not writable by group or others (nor any folder above it, unless sticky), else the gateway does not start. Guarantees: [admin/HA.md → Static site content](admin/HA.md#static-site-content). |
| `--content-php` | Allows `php` roots inside `--content-dir` (default off: such a document is refused with `422`, because files uploaded through `/content` would then run as code). Needs `--content-dir`. See [SECURITY.md](SECURITY.md#several-nodes). |
| `--otlp-endpoint <url>` | Export traces as OTLP/HTTP, e.g. `http://collector:4318/v1/traces`. Feature `otel` (in the released programs). |
| `--otlp-sample <ratio>` | Share of new traces recorded, 0 to 1 (default 1). |
| `--otlp-service-name <name>` | `service.name` of the spans (default `ployrix-gateway`); 1-128 printable characters. |
| `--otlp-headers-file <file>` | `Name: value` lines sent to the collector (credentials). Needs `--otlp-endpoint`. A regular file of at most 64 KiB; one that group or others can read is used with a warning. |
| `--kubernetes-controller <name>` | Serve the cluster's Gateway API objects and Ingresses for GatewayClasses and IngressClasses of this controller ([COMPATIBILITY.md](COMPATIBILITY.md)). Needs `--state-dir`; `--config` is then only the template for limits, resolver, cache, ACME. When the cluster cannot be read at start (no answer within 2 minutes, a listing refused, neither Ingresses nor Gateway API CRDs), the reason is logged and the start is tried again every 10 s; a last known good document stays live meanwhile, and without one `/readyz` answers 503. Build option: feature `kubernetes`. |
| `--kubernetes-bind <ip>` | Address Gateway listeners bind (default `0.0.0.0`). |
| `--kubernetes-address <ip or host>` | Where visitors reach the gateway, written to the status of Gateways and Ingresses; may be repeated. Default: the addresses of the LoadBalancer Service in the gateway's own namespace that leads to this pod (`POD_IP` or `POD_IPS` must be set). |
| `--kubernetes-no-status` | Do not write status to Gateway API objects and Ingresses, nor Events. What is served is then not remembered: an older Gateway, route or Ingress changed later can take host names, ports and certificates from newer ones. |
| `--version` | Print the version and exit. |
| `-h`, `--help` | Print usage and exit. |

The file of the access log and its two numbers can come from the environment
instead: `GATEWAY_ACCESS_LOG_FILE`, `GATEWAY_ACCESS_LOG_MAX_MIB` and
`GATEWAY_ACCESS_LOG_KEEP`, with the values of the flags. The unit of an
installed gateway has them there, so that an older release starts with it too:
that one ignores a variable and ends at a flag it does not know. A flag wins
over its variable. The numbers are for the file that comes with them: with
`--access-log-file` no variable counts. An empty variable is as good as none.

Cargo features: the released programs and images have the default ones (`post-quantum` among them) and `docker`, `http3`, `brotli`, `zstd`, `otel` and `dns-check` (`scripts/features.sh`); the image `<version>-kubernetes` has `kubernetes` as well. A plain `cargo build` has the default ones only.
`--otlp-endpoint` and `--kubernetes-controller` are refused by a build without
the matching feature; `listeners[].http3` needs a build with `http3`. The
`post-quantum` feature has no flag or configuration field in the files
described here. Other features visible in the source (`acme`, `cache`) gate the
`acme` and `cache` configuration and related admin endpoints: a build without
`cache` answers `POST /cache/purge` with 501.

An invalid flag or value exits with status 2 and prints the message. A runtime
startup failure exits with status 1.

## 14a. Environment switches

Read once at start. They change how the data plane works inside, never what a configuration means; each is a way back to an earlier engine if a problem is suspected.

| Variable | Default | Effect |
|---|---|---|
| `GATEWAY_HTTP1_FAST` | on | `0` or `false`: HTTP/1.1 connections and upstream exchanges are served by hyper instead of the gateway's own HTTP/1 loop. Also turns `GATEWAY_HTTP1_FLAT` off. |
| `GATEWAY_HTTP1_FLAT` | on | `0` or `false`: every request takes the general request chain. On, a request without a body on a plain forward route (no retry, mirror, cache, compression, basic auth, API gateway, route error pages or browser cache) is served by a shorter path that runs the same checks, limits, header rules, metrics and access log. |
| `GATEWAY_CONNECTION_WORKERS` | one per core | How many single-threaded workers serve client connections; `0` serves them on the shared runtime. On Linux each worker has its own listening socket on every address (`SO_REUSEPORT`, at most 64), so a new connection is served where it arrives; one that arrives at a clearly busier worker is handed to another. An address that another program listens on is still an error. |

At start the gateway raises its soft limit on open files to the hard limit (builds without the `hosting` feature log the current limit instead).

## 15. Admin API

Plain HTTP/1.1 on `--admin` (default `127.0.0.1:9901`). Protected endpoints need
`Authorization: Bearer <token>`, where the token is the content of
`--admin-token-file`. Without a configured token, protected endpoints answer 403
(`the admin token is not configured`); with a missing or wrong token they answer
401 with `WWW-Authenticate: Bearer`. Token comparison is constant time. Only
`/healthz`, `/readyz` and `/metrics` answer without the token; every other
path, also one the API does not have, is answered 403 or 401 first (`404`
only with the token).

| Method and path | Auth | Returns |
|---|---|---|
| `GET /healthz` | open | `200`, text `ok`. |
| `GET /readyz` | open | `200` `ready` once a configuration has been applied; otherwise `503` `no configuration applied`. |
| `GET /metrics` | open | `200`, OpenMetrics text (`application/openmetrics-text`); `404` while the `observability` module is disabled. |
| `GET /modules` | bearer token | `200`, every capability module with its state, health, users and runtime footprint (see section 12a). |
| `GET /status` | bearer token | `200`, JSON status document of the gateway (includes the live `revision` and node id). `folder_problems` lists the folders of sites that cannot be opened, each with `root`, `routes` and `error`; it is left out while there are none. |
| `GET /config` | bearer token | `200`, the live configuration document as JSON. |
| `POST /explain` | bearer token | Route Inspector, read-only. Body `{"host", "path", "method"?, "listener"?, "headers"?: {name: value}}` (at most 64 KiB, 32 headers). `200` with `{generation, host (normalized), method, path, listeners: [{listener, protocol, route, tenant, acme_challenge}]}`: the route each HTTP listener's live router gives the request, the same lookup traffic uses (`route: null` means 404). TCP listeners are listed with a note. `400` for a bad host, path, method or header. |
| `POST /folder` | bearer token | What the gateway finds at a folder, before a site is made of it. Read-only. Body `{"path": "/srv/www"}` (a whole path). `200` with `{"state", "error"?, "start", "unreadable"}`: `state` is `open`, `missing` (there is nothing), `refused` (its account may not enter it, it is not a folder, or a link on the way is not followed; `error` says which) or `silent` (the storage does not answer within 5 s). `start` has those of `index.html` and `index.php` that are in it, `unreadable` those that are there but cannot be read. `404` in builds without the `hosting` feature. |
| `POST /requests` | bearer token | The requests answered since the last question (ADR G0023). Body, all optional (at most 64 KiB): `{"after": <last>, "filter": {"route", "unmatched": true, "host", "path", "method", "client", "status", "min_ms", "refused": true}}`; `host` and `path` match a part, `client` is an address or a network, `status` a number or a class (`5xx`). `200` with `{last, started, missed, watch_seconds, requests: [{seq, at_ms, ms, client, method, host, path, version, tls, listener, status, why?, route?, upstream?, target?, cache?, consumer?, request_id?}]}`. Send `last` as the next `after`. The first question starts the watch (`started: true`, an empty list); 15 s without one end it. A watch holds 500 requests; `missed` counts the others. `ms` is the time until the answer began, `why` the rule that refused. Never the query string, headers or bodies. `400` for a filter that cannot be read, `429` when 8 other filters are being watched. |
| `PUT /config` | bearer token | Body: a complete configuration document (at most 64 MiB). Optional header `X-Expected-Generation: <n>` (the `generation` of `GET /status`): `409` and no change when the running generation differs, or always when the configuration comes from Docker labels (`--docker`) or a cluster (`--kubernetes-controller`); `400` if it is not a whole number. On success `200` with the applied result. `422` with `{"error": ..., "errors": [{"path", "message"}]}` if the document is not valid JSON for the schema or is rejected on validation/apply (the previous configuration stays live). `413` if the body is too large. `503` (nothing applied, try again) when the node's content folder (`--content-dir`) stayed busy for 30 s. The whole document is replaced atomically. |
| `GET /content` | bearer token; mutual TLS, admin socket or loopback | With `--content-dir`: `{"dir", "releases": [{"site", "release", "digest"}]}`, the committed releases. Without it every `/content` endpoint answers `404` ("this gateway has no content folder"). |
| `PUT /content/{site}/{release}` | bearer token; mutual TLS, admin socket or loopback | Body: the release's manifest (at most 32 MiB, within 120 s, else `408`): one line `<sha256-hex> <size> <path>\n` per file, sorted by path, paths relative, `/`-separated, without `..`, empty parts or hidden names (`.well-known` excepted); at most 20,000 files, 256 MiB each, 1 GiB together. Header `X-Content-Digest: sha256:<hex>` of the body is required (`400` otherwise). Starts or resumes the upload: `200 {"committed": false, "digest", "needed": [paths]}`; `200 {"committed": true}` when that release is already committed with that digest; `409` when it is committed with another digest or a folder of that name exists that this gateway did not commit. |
| `PUT /content/{site}/{release}/files/<path>` | bearer token; mutual TLS, admin socket or loopback | Body: one file of the staged manifest (path percent-encoded). Refused (`400`) unless the path is in the manifest and the bytes match its size and SHA-256, and when the body pauses for 30 s or takes longer than 60 s plus 1 s per 256 KiB of the file; `409` when the upload was reset or committed meanwhile. Written `0644` with `O_NOFOLLOW`, folders `0755`; a refused or dropped upload leaves no temporary file. |
| `POST /content/{site}/{release}/commit` | bearer token; mutual TLS, admin socket or loopback | `409` listing missing files unless every file is present with its size; then writes `<id>.files` and the stamp `<id>.digest`, and renames the upload into `releases/<id>` (atomic on one file system). |
| `DELETE /content/{site}/{release}` | bearer token; mutual TLS, admin socket or loopback | `409` while a root of the running configuration lies inside the release; otherwise removes it (and any upload of it) without following links. `404` when absent. |
| `POST /cache/purge` | bearer token | Body (at most 64 KiB): `{"tenant": "...", "host"?: "...", "path_prefix"?: "/...", "urls"?: [...], "tags"?: [...], "soft"?: bool}`. `tenant` is required; with only `tenant` (and `host`) everything of the tenant (host) goes. Criteria combine (all must match). At most 256 tags; `path_prefix` must start with `/`. `urls` (needs `host`; at most 256 entries of at most 2048 visible characters, each starting with `/`): a URL without `?` purges that path and every query variant of it, one with `?` only that exact path and query; compared with the path as cached, that is the request's less the route's `ignore_query` parameters. `soft: true` (with `urls` or `tags` only; otherwise ignored) marks the shared pages that match stale and has the gateway refresh them instead of removing them (see "Soft purge"). Returns `{"purged": n}` (`"soft": true` added when pages were marked). A fill that began before the purge is not stored. `422` on invalid input; `501` if the gateway was built without the cache. |
| `GET /cache/paths` | bearer token | Query `tenant` and `host` (required), `prefix` (starts with `/`, default `/`) and `limit` (1 to 100, default 20), each once. `200` with `{"paths": ["/a", ...]}`: the distinct paths cached for that tenant and host, most recently used first, from the shared memory tier only (never a visitor's private page, never another tenant's; the query string is dropped; the disk index is not read). At most 10 000 groups are looked at per shard. `422` on a missing, unknown, repeated or invalid parameter; `501` without the cache. The panel and Ployrix use it for form suggestions. |
| `GET /cache/stats` | bearer token | Optional query `tenant` and `host` (each once). `200` with `{"hosts": [{"tenant", "host", "hit", "private_hit", "stale", "revalidated", "miss", "bypass", "warmed"}]}` sorted by host: what the cache did for requests of cached routes since start. At most 4096 hosts are counted one by one; later ones share one entry with tenant `""` and host `(other)`, listed when no filter is given. The same list is `cache.hosts` in `GET /status`. `422` on unknown or repeated parameters; `501` without the cache. |
| `POST /shared-usage` | bearer token | For the panel: tells what other gateways counted for quotas and let through under rate limits, and answers with the same of this gateway (ADR G0020). `404` when the module `cluster` is off. Body at most 16 MiB. |
| `GET /api-gateway/consumers` | bearer token | `200` with `{"consumers": [...]}`: each consumer's `id`, `name`, `tags`, `enabled`, `jwt_subjects` and `api_keys` (`id`, `prefix`, `scopes`, `label`, `created_at`, `expires_at`, `state`), never a digest. |
| `GET /api-gateway/jwt-providers` | bearer token | `200` with `{"providers": [...]}`: per provider `id`, `issuer`, `jwks_url`, `discovery` (bool), `state` (`ok`, `pending`, `stale`, `unavailable`), `keys`, `key_ids`, `fetched_at_unix`, `age_seconds`, `fetches`, `failures`, `last_error`. OIDC clients' own providers are listed as `oidc:<client id>`. |
| `GET /api-gateway/providers` | bearer token | `200` with `{"jwt_providers": [as above], "introspection_providers": [{"id", "introspection_url", "cached", "calls", "cache_hits", "failures", "last_error"}], "oidc_clients": [{"id", "issuer", "discovered", "sessions", "used_logins", "logins", "failed_logins", "renewals", "ended_by_provider", "provider": {JWT provider status}}], "ldap_directories": [{"id", "urls", "cached", "calls", "cache_hits", "refused", "failures", "last_error"}]}`. No secret, token, password or cookie. |
| `GET /api-gateway/analytics` | bearer token | Query `window` (`1h`, default, or `24h`), `route`, `consumer`, `limit` (1-500, default 50), each at most once, values percent-encoded. `200` with `{"window", "bucket_seconds" (60 or 3600), "now_unix", "totals": {"requests", "errors", "by_class": {"1xx".."5xx"}, "latency_avg_ms"}, "timeline": [{"start_unix", "requests", "errors", "by_class": [5 counts], "latency_avg_ms"}] (60 or 24 buckets, oldest first), "matched", "series": [{"route", "consumer", "key_id", "requests", "errors", "by_class", "latency_avg_ms", "latency_ms": {"p50", "p95", "p99"}, "lifetime": {by class since start}, "top_errors": [{"status", "count"}]}] (most requests first, at most `limit`), "top_errors", "tracked_series", "max_series", "tracked_consumers", "max_consumers", "overflowed_requests"}`. `errors` are 4xx and 5xx; `consumer` is `-` for unauthenticated requests and `_other` past the bounds; status `0` in `top_errors` is "other statuses". `422` on an unknown, repeated or invalid parameter. |
| `GET /api-gateway/quotas` | bearer token | Optional query `consumer`. `200` with `{"now_unix", "counters", "quotas": [{"kind": "consumer" \| "key" \| "route", "subject" (consumer id, `consumer/key id`, or `route/consumer`), "windows": [{"window", "limit", "used", "remaining", "resets_at"}]}]}` for every quota of the live document. |
| `GET /ai-gateway/providers` | bearer token | `200` with `{"providers": [{"id", "kind", "base_url", "has_api_key_file", "healthy", "consecutive_failures", "in_flight", "max_concurrency", "last_ok_unix", "last_error": {"at_unix", "error"} or null}]}`. Never a key; the key file's path appears only inside an error about that file. |
| `GET /ai-gateway/usage` | bearer token | Query `window` (`24h` default, `7d`, `30d`, `total`), `group_by` (`model` default, `provider`, `upstream_model`, `consumer`, `key`, `tenant`), `tenant`, `consumer`, `limit` (1-500, default 50), each once. `200` with `{"window", "group_by", "currency", "cost_note", "rows": [{<group_by>: name, "requests", "errors", "prompt_tokens", "completion_tokens", "estimated_cost"}], "total_rows", "shown_estimated_cost", "series", "max_series"}`; with `window=total` each row adds `cached_tokens`, `reasoning_tokens`, `estimated_token_requests`, `unpriced_requests`, `avg_latency_ms`, `avg_ttft_ms`. Costs are decimal strings in the document's currency. `422` on a bad parameter. |
| `GET /ai-gateway/budgets` | bearer token | Optional query `consumer`. `200` with `{"currency", "now_unix", "note", "budgets": [{"id", "scope", "subject", "windows": [{"window": "daily" \| "monthly", "resets_at", "spend_limit", "spent", "tokens_limit", "tokens"}], "reserved", "reserved_tokens"}]}`. |
| `POST /ai-gateway/providers/<id>/test` | bearer token | Lists the provider's models (`GET <base_url>/models`: free for every supported kind). `200` with `{"id", "ok", "billable": false, "latency_ms", "method", "models"}` or `{"id", "ok": false, "billable": false, "latency_ms", "method", "error"}`; `404` for an unknown provider. The result also feeds the provider's health. |
| `GET /upstreams/<id>` | bearer token | `200` with the upstream's status as JSON, or `404` `no such upstream`: per target its `address`, `name` (`host:port` it was resolved from), `healthy`, `answers_in_ms` (how long it recently took to answer, when that was measured in the last half minute), `starting` (`true` while it gets a growing part of its share) and `responses`, the answers sent for it by status class (`1xx` to `5xx`; the gateway's own 502 and 504 when it failed included), counted while the target stays in the configuration (weight changes keep them). Other methods: `405`. |
| `POST /acme/import` | bearer token | In builds with the `acme` feature: the body is Traefik's `acme.json` (every resolver; at most 64 MiB). For each certificate of the live document's `acme.certificates`, a certificate of the store that chains to a root the gateway trusts (the system's CA bundle, plus `acme.ca_bundle`; so no staging or self-signed ones), is valid now and for all its hosts, has a matching key and more than a day left is stored (mode 0600) and served at once, unless the gateway holds one that lasts as long. `200` with `imported` (names), `skipped` (`name`, `reason`) and `unreadable` (entries that are not base64 PEM); `422` when the body is not such a store or no ACME certificates are configured. Errors never quote the body; the answer is sent with `Cache-Control: no-store`. |
| `GET /certificates` | bearer token | Every certificate the live document serves: `certificates` entries (`source: "file"`) and, in builds with `acme`, ACME certificates (`source: "acme"`, with `acme_state` (`valid`, `pending`, `reorder_pending`, `failing`), `acme_directory` (the directory the stored certificate was issued by), `last_error`, `next_attempt_unix`). Each has `name`, `hosts`, `default`, `cert_path` and, read from the certificate file (never the key), `certificate`: `names` (DNS subject alternative names), `issuer`, `not_before_unix`, `not_after_unix`, `self_signed`; `problem` when the file cannot be read or a changed pair was refused. |
| `POST /certificates/import` | bearer token | In builds with `acme`, and only with `--state-dir`: `{"name", "cert_pem", "key_pem"}` (64 KiB each). The key must match, the certificate must name at least one DNS host and be valid now; the pair is written owner-only (0700 folders, 0600 files) to a new folder `<state-dir>/certificates/<name>/<stamp>/`, never over files a live entry may use. The document is not changed: `200` with `cert_path`, `key_path`, `certificate` and `warnings` (self-signed, expiring within 14 days); point a `certificates` entry at the paths to serve it. `422` with the reason; errors never quote the body; `Cache-Control: no-store`. |
| `POST /acme/renew/<name>` | bearer token | In builds with `acme`: issue the ACME certificate `<name>` of the live document now, before its renewal date and past a back-off wait (once). `202 {"queued": name}`; `404` for a name the document does not have. |
| `GET /acme/certificates/<name>` | bearer token | In builds with the `acme` feature: `200` with the issued certificate as JSON (it holds a private key; sent with `Cache-Control: no-store`), or `404`; `404` with `"module": "cluster"` while the `cluster` module is disabled. |

The admin panel has a **Cache** page for both (its forms suggest hosts, tenants, cached paths and the WordPress tags; `GET /api/v1/cache/paths` relays `/cache/paths` for any account that may read): per-host hit ratio and counts from `GET /cache/stats` (any account that may read), and purge of everything, some URLs or some tags, the latter two optionally marked stale instead of removed (`POST /api/v1/cache/purge`, accounts that may change the configuration: owners, administrators, operators; 30 a minute per account; audited as `cache.purged` with the kind and the count, never the URLs or tags). Its route form has `ignore_query` and the mobile/desktop split.

`/api-gateway/consumers`, `/api-gateway/jwt-providers`, `/api-gateway/providers`,
`/api-gateway/analytics` and `/api-gateway/quotas` answer `404` with
`"module": "api_gateway"` while that module is disabled or not compiled;
`/ai-gateway/*` likewise with `"module": "ai_gateway"`.

`/cache/purge`, `/cache/paths` and `/cache/stats` answer `404` with
`{"error": "the http_cache module is disabled in the configuration", "module":
"http_cache"}` while that module is disabled (after the token check).

Other paths answer `404`; a wrong method on a known path answers `405`. JSON
responses carry `Cache-Control: no-store`. Header reads time out after 10 s.

## 16. Signals

| Signal | Behaviour |
|---|---|
| `SIGHUP` | Re-reads the `--config` file and applies it. An invalid file is skipped with a warning and the previous configuration stays live. Ignored (logged) when started without `--config` or in Kubernetes mode (`--kubernetes-controller`). |
| `SIGTERM` | Starts a graceful shutdown: logs `draining`, waits up to `--drain-seconds` (default 30) for open connections to close, then closes any that remain and exits. Work that a disk, a file server or a trace collector holds up gets up to 14 seconds more, and with `--kubernetes-controller` 5 more than that. With a longer grace period, raise what stops the service with it (`TimeoutStopSec` of systemd, 45 seconds in the unit; `stop_grace_period` of Compose; `terminationGracePeriodSeconds` of Kubernetes). |
| `SIGINT` | Handled like `SIGTERM`. |
