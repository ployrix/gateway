# Ployrix Doctor

For a failing site, start with the [troubleshooting guide by symptom and finding ID](TROUBLESHOOTING.md).

Doctor looks at a gateway and says what is wrong, what is fragile and what could be better, with the evidence and a concrete fix for each finding. The CLI and diagnostic engine are read-only. The authenticated panel can apply a reviewed fix as a new configuration version.

```
ployrix-gateway-admin doctor --config /etc/ployrix-gateway/gateway.json
ployrix-gateway-admin doctor --gateway-token-file /etc/ployrix-gateway/admin.token
ployrix-gateway-admin doctor --domain example.com --domain www.example.com
ployrix-gateway-admin doctor --config gateway.json --security --json
ployrix-gateway-admin doctor --config gateway.json --fix --dry-run
```

## Reviewing fixes in the panel

Open **Doctor** to check the running gateway. Select a configured domain to include public DNS, HTTP and TLS checks. Private addresses are never enabled in the panel. Host checks describe the machine running the panel. History keeps the last ten summaries until the page closes. Configuration changes persist in version history.

The panel uses three authenticated POST requests under `/api/v1/doctor`. Browser sessions require CSRF protection.

| Path | Permission | Request and result |
|---|---|---|
| `/run` | Read | Send `{}` or a configured `domain`. Returns the version, available domains and findings. An externally changed configuration may be adopted into history. |
| `/preview` | ConfigWrite | Send `base`, finding `id` and `subject`. Review the validated before/after edits and risk. This request writes no configuration version. |
| `/apply` | ConfigWrite | Send the same selection, preview `digest` and `confirm: true`. The server rebuilds the proposal and checks the version, document, generation and permissions before applying. |

A conflict (409) requires a new scan and preview. Check the site after applying. History can restore the previous configuration as a new version while the Doctor change is current. The audit entry records the finding ID and base version. Optional health monitoring on ordinary configuration updates is documented in [Configuration](CONFIGURATION.md).

## Where Doctor runs

Doctor is the library `crates/doctor` (`ployrix-gateway-doctor`) and the subcommand `doctor` of the admin binary `ployrix-gateway-admin`. It is not part of `ployrix-gateway`:

- It is a control-plane tool. The data plane serves traffic; the admin process (ADR G0008) is where the panel and the client for the gateway's admin API already live, and the panel's Doctor screens run the same engine in that process.
- Nothing of it runs on the request path, and the data-plane binary keeps its size and its attack surface (the `ployrix-gateway` release binary is byte-for-byte the same with and without Doctor).
- It reuses the admin binary's admin API client (loopback TCP or a Unix socket only, token read from a file for each request and marked sensitive, never printed).

`doctor` needs no data directory and no running panel. On a host that only runs the gateway (or the `FROM scratch` gateway image), run the admin binary from the release archive next to it, or run Doctor elsewhere against a copy of the document.

## What it examines

At least one of:

| Source | Option | What is read | Network |
|---|---|---|---|
| A document | `--config <file>` | the file (at most 32 MiB), the certificate and key files it names, ACME's stored certificates | none; with `--probe-upstreams`, a TCP connect to each upstream target (nothing is sent) |
| The running gateway | `--gateway-token-file <file>`, `--gateway-admin <addr\|unix:/path>` (default `127.0.0.1:9901`) | `GET /status`, `GET /providers`, `GET /config` only | the admin API (loopback or socket) |
| The host | on by default, `--no-host` to skip | `/proc/<pid>/limits` and `/proc/<pid>/cgroup` of the `ployrix-gateway` process, cgroup v2 `memory.max` and `cpu.max`, `/proc/net/tcp` and `tcp6`, free space (`statvfs`) of the state, ACME and disk-cache directories, `/etc/docker/daemon.json`, systemd-timesyncd's state file | none |
| Public names | `--domain <name>` (at most 20) | DNS, TCP, TLS handshakes, `GET http://<name>/` and `https://<name>/` with redirects, up to 5 same-host scripts and stylesheets | outbound HTTP(S), bounded (below) |

With both `--config` and the admin API, the file is the document examined and the live state is compared with the live document. Host facts other than free space are read on Linux only; elsewhere those checks report `unknown`.

## Output

The table lists every finding that is not `passed` with its evidence, expectation, fix and risk; `--verbose` adds the passed checks. `--json` prints the report:

```json
{
  "schema": "ployrix-doctor/1",
  "generated_at_unix": 1765630000,
  "sources": ["config (gateway.json)", "host"],
  "summary": {"critical": 0, "warning": 1, "recommendation": 1, "passed": 12, "unknown": 2},
  "findings": [{
    "id": "CFG-003", "severity": "warning", "category": "config", "area": "security",
    "subject": "limits.protection", "title": "overload protection is off on public listeners",
    "evidence": "...", "expected": "...", "explanation": "...", "fix": "...",
    "auto_fix": true, "risk": "...", "basis": "measured",
    "changes": [{"pointer": "/limits/protection", "value": "standard"}]
  }],
  "fix": {"edits": [], "valid": true, "errors": []}
}
```

Within schema version 1 fields are only ever added. `severity` is `critical`, `warning`, `recommendation`, `passed` or `unknown`. `basis` is `measured` (observed directly) or `heuristic` (a rule of thumb read from a response, such as mixed content found in the HTML). `risk` and `changes` are left out when empty, `fix` (the dry-run plan) unless `--fix --dry-run` was given. Findings are sorted most serious first.

`--security` and `--performance` keep only the checks of that area (the area of each check is in the tables below; the third area is reliability).

### Exit status

| Status | Meaning |
|---|---|
| 0 | nothing above a recommendation |
| 1 | at least one warning, no critical finding |
| 2 | at least one critical finding |
| 3 | Doctor could not run: bad arguments, an unreadable `--config` or `--ca-bundle`; with `--json` the answer is `{"ok": false, "error": "...", "exit": 3}` |

No prompt is ever shown. A CI job runs, for example, `ployrix-gateway-admin doctor --config gateway.json --no-host --json` and fails on status 2 (or on 1 as well).

### `--fix --dry-run`

Findings marked `auto_fix` carry `changes`: JSON pointers into the document and the values that resolve them. `--fix --dry-run` applies them to a copy in memory, prints one line per change (`~ /limits/protection  (unset) -> "standard"   [CFG-003]`) and says whether the changed document validates. Nothing is written and nothing is sent to the gateway. `--fix` without `--dry-run` is refused: changes are applied in the panel, through its versioned apply with rollback and audit (G-DOC-05).

## Security of Doctor itself

- **Read-only.** File reads, admin API `GET`s and probe `GET`s. No writes, no `PUT`, no subprocess.
- **No secrets in the output.** The admin token is never printed. Private keys are read only to check that they belong to their certificate, into memory that is wiped afterwards, and are never reported. Cookies are reported by name, never by value. Every text field is stripped of control characters and cut to 600 characters, so a hostile server cannot put terminal escapes or pages of text into the report.
- **SSRF and DNS rebinding.** Each name is resolved once per run and the answer is pinned: later connections, redirect hops back to the same name included, use that answer, so a second (private) answer is never seen. Every address of the answer must be allowed or the name is not probed at all. Public addresses are allowed. Private, loopback, unique-local IPv6 and carrier-grade NAT addresses only with `--allow-private` and only for the gateway's own names (the hosts of the document's routes, certificates and ACME certificates, and the `--domain` names given). Link-local addresses (cloud metadata at `169.254.169.254`, `fd00:ec2::254`), unspecified, multicast and broadcast addresses never. The public/private rules are those of the gateway's outbound guard (`api_gateway::outbound::is_public`); a test compares the two over many addresses.
- **Redirects.** Followed one hop at a time, at most 5, `http` and `https` only, no credentials in the URL, plain characters only; every new host is vetted as above before it is contacted. Loops are detected.
- **Bounds.** TCP connect 3 s; TLS handshake, request and response head 10 s each; a body is read for at most 10 s and 2 MiB; at most 45 s per name; at most 4 names at a time and 20 per run; at most 5 resources per page, same host only; upstream connect probes 2 s each, 16 at a time, 256 in all; HTML is scanned for at most 10,000 tags; system and certificate files are read only when they are regular files, with size limits (1 MiB for PEM, 256 KiB for system files, 32 MiB for the document).
- **Certificates that fail verification.** To report the expiry and chain of a certificate the trusted roots refuse, Doctor makes a second handshake that accepts any certificate, reads it and closes the connection. No request is ever sent over such a connection.
- **Nothing from the page runs.** The HTML is scanned for a few tags by a bounded reader; no script runs and no browser is started.

## Checks

Each table gives the severity a check reports when it finds the problem; every check reports `passed` when it does not, and `unknown` when the fact cannot be read here.

### The document (`--config`, or the live document)

| Id | Area | Finds | Severity | Fix |
|---|---|---|---|---|
| `CFG-001` | reliability | The document does not parse or validate; the gateway would refuse it and keep its last good one. | critical | Correct the fields named in the evidence. |
| `CFG-002` | security | Settings that are valid but that the gateway warns about when applying them. | warning | As the warning says. |
| `CFG-003` | security | `limits.protection` is off while a listener is reachable from outside loopback (a recommendation instead when some overload limits are set by hand). | warning | `limits.protection: "standard"` (proposed). |
| `CFG-004` | security | HTTPS routes without a security header policy, neither their own nor the document's. | recommendation | `security_headers: {"profile": "standard"}` (proposed). |
| `CFG-005` | security | HSTS with `includeSubDomains` (the strict profile, or custom) on an apex name such as `example.com` or `example.co.uk`; heuristic: apex names are recognised with a short list of two-level suffixes. | warning | The standard profile on the apex, unless every subdomain serves HTTPS. |
| `CFG-006` | reliability | A per-client limit (`max_connections_per_client`, `max_requests_per_client`) while Docker gives the gateway one shared address for every client (`iptables: false` in `daemon.json`, or rootless Docker). | warning | Both to 0 (proposed), or keep client addresses (rootful Docker with iptables, host networking). |
| `CFG-007` | security | Client timeouts switched off (0): idle connection, client write, tunnel idle, request body idle or total. | warning | The defaults (proposed). |
| `CFG-008` | reliability | An upstream's `response_body_idle_ms` is 0 (warning; the default is proposed), or its `response_header_ms` is over 5 minutes (recommendation). | warning | Bound it; consider `timeouts.total_ms`. |
| `CFG-009` | reliability | How failing targets of an upstream with several are skipped: by its `health_check` or `passive_health`, or by the built-in breaker. | passed | none |
| `CFG-010` | security | A name served over HTTPS that also gets content, not a redirect, on a public HTTP listener. A route whose `redirect` middleware sends every request to an `https://` origin (301, 302, 307 or 308; `domain add` makes such routes for the other name of a site and for a domain that leads to another website) is a redirect, whatever its action, unless the middleware is turned off. | recommendation | A `redirect_https` route on the HTTP listener for those names. |
| `CFG-011` | performance | A public static file route without a browser cache policy or explicit cache control. | recommendation | Static preset in keep mode (proposed). Check file versioning first. |
| `CFG-012` | performance | Compression is off on a public static file route. | recommendation | Enable compression (proposed). Dynamic routes require a manual review of secret reflection risks. |
| `CFG-013` | security | A dedicated HTTP forwarding route has a single matching HTTPS route on the same address, ports 80 and 443, with a certificate configured for the exact host. | recommendation | Temporary method-preserving 307 redirect (proposed). Verify the certificate, client support and external port mapping first. |

### Certificate files

For every `certificates` entry and every certificate ACME has stored under `acme.storage_dir/certs/<name>/`.

| Id | Area | Finds | Severity | Fix |
|---|---|---|---|---|
| `TLS-001` | reliability | The certificate file is missing, not a regular file, larger than 1 MiB, or holds no PEM certificate (critical). A file Doctor's account may not read (the gateway's own 0600 files) is unknown: that is no certificate problem, and TLS-101 to TLS-103 check what is served. | critical, unknown | Correct the path or the contents; for unknown, run Doctor as the gateway's user or root (do not widen the file's permissions). |
| `TLS-002` | reliability | Expired or less than 7 days left (critical); less than 21 days (warning). | critical / warning | Renew; for ACME see `ACME-001`. |
| `TLS-003` | reliability | The file holds the leaf alone (no intermediate), or the certificate is self-signed. | warning | The full chain (`fullchain.pem`), or a certificate from a public CA. |
| `TLS-004` | security | The private key file is readable by every user (warning) or by its group (recommendation). | warning | `chmod 600`. |
| `TLS-005` | reliability | The key does not belong to the certificate, holds no key, or is of an unsupported type; `unknown` when Doctor may not read it (run it as the gateway's user). | critical | The key created with the certificate request. |

### The running gateway (`--gateway-token-file`)

| Id | Area | Finds | Severity | Fix |
|---|---|---|---|---|
| `LIVE-001` | reliability | The admin API does not answer or refuses the token (the HTTP status is in the evidence). | critical | The service, the `--admin` address and the token file. |
| `LIVE-002` | reliability | The last document sent was refused (`last_rejected`, with its first errors). | warning | Correct it and apply again. |
| `LIVE-003` | reliability | Listeners of the live document missing from `/status`: they are not bound. | critical | The bind error in the gateway's log; free the port or grant `CAP_NET_BIND_SERVICE`. |
| `ACME-001` | reliability | An ACME certificate `failing` (critical, with its last error) or `pending` (warning), or `reorder_pending` (warning: issued by another `directory_url` than the configured one, served until the new one is issued), or valid but close to expiry (as `TLS-002`). | critical / warning | DNS pointing here and port 80 (HTTP-01) or 443 (TLS-ALPN-01) reachable, or a working DNS hook (DNS-01). |
| `TLS-007` | reliability | Changed certificate files the gateway refused; it keeps serving the previous certificate. | warning | Replace them with a matching, complete pair. |
| `UPS-001` | reliability | Targets the gateway sees as unhealthy: all of an upstream's (critical) or some (warning). | critical / warning | The target, or its health check path. |
| `UPS-002` | reliability | Target names of the document that have no address in the gateway (critical when none of an upstream's targets resolved). | critical / warning | The name or the Docker network. |
| `UPS-003` | reliability | A target with more than 5 % 5xx answers over at least 100 answers since it joined. | warning | The application's logs. |
| `UPS-004` | reliability | Offline with `--probe-upstreams`: a target refuses or ignores a TCP connect from this host; `unknown` for names that resolve only inside a Docker network and for link-local addresses (never contacted). | warning | Start the application or correct the address. |
| `PRV-001` | reliability | The Docker provider is not connected; its routes are frozen at the last good state. | critical | The Docker endpoint and its permissions. |
| `PRV-002` | reliability | Labelled containers the provider refused, each with its reason. | warning | Correct the labels (DOCKER.md). |
| `CACHE-001` | performance | Hosts with at least 1,000 cache lookups and fewer than 10 % hits. | recommendation | The application's `Cache-Control`, the route's bypass rules, or no cache for that route. |

### The host

| Id | Area | Finds | Severity | Fix |
|---|---|---|---|---|
| `RES-001` | reliability | The gateway process's open-files limit is below twice the connections the document allows plus 256 (warning), or below the connections themselves (critical). | warning / critical | `LimitNOFILE` in the unit, `--ulimit nofile` in Docker, or lower connection limits. |
| `RES-002` | reliability | The response cache's memory is more than half of the gateway's cgroup memory limit (critical when it is all of it). | warning | A smaller `cache.memory_bytes`, a larger limit, or memory shedding. |
| `RES-003` | reliability | Less than 5 % or 1 GiB free (warning), less than 1 % or 100 MiB (critical) where the state, an installed gateway's access log, ACME storage or the disk cache lives; a disk cache allowed to grow past the free space (warning). | warning / critical | Free space or move the directory; a smaller `cache.disk.max_bytes`. |
| `RES-004` | performance | A CPU quota below one CPU. | recommendation | A larger `--cpus` or `CPUQuota`. |
| `HOST-001` | reliability | With the gateway not running: a listener's port is already taken by another program. | warning | Stop that program (`ss -ltnp` shows it) or move the listener. |
| `HOST-002` | reliability | systemd-timesyncd has not synchronised the clock (`unknown` with other NTP clients). | warning | `timedatectl status`; reachable NTP servers. |

### Public names (`--domain`)

Measured from the host Doctor runs on, one sample each. None of these are Lighthouse or Core Web Vitals figures: no browser runs.

| Id | Area | Finds | Severity | Fix |
|---|---|---|---|---|
| `DNS-001` | reliability | The name does not resolve. | critical | A and AAAA records. |
| `DNS-002` | reliability | No AAAA record. | recommendation | Publish one if the host has public IPv6. |
| `DNS-003` | security | An address of the answer is not allowed (private without `--allow-private`, a name that is not the gateway's own, link-local or metadata); nothing is contacted. | unknown | `--allow-private` for the gateway's own internal names; never possible for metadata addresses. |
| `NET-001` | reliability | The first IPv4 address accepts no TCP connection on the HTTPS or the HTTP port. | warning | The firewall, or the record. |
| `NET-002` | reliability | The same over IPv6 (`unknown` when this host has no IPv6 route). | warning | The firewall, or remove the AAAA record. |
| `HTTP-001` | security | `http://<name>/` does not redirect to `https://` (`unknown` when plain HTTP is not reachable). | warning | A `redirect_https` route. |
| `HTTP-002` | reliability | The redirect chain from `http://` loops or passes 5 hops (critical), leads nowhere usable (warning), leaves for a host Doctor may not contact (unknown), or has more than 2 hops (recommendation). | critical / warning | One redirect, to the final URL. |
| `HTTP-003` | reliability | `https://<name>/` answers 5xx (critical) or another non-2xx status (warning; expected for sites behind a sign-in). | critical / warning | The upstream (`UPS-001`) and the application. |
| `HTTP-004` | performance | Time from request to response head: 1–3 s (recommendation), over 3 s (warning). | warning | Profile the application, or the gateway's cache. |
| `TLS-101` | security | No TLS handshake that verifies for the name against the public roots (and `--ca-bundle`). | critical | A certificate from a public CA covering the name, served with its intermediates. |
| `TLS-102` | reliability | The served certificate's expiry, as `TLS-002` (read also when `TLS-101` fails). | critical / warning | Renew. |
| `TLS-103` | reliability | The served chain is the leaf alone, or self-signed. | warning | Serve the full chain. |
| `TLS-104` | security | No TLS 1.3 (recommendation), or neither 1.2 nor 1.3 (warning). TLS 1.0 and 1.1 cannot be tested: Doctor's TLS library does not speak them. | recommendation | A TLS 1.3 terminator (the gateway offers 1.2 and 1.3). |
| `TLS-105` | performance | ALPN does not choose HTTP/2. | recommendation | Serve HTTPS through the gateway (HTTP/2 by default). |
| `TLS-106` | performance | No `h3` in `Alt-Svc`; heuristic: the advertisement is read, QUIC itself is not tested. | recommendation | `http3` on the listener, and UDP 443 open. |
| `SEC-101` | security | No `Strict-Transport-Security` (warning), or a `max-age` under 180 days (recommendation). | warning | `security_headers` standard (see `CFG-004`). |
| `SEC-102` | security | No `X-Content-Type-Options: nosniff`. | recommendation | As above. |
| `SEC-103` | security | Neither `X-Frame-Options` nor a CSP `frame-ancestors`. | recommendation | As above. |
| `SEC-104` | security | No `Referrer-Policy`. | recommendation | As above. |
| `SEC-105` | security | Cookies set without `Secure` over HTTPS (names only in the evidence). | warning | The application's cookie settings. |
| `SEC-106` | security | Cookies without `HttpOnly` or `SameSite`; heuristic: some cookies are meant to be read by scripts. | recommendation | `HttpOnly; SameSite=Lax` on session cookies. |
| `SEC-107` | security | `http://` scripts, stylesheets, icons, images, frames or media on the HTTPS page; heuristic, read from the HTML (hosts in the evidence). | warning | `https://` references. |
| `PERF-001` | performance | A page over 1 KiB sent without `Content-Encoding` although gzip, br and zstd were accepted. | recommendation | `middlewares.compress` (not for pages that mix secrets with reflected input: BREACH). |
| `PERF-002` | performance | The page has no `Cache-Control`. | recommendation | The application, or `response_headers`. |
| `PERF-003` | performance | Neither `ETag` nor `Last-Modified` on the page. | recommendation | The application, or a static route. |
| `PERF-004` | performance | HTML over 1 MiB, or more than the 2 MiB Doctor reads. | warning | Move inlined data, images and scripts out of the HTML. |
| `PERF-005` | performance | Scripts in the head without `async`, `defer` or `type="module"`, or more than 4 stylesheets there; heuristic. | recommendation | `defer`; fewer stylesheets. |
| `PERF-006` | performance | Same-host scripts and stylesheets of the page (up to 5) cached for less than a day and not `immutable`. | recommendation | `middlewares.browser_cache`. |

## Not covered

- Applying fixes and the history of runs: in the panel (G-DOC-05, G-DOC-06), not in this command.
- HTTP/3 connections (only the advertisement), TLS 1.0 and 1.1, OCSP stapling, certificate transparency.
- Address sharing through Docker's userland proxy other than `iptables: false` and rootless Docker.
- Error rates over a recent window: `UPS-003` counts since the target joined; `/metrics` is not read.
- Clock synchronisation by anything other than systemd-timesyncd.
