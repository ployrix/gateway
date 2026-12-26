# Ployrix Gateway: architecture

Ployrix Gateway is a reverse proxy for Ployrix (and later a standalone product). It will replace Traefik for Ployrix's Docker hosts once it reaches parity (MIGRATION.md); until then Traefik stays the default and nothing in Ployrix depends on the gateway.

## Layout

```
gateway/                      standalone Cargo workspace (ADR-G0001)
  crates/config/              ployrix-gateway-config: JSON schema + validation (serde only)
  crates/gateway/             ployrix-gateway: data plane, control path, admin API, binary
  crates/kubernetes/          ployrix-gateway-kubernetes: Kubernetes controller (Gateway API, Ingress)
  crates/admin/               ployrix-gateway-admin: separate admin control plane + embedded Svelte panel (ADR-G0008)
  crates/doctor/              ployrix-gateway-doctor: read-only diagnostics (DOCTOR.md),
                              run by `ployrix-gateway-admin doctor`, never by the data plane
  crates/installer/           ployrix-gateway-installer: standalone interactive and unattended installer
  apps/gateway-admin/         Svelte 5 + TypeScript admin panel SPA
  schemas/                    published JSON Schema (`gateway-config.schema.json`)
  deploy/                     examples, Docker Compose, systemd units, Kubernetes manifests, WAF build
  bench/ & tools/bench/       reproducible load generator and benchmark results
  docs/                       this documentation
```
Foundation libraries (`crates/security`, `crates/waf`, `crates/smtp`, and test-only `crates/mmdb-test`) live alongside the gateway crates under `crates/`.

Crates are split only when a module gains a reason to be separate (its own consumers or heavy, feature-gated dependencies): the config crate exists because Ployrix builds documents with it. Cache, hosting (FastCGI, static files) and ACME will become crates when they land, behind cargo features, so a gateway without them carries none of their code.

## Planes

```
             Ployrix control plane (or an operator's file)
                    |  PUT /config (JSON document, bearer token)
                    |  or SIGHUP re-reading --config
                    v
  +------------------------------- gateway process -------------------------------+
  | control path (serialized by one async mutex)                                  |
  |   validate -> load + check certificates -> bind new listeners                 |
  |   -> persist last-known-good -> health: probe new targets                     |
  |   -> compile Snapshot -> ArcSwap::store -> start/stop accept loops            |
  |                                                                                |
  | data plane (reads one Arc<Snapshot> per request; no locks, no I/O but sockets) |
  |   accept (semaphore = connection limit) -> TLS (SNI resolver reads snapshot)  |
  |   -> hyper h1/h2 -> host/path checks -> Router -> action                      |
  |   -> Balancer (atomic cursor, skips unhealthy) -> pooled upstream client      |
  |                                                                                |
  | health checkers (one task per target with a check), admin API, metrics        |
  +--------------------------------------------------------------------------------+
```

- **No database or control-plane call on the request path.** A request loads the current `Arc<Snapshot>` once (`arc_swap`), then works only with that snapshot. Routes, upstreams and certificates swap together because they live in the same snapshot.
- **Control plane down = no effect on traffic.** The gateway never calls Ployrix. If Ployrix is down, the last applied snapshot keeps serving; after a gateway restart the last-known-good document is applied from the state directory.
- **No Docker socket.** The gateway gets IP:port targets. Discovery (containers, Kubernetes endpoints) belongs to the control plane (host-name targets are resolved by the control path, never per request).

## Configuration model

One JSON document (`ployrix-gateway-config`, schema version 1): listeners, certificates (PEM files plus the hosts each serves), upstreams (tenant, targets, balancing, health check, timeouts), routes (tenant, listeners, hosts, path prefix, priority, action) and limits.

Validation collects every error with a field path. Rules that protect tenants:
- a route may only forward to an upstream of its own tenant;
- a host pattern belongs to one tenant; a wildcard may not cover an exact host of another tenant;
- two routes may not share (listener, host, path prefix, priority), so ordering never depends on ids alone;
- a certificate is loaded only if it is valid for every host it claims and its key matches (rustls + webpki);
- every list is bounded (`bounds` module).

## Apply sequence and failure behaviour

| Step | Can fail | On failure |
|---|---|---|
| parse + normalize + validate | yes | 422 with field errors; nothing changes |
| load certificates (read, parse, key match, host coverage) | yes | rejected; nothing changes |
| bind new listeners | yes (port in use, permission) | rejected; sockets bound in this attempt are dropped |
| persist last-known-good (temp file, fsync, rename, dir fsync) | yes | rejected |
| health: probe new targets once (parallel, each bounded by its timeout) | no | a failing new target starts unhealthy |
| compile and swap | no | - |
| stop removed listeners, start new accept loops | no | logged |

Rejections are counted (`gateway_config_reloads_total{result="rejected"}`) and reported in `/status` (`last_rejected`).

Known limits of this sequence (tracked in IMPLEMENTATION_STATUS.md):
- moving a listener to an address held by another listener of the same document needs two applies (bind happens before the old listener stops);
- `limits.max_connections_per_listener` and `limits.max_connections` apply to running listeners: a raised limit accepts at once, a lowered one accepts nobody new until enough connections closed.

## Routing

Per listener: an exact-host map and a wildcard map (keyed by the parent of `*.`), each bucket pre-sorted. Order:
1. exact host before single-label wildcard (`*.example.com` matches `a.example.com`, not `example.com` or `a.b.example.com`), and both before the catch-all host `*`;
2. higher priority;
3. an exact path (`path_exact`) before a prefix, then the longer path prefix (segment boundary: `/api` matches `/api` and `/api/x`, not `/apix`). A route with `path_regex` counts with the plain text its expression begins with, or its prefix if that is longer; equally close, the longer expression first. Expressions are compiled into tables with the snapshot and matched in time linear in the path;
4. a route with `methods` before one without, then more header conditions, then more exact ones among them (a value before an expression), then more `query` conditions, as in Gateway API's HTTPRoute precedence (a route that does not list the request's method, or whose headers or query do not all match, is skipped);
5. route id.

Before routing, a request must have one unambiguous host (URI authority and Host header agree, no userinfo, valid name or IP literal) and a path without dot segments (also `..;` and `.;x`, as servlet containers read them), encoded slashes or backslashes, percent-encoded unreserved characters (`%61dmin`: every application decodes it, so it would match another route than `/admin`), or NUL; all refused with 400. A path prefix also matches at a `;` (`/admin;x` is on the route for `/admin`). On TLS, the host must map to the same certificate as the connection's SNI, else 421 (stops one tenant's TLS session from reaching another tenant's host through HTTP/2 connection reuse or a forged Host).

`tcp` listeners carry `tcp_routes` instead. When a route on the listener names TLS server names, the first bytes must form a ClientHello, which rustls parses without answering; the route is the exact name, then the `*.` wildcard, then the listener's catch-all (a route without names). The bytes read are replayed to the upstream, so TLS is end to end (passthrough). Without named routes every connection goes to the catch-all as raw TCP.

On a TCP route with `tls`, the ClientHello goes to rustls instead, with the certificates of the `https` listeners; what was inside is relayed. A PostgreSQL client's question for TLS is answered first.

`udp` listeners (`udp.rs`) have one route each. A client's address and the local address it asked name a session: a socket connected to one target, so the kernel drops answers from anyone else. Sender addresses can be false, so a session is unproven until its client sends again after an answer. Unproven ones end after 30 seconds and are replaced first when places run out; UDP takes at most three quarters of `max_connections`. The sockets towards applications are remembered: a datagram from one of them is the gateway's own and is dropped, so routes that lead back here end. On Linux every worker has a socket of its own (`SO_REUSEPORT`).

## Upstreams

- Smooth weighted round robin unrolled into a schedule at compile time; picking is one atomic increment.
- Active health checks per (upstream id, target address): state survives reloads; a new target with a check starts unhealthy and is probed during apply, so a blue-green switch is ready the moment it is live.
- When no connection can be made the request goes to other targets, three or more, with its untouched body (nothing was sent, so every method is safe). ADR-G0019.
- Connect timeout per upstream (clients are shared per timeout value), response-header timeout per upstream.
- WebSocket and other HTTP/1.1 upgrades are tunnelled after both sides switched.

## Observability

- Process log (standard output, `process_log.rs`): what the gateway itself has to say, and a line per request (target `access`): listener, peer IP, method, path (no query string), status, route, upstream, target, duration. JSON with `--log-format json`.
- Access log file (`--access-log-file`, `access_log.rs`): the requests as JSON in a file of their own, each when the body of its answer has ended. The process log then has no line per request (`RUST_LOG=info` turns them back on). `--access-log-max-mib` begins a new file when one is full. An installed gateway runs this way.
- Each log has a bounded queue and one thread that formats and writes, in batches (`log_queue.rs`). The threads that serve requests hand their lines over and never wait for a disk or a reader; what finds the queue full is counted (`gateway_log_lines_lost_total`) and told once a minute, as are lines that a full disk keeps waiting. The gateway's own messages have places of their own in the queue, so requests do not push them out.
- At the end the threads that serve connections end first, and with them the requests that the grace period has cut off: each has its line. Then the writers write what waits, and the process log says how many lines are missing.
- Prometheus: requests by listener/route/status class, latency histogram, upstream errors by kind, target health, open connections, TLS handshake failures, config reloads and generation. Label values come only from configuration.

## Doctor

Diagnostics (DOCTOR.md) live outside the data plane: the library `crates/doctor` is used by the admin binary (`ployrix-gateway-admin doctor`, later the panel). It reads the document, the host and the admin API's read-only endpoints (`/status`, `/providers`, `/config`) and probes public names with bounded, SSRF-guarded requests; it never applies anything and adds no code to `ployrix-gateway`.

## Security boundaries

See SECURITY.md and THREAT_MODEL.md. In short: admin API on loopback with a bearer token for anything that reads or changes configuration; no request data in metric labels; no secrets in configuration (certificate keys stay in files the gateway reads); `unsafe_code = "forbid"` in every crate.
