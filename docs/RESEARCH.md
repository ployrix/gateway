# Research: existing proxies and candidate libraries

Checked 2026-12-09. Versions come from crates.io on that date; measurements were made on the development Mac (Apple Silicon, rustc 1.99.1). Nothing here is copied from another project's source. Traefik (MIT), Caddy (Apache-2.0) and Envoy (Apache-2.0) were studied as designs only; Nginx (BSD-2) and OpenLiteSpeed (GPLv3) likewise, and no GPL code is used or adapted.

## Proxies studied

| | Language, licence | Model | Strengths to learn from | Limits that matter for Ployrix |
|---|---|---|---|---|
| **Traefik v3** | Go, MIT | Providers (file, Docker, Kubernetes) feed dynamic config; routers → middlewares → services | Provider model, hot reload of the file provider, built-in ACME (lego), Gateway API support | Go GC latency tails; implicit rule-length priority; access log and API JSON are its own formats; config reload re-creates handlers; container-label discovery needs the Docker socket (Ployrix avoids it) |
| **Caddy 2** | Go, Apache-2.0 | JSON config through an admin API; modules; automatic HTTPS | Atomic config replacement through an admin endpoint with rollback on failure; on-demand TLS; best-in-class ACME automation (CertMagic) | Same Go runtime trade-offs; module system is compile-time (xcaddy) |
| **Envoy** | C++, Apache-2.0 | xDS (LDS/RDS/CDS/EDS/SDS) from a control plane; listeners → filter chains → clusters | Control/data plane split, incremental xDS, hot restart, outlier detection, circuit breakers, retry budgets | Very large footprint and complexity; C++ memory safety; config is verbose |
| **Nginx** | C, BSD-2 | Static config, reload forks new workers | Speed and memory use; FastCGI/PHP-FPM model; proxy cache with locking (request coalescing) | Reload is a process swap; dynamic upstreams need the commercial version or Lua; C memory safety |
| **OpenLiteSpeed** | C++, GPLv3 | Event-driven server with LSAPI for PHP | LSCache and LSAPI make WordPress fast; per-vhost cache rules | GPLv3: nothing may be reused; Apache-style config; PHP coupling |
| **Pingora** | Rust, Apache-2.0 | Library to build proxies (Cloudflare) with its own server/runtime | Proven HTTP/1 and HTTP/2 proxying at Cloudflare scale, connection reuse, graceful binary upgrade (fd hand-off) | See below |

Design points taken from this survey:
- Envoy and Caddy: the data plane holds an immutable, validated snapshot; the control plane replaces it as a whole; an invalid config is rejected before anything changes (Caddy's "rollback on failure").
- Traefik: providers as the abstraction between orchestration and routing; Ployrix keeps its own "no Docker socket in the proxy" rule.
- Nginx: request coalescing (proxy_cache_lock) and stale-while-revalidate for the cache phase; FastCGI as a protocol, PHP outside the proxy.
- Envoy: outlier detection (passive health), retry budgets, and only retrying idempotent or never-sent requests.

## Pingora: measured, not adopted for the data plane (ADR-G0002)

A minimal reverse proxy was built twice with the same release profile (`lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, stripped):

| | Pingora 0.9.1 (`proxy`, `lb`, `rustls`) | hyper 1.13 + hyper-util + tokio-rustls |
|---|---|---|
| Unique crates in the normal dependency tree | 262 | 65 |
| Native build tools needed | CMake and a C compiler: `libz-ng-sys` (flate2 `zlib-ng`, unconditional in pingora-core) and `zstd-sys` | none beyond Rust (ring's C/asm is built by `cc`) |
| Built on the dev Mac | no: build failed, `cmake` not installed | yes, 1.53 MB |
| Built in Ployrix's musl release image | not tried: the image has no CMake | yes (the gateway itself) |

Further findings from the Pingora 0.9.1 sources:
- Non-optional dependencies include `clap`, `serde_yaml` (archived upstream), `daemonix`, `tokio-test` (a test crate as a normal dependency), `rand 0.8`, `async-trait`, `brotli 3`, `zstd`, `chrono`.
- With rustls, `certificate_callback` is unsupported (`pingora-core/src/protocols/tls/rustls/server.rs:77`); dynamic certificates go through `ResolvesServerCert`, which is what the gateway uses directly anyway.
- Pingora runs its own server and runtimes (`Server::run_forever`, YAML server config, daemonization, fd hand-off for graceful upgrade on Linux). Embedding it means adopting that process model.

What Pingora cannot do (for Ployrix's brief), as of 0.9.1:
- No HTTP/3/QUIC (`pingora-core/src/protocols/http/` has `v1` and `v2` only).
- No ACME; no certificate automation.
- No FastCGI; no static file server; no PHP integration.
- `pingora-cache` exists; its fit for per-tenant, tag-invalidated caching was not assessed because the data plane does not use Pingora.
- No configuration model or admin API; no service discovery; no Kubernetes integration.
- Graceful upgrade by fd hand-off is Linux-only.

Decision: hyper 1.x as the HTTP engine (the same engine Ployrix's dependencies already use), rustls for TLS, and the gateway's own small server loop. Pingora is revisited if the hyper-based data plane cannot meet a measured goal (see BENCHMARKS.md).

## Candidate libraries

| Crate | Version | Licence | Maintenance (2026-12) | Use | Status |
|---|---|---|---|---|---|
| tokio | 1.54 | MIT | active | runtime | used |
| hyper / hyper-util | 1.13.1 / 0.1.21 | MIT | active | HTTP/1, HTTP/2 server and client, upgrades | used |
| rustls / tokio-rustls | 0.23.48 / 0.26.6 | Apache-2.0/MIT/ISC | active | TLS 1.2/1.3, SNI resolver | used |
| rustls-webpki | 0.103 | ISC | active | checking a certificate covers its configured hosts | used |
| ring | 0.17 | ISC-style | active | crypto provider (same as Ployrix) | used without the `post-quantum` feature and for signatures; rustls now marks the ring provider deprecated because it lacks post-quantum key exchange (ADR-G0002) |
| arc-swap | 1.9.5 | MIT/Apache-2.0 | active | lock-free snapshot swap | used |
| prometheus-client | 0.26.0 | Apache-2.0 | active (official Prometheus org) | metrics | used; chosen over `prometheus` 0.14 (last release 2025-03) |
| tracing / tracing-subscriber | 0.1 / 0.3 | MIT | active | logs, JSON access log | used |
| serde / serde_json | 1 | MIT/Apache-2.0 | active | config | used |
| instant-acme | 0.8.6 | Apache-2.0 | active | ACME client (HTTP-01, DNS-01) | used (feature `acme`) |
| moka | 0.12.16 | MIT/Apache-2.0 | active | bounded in-memory cache | not used |
| async-compression / brotli | 0.4.54 / 9.1 | MIT/Apache-2.0, BSD-3/MIT | active | gzip and Brotli | async-compression not used; `brotli` and `flate2` are used directly (features `brotli`, `compression`) |
| quinn / h3 | 0.11.12 / 0.0.8 | MIT/Apache-2.0 | quinn active; h3 still 0.0.x | HTTP/3 | used, behind the `http3` feature; h3 pre-1.0 is the main risk |
| kube | 5.3.0 | Apache-2.0 | active | Gateway API controller | used, behind the `kubernetes` feature (Ployrix already uses kube) |
| tonic | 0.14.9 | MIT | active | gRPC (xDS-like control API) | not needed: gRPC is proxied as HTTP/2 by hyper; the control API stays JSON over HTTP |
| bollard | 0.22.0 | Apache-2.0 | active | Docker | never in the data plane; discovery stays in Ployrix |
| opentelemetry | 0.33.1 | Apache-2.0 | active | traces | used, behind the `otel` feature (heavy) |
| fastcgi-client | 0.12.0 | Apache-2.0 | low activity, few downloads | FastCGI | not used: the gateway has its own small FastCGI client |
| rustls-pemfile | 2.x | | unmaintained (RUSTSEC-2025-0134) | PEM | **not used**: `rustls::pki_types::pem` replaces it |

Advisories: `cargo audit` on `gateway/Cargo.lock` reports none (2026-12-09). `cargo deny check` (licences, bans, sources, advisories with Ployrix's `deny.toml`) passes.
