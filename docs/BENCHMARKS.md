# Benchmarks

Every number here comes from `scripts/bench.sh`; raw results are committed in `bench/results/`. Nothing is estimated or copied from elsewhere.

## Method (`scripts/bench.sh 64 15 3`)
- One Docker host; all containers on one run-labelled bridge network; removed afterwards.
- Backend: `bench-backend` (hyper, `200 OK`, 13-byte body), 2 CPUs.
- Each proxy, 2 CPUs (`--cpus 2`), routes Host `bench.test` on `:8000` to the backend by IP over HTTP/1.1 keep-alive, access logs off:
  - Ployrix Gateway: `ployrix-gateway:dev` (static musl, `RUST_LOG=warn`);
  - Traefik: `traefik:v3.5@sha256:16acb89c…d1f2` (the pin Ployrix ships), file provider;
  - Nginx: `nginx@sha256:8eb04fe3…c0d3` (`stable-alpine`), `worker_processes 2`, upstream keepalive 128, `keepalive_requests 1000000`;
  - Caddy: `caddy@sha256:003a9780…36f0` (`2-alpine`), `reverse_proxy`, admin off.
- Load: `loadgen` (4 CPUs), 64 closed-loop keep-alive connections, 3 s warm-up, 15 s measured, HDR histogram. "direct" hits the backend without a proxy.
- CPU: mean of `docker stats` samples above 5 % during the run (200 % = both CPUs busy); memory: peak sample.
- Three rounds, interleaved (direct, gateway, Traefik, Nginx, Caddy, then again).

## First proxy build (2026-12-09)
Host: Apple M3 Pro, OrbStack 29.8.2 Linux VM with 12 CPUs, 16 GB. Raw: `bench/results/2026-12-09-gwbench-1796836306.jsonl`. Median of three rounds per proxy (each column's median taken on its own):

| Target | req/s | p50 | p99 | p99.9 | CPU (of 200 %) | Memory peak | Errors |
|---|---:|---:|---:|---:|---:|---:|---:|
| direct (no proxy) | 225 409 | 0.24 ms | 0.85 ms | 1.63 ms | – | – | 0 |
| **Ployrix Gateway** | **69 933** | 0.81 ms | **2.51 ms** | **3.93 ms** | 154 % | **8.2 MiB** | 0 |
| Traefik v3.5 | 41 731 | 0.57 ms | 41.12 ms | 54.53 ms | 200 % | 48.2 MiB (115 MiB in one round) | 0 |
| Nginx (stable) | 106 067 | 0.55 ms | 1.63 ms | 2.82 ms | 123 % | 9.2 MiB | 0 |
| Caddy 2 | 16 491 | 1.94 ms | 28.86 ms | 46.18 ms | 171 % | 34.5 MiB | 416 in round 3 |

Reading it:
- Against Traefik, the gateway served 1.68× the requests with less CPU, a p99 about 16× lower and about one sixth of the memory. Traefik's distribution is bimodal (low median, tail above 40 ms), consistent with garbage-collection pauses.
- Nginx is still ahead: 1.5× the gateway's throughput on less CPU. The gateway did not use both CPUs fully (≈154 %), so the request path or the runtime setup leaves throughput unused; closing that gap is follow-up performance work (allocation per request: header map clone, URI formatting; worker-thread count under a CPU quota).
- Caddy's 416 errors in round 3 were connection failures seen by the load generator; not investigated further.

## After the balancer rewrite (2026-12-09)
Gateway alone (`scripts/bench.sh 64 15 3 ployrix-gateway`), same host; raw: `bench/results/2026-12-09-gwbench-1796841591.jsonl`. Median of three rounds: 106 354 req/s, p50 0.57 ms, p99 1.36 ms, p99.9 2.29 ms, 139 % CPU, 7.2 MiB peak, 0 errors. Not comparable to the table above (no interleaved proxies, different machine load); it shows the balancer rewrite (attempt guard, in-flight counter) did not slow the request path.

## Gateway vs Traefik (2026-12-11)
`scripts/bench.sh 64 30 5 direct ployrix-gateway traefik`, image built from that day's development tree (not a tagged release); same Mac and OrbStack VM as above, so not a published result. Raw: `bench/results/2026-12-11-gwbench-1796969610.jsonl` and `.run/`. Median of five rounds (lowest–highest round):

| Target | req/s | p50 | p99 | p99.9 | CPU (of 200 %) | Memory peak | Errors |
|---|---:|---:|---:|---:|---:|---:|---:|
| direct (no proxy) | 340 677 (208 755–345 822) | 0.18 ms | 0.49 ms | 1.03 ms | – | – | 0 |
| **Ployrix Gateway** | **91 329** (65 300–95 933) | 0.64 ms | **1.72 ms** (1.40–3.31) | **2.81 ms** | 157 % | **9.0 MiB** | 0 |
| Traefik v3.5 | 59 462 (54 473–64 774) | 0.42 ms | 25.71 ms (11.39–31.50) | 50.94 ms | 212 % | 47.0 MiB | 0 |

- The gateway served 1.54× Traefik's requests on about three quarters of its CPU (about 2.1× the requests per CPU), with a p99 about 15× lower and about a fifth of the memory. Traefik's median is lower; its tail is not.
- Round 1 was slow for every target (direct included): the host was still settling. Without it the gateway's range is 81 750–95 933 req/s.

## Speed-up: mimalloc and fewer copies (2026-12-11)
Builds compared in the same interleaved rounds (`scripts/bench.sh 64 30 5 ployrix-gateway:<tag>...`), same Mac and VM, not published results. `dev`: before; `mi`: feature `mimalloc` (now a default feature); `opt`: `mimalloc` plus fewer copies per request (the URI shared instead of copied, the upstream URI built from its parts, headers moved instead of cloned when no second attempt can follow, the client's address formatted once). Raw: run A `bench/results/2026-12-11-gwbench-1796971267.jsonl`, run B `bench/results/2026-12-11-gwbench-1796971893.jsonl` (each with its `.run/` folder).

| Run | Build | req/s median (lowest–highest) | p99 | p99.9 | CPU | Memory peak |
|---|---|---:|---:|---:|---:|---:|
| A | dev | 95 876 (95 435–98 260) | 1.41 ms | 2.08 ms | 159 % | 9.0 MiB |
| A | **mi** | **112 605** (108 820–115 119) | 1.26 ms | 1.95 ms | 141 % | 20.4 MiB |
| B | dev | 84 147 (68 760–98 688) | 2.22 ms | 3.30 ms | 154 % | 9.1 MiB |
| B | mi | 106 933 (80 467–114 218) | 1.53 ms | 2.91 ms | 141 % | 20.1 MiB |
| B | **opt** | **109 046** (83 896–114 599) | 1.36 ms | 2.28 ms | 141 % | 20.0 MiB |

- musl's allocator was the bottleneck: mimalloc gave +17 % (run A, no overlap between the two builds' rounds) on less CPU, for about 0.2 MiB of binary (6 568 536 → 6 775 376 bytes) and about 11 MiB more memory under load (mimalloc keeps freed memory for reuse). Still under half of Traefik's 47 MiB.
- The fewer copies added about 2 % in run B, within this host's noise, ahead in four rounds of five, with a lower p99 and p99.9.
- Run B was noisier (round 4 slow for every build), so compare builds within a run, not across runs.

## Soak (2026-12-09)
`scripts/soak.sh 30 64`: 30 minutes of 64 keep-alive connections through the gateway (a development build of 2026-12-09, made before that day's security review fixes), with the configuration swapped by SIGHUP every 20 s (90 reloads, alternating a per-client request limit and a route). Raw: `bench/results/2026-12-09-gwsoak-1796845296.jsonl`.

- 143,727,943 requests, **0 errors**, gateway never restarted.
- Memory per minute: 5.1–8.8 MiB, no upward trend (first five minutes 5.6–8.8, last five 5.1–8.2).
- Throughput per minute: 31.7 k–104.4 k req/s, median 80.7 k; p99 per minute 1.3–6.2 ms, median 2.3 ms; worst single request 141 ms.
- The dips are not a trend: minutes 9–10 and 29–30 are back at 95–101 k. They line up with other work on the same machine (cargo builds and test suites of other projects; load average 15–16 over the last quarter hour of the run). A clean soak on an idle or dedicated host is still to do; this run shows no leak and no error under reloads, not steady-state latency.

## Binary size by feature (2026-12-09)
`cargo build --release -p ployrix-gateway --no-default-features --features …` on macOS arm64 (the Linux image differs by a few percent; ratios hold):

| Features | Bytes | Added |
|---|---|---|
| acme | 5,226,624 | |
| acme, hosting (static files) | 5,276,560 | +49,936 |
| acme, hosting, compression (gzip) | 5,342,688 | +66,128 |
| acme, hosting, brotli (gzip + Brotli) | 6,350,368 | +1,007,680 |

Brotli costs about 1 MB (its encoder tables), so it is a separate feature of the source; the released programs have it (below).

Released packages (2026-12-24, static Linux aarch64 musl, `scripts/build-release-binaries.sh`, the gateway program alone):

| Package | Features beyond the default set | Bytes | Added |
|---|---|---|---|
| until 0.1.0-beta.1's package list | docker | 13,070,528 | |
| released programs and image | docker, http3, brotli, zstd, otel, dns-check | 16,155,808 | +3,085,280 |
| the `-kubernetes` image | the same and kubernetes | 20,745,312 | +4,589,504 |

HTTP/3 (2026-12-10, same method): the default set (acme, hosting, compression, cache) is 5,806,416 bytes; with `http3` 6,569,264 bytes, +762,848 (ADR-G0005).

Kubernetes (2026-12-10, same method, after the routing and controller changes): the default set is 5,872,656 bytes; with `kubernetes` 9,928,480 bytes, +4,055,824 (ADR-G0006). Static Linux aarch64 musl with `kubernetes`: 10,698,856 bytes.

OpenTelemetry (2026-12-10, same method, after the several-nodes changes): the default set is 5,922,352 bytes; with `otel` 6,170,864 bytes, +248,512 (ADR-G0007).

API Gateway (2026-12-13, same method, ADR G0011): the default set without `api-gateway` (acme, hosting, compression, cache, geoip, mimalloc) is 7,133,136 bytes; with it (the new default) 7,315,360 bytes, +182,224. No new crate: `ring`, `base64`, `rustls-platform-verifier` and hyper's client were already linked; the cost is the module's own code and ring's RSA/ECDSA/Ed25519 verification paths.

## PHP hosting vs Nginx and OpenLiteSpeed (2026-12-10)
`scripts/bench-php.sh 64 15 3`, a development build run on 2026-12-10, raw data `bench/results/2026-12-10-phpbench-1796857319.jsonl`. Each server in its own container, the same PHP-FPM 8.4 container (2 CPUs, `pm.max_children = 10`, restarted per server), load generator 4 CPUs, 64 connections, 15 s, 3 rounds; medians below, with the spread of the three rounds. Scenarios: `/hello.php` through PHP, `/page.html` from disk, `/cached.php` from each server's own page cache (verified to hit on repeat).

**This run is not a clean comparison.** The Mac host (12 CPUs, OrbStack) was shared with other work, load average 6–13 during the run; rounds of one server differ by up to 2×, so differences under about 2× are not meaningful here. Rerun on a quiet Linux host before quoting any of these numbers.

| scenario | server | req/s (median; rounds) | p99 ms (rounds) | server CPU % | memory MiB | errors |
|---|---|---|---|---|---|---|
| PHP | Ployrix Gateway (2 CPU) | 30.0k (25.6k–40.1k) | 7.0 (4.3–10.4) | 155–179 | 4.7–5.8 | 0 |
| PHP | Nginx stable-alpine (2 CPU) | 44.7k (23.0k–54.7k) | 0.6 (0.6–2.6) | 87–88 | 8.1–10.0 | 53–54 per round |
| PHP | OpenLiteSpeed + lsphp (4 CPU) | 9.1k (3.9k–11.2k) | 0.4 (0.1–0.4) | 147–221 | 44–45 | 2–3 |
| static | Ployrix Gateway | 49.4k (37.5k–61.3k) | 3.9 (2.6–7.7) | 182–189 | 2.9–5.1 | 0 |
| static | Nginx | 68.9k (62.5k–70.7k) | 2.0 (1.8–3.4) | 167–189 | 7.0–7.5 | 0 |
| static | OpenLiteSpeed (4 CPU) | 202k (200k–212k) | 1.0 (0.9–1.1) | 220–244 | 30–36 | 0 |
| cached | Ployrix Gateway | 118k (83k–166k) | 1.9 (1.2–5.5) | 117–124 | 3.4–5.8 | 0 |
| cached | Nginx (`fastcgi_cache`) | 189k (114k–200k) | 1.7 (1.6–1.9) | 143–148 | 7.1–7.5 | 0 |
| cached | OpenLiteSpeed (4 CPU) | 182k (159k–187k) | 1.8 (1.5–2.0) | 315–350 | 31–36 | 0 |

What it does show, with the caveat above:
- PHP: the gateway sends every request to FPM through at most 10 kept connections (`max_connections` = `pm.max_children`), so 64 clients queue in the gateway; its p99 (4–10 ms) is that queue. Nginx keeps 16 idle connections but may open more under load, so the queueing happens elsewhere; the cause of its 53–54 errors per round was not investigated. Both keep FPM busy (FPM CPU 153–183 %). OpenLiteSpeed runs its own lsphp, not this FPM, so its PHP row measures a different PHP setup (its process limits were left at the image's defaults), not the server alone.
- Static files: OpenLiteSpeed had 4 CPUs (its image's expectations; the others had 2), so its lead is partly that. The gateway reaches 70–90 % of Nginx's rate; earlier profiling put the remaining gap in per-request syscalls (7.5 per PHP request after P4.6).
- Cached pages: all three answer from memory; ranges overlap.
- Memory: the gateway used the least in every scenario.
A profiling run during P4.6 (16 connections, quieter host, not the same setup) measured the gateway at 54k req/s on PHP; it is not comparable to this table.

## WordPress page cache vs Traefik + Apache and OpenLiteSpeed + LSCache (2026-12-12)

`scripts/bench-wordpress.sh 15 3`: the same WordPress 7.2 site (official
`wordpress` images, 30 posts, MariaDB 11.4 with 2 CPUs) behind four stacks.
Every stack sends `Accept-Encoding: br, gzip`. Each scenario ran 3 rounds of
15 s; the tables give the median and the min–max of requests/s. Run record:
`bench/results/2026-12-12-wpbench-1797074543.run` (image digests, configs,
environment); rows: `bench/results/2026-12-12-wpbench-1797074543.jsonl`.

| Stack | Front | Origin |
|---|---|---|
| traefik-apache | Traefik v3.5, 2 CPUs, no cache | wordpress:php8.3-apache, 4 CPUs |
| gateway-apache | Ployrix Gateway, 2 CPUs, cache preset `wordpress`, `compress`, `private` | the same Apache, 4 CPUs, Ployrix's page-cache must-use plugin (since 2026-12-16 the script installs the gateway's own test plugin, `tests/fixtures/wordpress/gateway-cache-fixture.php`, which sends the same documented headers) |
| gateway-fpm | Ployrix Gateway, 2 CPUs, the same cache, FastCGI | wordpress:php8.3-fpm, 4 CPUs, `pm static 10` |
| openlitespeed | OpenLiteSpeed 1.8.3 + lsphp83 + LSCache 7.9.5, 6 CPUs (2 for the hit scenario) | in the same container |

Scenarios: `hit` = `/`, 64 connections, anonymous (a cache hit where a cache
exists); `miss` = `/?bench=1&u=<unique>`, 16 connections (every request is
new to the cache, so PHP renders it); `logged` = `/` with the cookies of a
real sign-in through `wp-login.php`, 16 connections (the shared cache is
bypassed; Ployrix Gateway and LSCache each answer from their per-user private
cache, `HIT-PRIVATE` and `hit,private`). Each row was checked: the expected
cache header, and the WordPress admin bar present on `logged` pages.

| Stack | Scenario | req/s median (min–max) | p50 ms | p99 ms | Cache header | Encoding |
|---|---|---|---|---|---|---|
| traefik-apache | hit | 75 (67–79) | 695 | 1784 | — | gzip |
| gateway-apache | hit | **167,956** (149,095–193,410) | 0.34 | 1.01 | HIT | br |
| gateway-fpm | hit | 131,967 (109,468–158,144) | 0.41 | 1.74 | HIT | br |
| openlitespeed | hit | 77,192 (47,214–86,097) | 0.34 | 6.45 | hit | gzip |
| traefik-apache | miss | 71 (68–76) | 205 | 475 | — | gzip |
| gateway-apache | miss | 63 (56–84) | 219 | 582 | MISS | br |
| gateway-fpm | miss | 73 (58–79) | 207 | 392 | MISS | br |
| openlitespeed | miss | 71 (64–110) | 109 | 335 | miss | gzip |
| traefik-apache | logged | 68 (57–69) | 210 | 590 | — | gzip |
| gateway-apache | logged | **66,926** (38,041–78,042) | 0.20 | 0.69 | HIT-PRIVATE | br |
| gateway-fpm | logged | 27,393 (26,587–71,617) | 0.36 | 4.21 | HIT-PRIVATE | br |
| openlitespeed | logged | 38,921 (28,039–51,475) | 0.34 | 1.76 | hit,private | gzip |

What it shows on this machine:
- Anonymous cache hits: Ployrix Gateway served about 2.2× OpenLiteSpeed's
  requests/s with a p99 about 6× lower, while sending Brotli (smaller pages)
  where LSCache sent gzip. Without a cache, Traefik + Apache renders every
  page in PHP (about 75 req/s).
- Misses are bound by PHP, not the front: all stacks are within noise of each
  other here; OpenLiteSpeed's lsphp had the lowest p50 (109 ms vs about
  205 ms). The gateway is not faster than LSCache on uncached pages.
- Logged-in pages: both private caches answer far above uncached PHP. The
  rounds were noisy (see below); in the round-by-round rows the gateway's
  best rounds were 71–78k req/s and LSCache's 51k.

Noise in this run: a `docker volume prune` and a filesystem trim of the
Docker VM's disk ran during the run, which is why some rows have wide
ranges (gateway-fpm `logged` 26.6k–71.6k). A dry run of the same script an
hour earlier, before the final security fixes, gave the same picture:
hit 180k (gateway-apache) / 188k (gateway-fpm) vs 85k (OpenLiteSpeed);
logged 69k / 68k vs 26k; miss 83 / 93 vs 115 req/s. Treat the ratios as
indicative for a 12-CPU arm64 Docker VM on one Mac, where load generator and
servers share the CPUs; repeat on the target hardware before quoting them.

### Same cores and PHP settings for every stack (2026-12-12, later run)

After the run above, `scripts/bench-wordpress.sh` was changed so the stacks
compete on equal terms: every front and PHP container is pinned to the same
6 cores (`STACK_CPUS` 0-5; MariaDB on 6-7, the load generator on 8-11),
Apache, PHP-FPM and lsphp all get the same `php-bench.ini` (OPcache without
timestamp checks, JIT, larger realpath cache) and 12 PHP workers, and the
gateway reaches FPM over a Unix socket. Code: a development build of 2026-12-12 (soft purge
and warm-up included). Run: `bench/results/2026-12-12-wpbench-1797084087.*`.

This run is **not usable for ratios**: other projects' Docker test suites
were running on the same cores, and rounds of one row differ by up to 5×
(e.g. gateway-fpm hit 40k–182k, OpenLiteSpeed miss 40–148 req/s). The
medians are listed for completeness with the best round, the round with the
least interference, beside them.

| Stack | Scenario | median req/s | best round | p50 ms (median) |
|---|---|---|---|---|
| traefik-apache | miss | 124 | 153 | 125 |
| gateway-apache | miss | 139 | 148 | 114 |
| gateway-fpm | miss | 50 | 113 | 314 |
| openlitespeed | miss | 146 | 148 | 75 |
| gateway-apache | hit | 87,831 | 209,067 | 0.52 |
| gateway-fpm | hit | 99,865 | 182,339 | 0.45 |
| openlitespeed | hit | 69,058 | 109,915 | 0.38 |
| gateway-apache | logged | 52,651 | 74,058 | 0.24 |
| gateway-fpm | logged | 61,852 | 68,569 | 0.21 |
| openlitespeed | logged | 63,353 | 64,801 | 0.20 |

What it indicates, to be confirmed on a quiet host: with the same cores and
PHP settings, uncached pages through the gateway and Apache reach about
OpenLiteSpeed's throughput (best rounds 148 vs 148 req/s), so most of the
earlier miss gap came from the CPU split, not the server; lsphp keeps a
lower median latency. The FPM path was the slowest on misses in this run
(12 FPM workers for 16 connections, and the most disturbed rows); it needs
its own measurement before any conclusion. Cache hits stay well ahead of
LSCache in every round's best case.

## Plain proxy path, profiled and tuned on a Linux VPS (2026-12-12)
Environment: a rented VPS, Ubuntu 26.04.1, kernel 7.0.0-48, 4 vCPU AMD EPYC 9354P, 15 GB, Docker 29.10.2. Proxy containers `--cpus 2`, load generator `--cpus 4`, **on the same 4 vCPUs** (load generator and proxy compete; numbers are relative, not absolute capacity). Tree not committed while measuring (`commit unknown` in the run records). Each line of `bench.sh` output now also carries `cpu_us_per_req`, the proxy cgroup's CPU time per request.

Profiling (`scripts/profile.sh 64 15 [ployrix-gateway|nginx]`: `profiling` cargo profile with line tables and frame pointers, `perf record -F 999 -g` plus `perf stat`) on the old build:

| | task-clock µs/req | kernel | user | writev / recvfrom per req |
|---|---:|---:|---:|---:|
| gateway (before) | 52.7 | 58 % | 41 % | 2.48 / 2.48 |
| nginx | 43.8 | 84 % | 16 % | 2.27 / 2.27 |
| gateway (after) | 48.9 | 65 % | 34 % | 1.98 / 1.98 |

The gap was user space (about 21 µs vs 7 µs per request). Largest user-space costs before: memcpy of large async futures (5 %; `handle` future 8,984 B, `forward` 5,288 B), hyper-util's legacy client and pool (about 5 % inclusive, a spawned task and boxed 3 KB future per request), mimalloc (about 5 %), header copying (`upstream_headers` 2.8 %, a second `HeaderMap` clone 0.7 %), timers (2.3 %). Raw: `bench/results/2026-12-12-gwprof-1797114558.*` (gateway before), `-1797114628.*` (nginx), `-1797117837.*` (gateway after).

Changes, each A/B'd with interleaved rounds (`bench.sh 64 15 N image-a image-b`):
1. Smaller futures and fewer copies: bodyless requests skip the body guard and its shared state, headers built once (rebuilt only on retry), the upstream request future pinned instead of moved, cache and h2c paths boxed, one-pass header filtering. `handle` 8,984 → 4,648 B. 5 rounds: 39,730 → 43,066 req/s median, 4 of 5 rounds won (`-1797115372.jsonl`).
2. Own HTTP/1.1 upstream pool on `hyper::client::conn::http1` (replacing hyper-util's legacy client) and per-target authorities computed once. 6 rounds vs change 1: 41,289 → 42,122 req/s; 10 rounds: 41,924 → 42,323 (within noise on throughput); CPU/request 47.6 → 44.1 µs (`-1797115976`, `-1797116349`, `-1797116993`).
3. Peer address header cached per connection: no measurable difference (44.1 vs 44.7 µs/req, within noise); kept as it is cheaper by construction.

Worker threads (`TOKIO_WORKER_THREADS` 2 / 3 / 4, 5 rounds): 42,795 / 41,074 / 40,750 req/s; the default (2, from the CPU quota) stays.

Final A/B, old vs new image, 8 interleaved rounds (`-1797118882.jsonl`): 38,988 → 43,450 req/s (+11.4 %), CPU 48.8 → 42.6 µs/request (−12.6 %), p99 3.04 → 2.93 ms, memory 19.3 → 16.9 MiB; the new build won all 8 rounds. Round-to-round noise on this host: about ±5–7 % in req/s. Release binary (linux amd64 musl, default features): 9,061,984 → 9,033,312 bytes.

Five proxies, `scripts/bench.sh 64 15 3 direct ployrix-gateway traefik nginx caddy` (`-1797118274`) and the same at 256 connections (`-1797118578`), medians of 3:

| 64 conns | req/s | p50 ms | p99 ms | CPU µs/req | mem MiB |
|---|---:|---:|---:|---:|---:|
| direct | 77,166 | 0.77 | 1.92 | | |
| ployrix-gateway | 43,210 | 1.43 | 2.79 | 42.75 | 17.1 |
| nginx | 48,943 | 1.18 | 3.05 | 38.09 | 8.1 |
| traefik | 21,071 | 2.23 | 23.26 | 94.86 | 41.5 |
| caddy | 16,287 | 3.46 | 11.10 | 118.13 | 24.6 |

| 256 conns | req/s | p50 ms | p99 ms | CPU µs/req | mem MiB |
|---|---:|---:|---:|---:|---:|
| direct | 90,396 | 2.43 | 8.01 | | |
| ployrix-gateway | 41,307 | 6.05 | 11.28 | 44.70 | 38.6 |
| nginx | 44,922 | 5.43 | 11.66 | 39.66 | 12.1 |
| traefik | 18,960 | 9.59 | 49.85 | 105.47 | 97.1 |
| caddy | 2,250 | 79.10 | 349.18 | 877.37 | 62.2 |

nginx is still ahead: 12 % more req/s at 64 connections and 8 % at 256, at about 4.7–5 µs less CPU per request; the gateway's p99 is equal or lower. The remaining user-space time (34 % of samples) is spread thin: gateway code 5.6 %, hyper's HTTP/1 parse and encode 3.7 %, memcpy 3.6 % (a third of it hyper's dispatcher moving the service future), mimalloc 3.6 %, `hyper::body` 3.0 %, header maps 2.0 %, tokio 5 %. Caddy's 256-connection result was measured as shown and not investigated.

### Round 2 (2026-12-13)
- Upstream pool: a kept connection is now awaited until it can take the next request (`SendRequest::ready`) instead of being dropped when its task has not yet seen the previous response end; a connection whose request body is still being sent when the response ends is not pooled; a response body error unpools its connection. Measured against round 1, 8 interleaved rounds (`2026-12-13-gwbench-1797120292.jsonl`): 40,876 → 42,200 req/s, 44.83 → 43.83 µs CPU/request (within noise; kept for correctness).
- Tried and not kept (within noise): boxing the service future (42,143 req/s in the same run); tokio `event_interval` 7 / 255, `max_io_events_per_tick` 64, `global_queue_interval` 255 (10 rounds: 42,672 → 43,478 req/s, +1.9 %). Raw: `2026-12-13-gwenv-runtime-knobs.txt`.
- Syscalls: about 1 `recvfrom` and 1 `writev` per request on each side, no per-request `getsockopt`, `setsockopt` or `connect` (nginx: 2.27 + 2.27 + 1.13 `getsockopt` in total). hyper already reuses its header-read timer. Flattened writes (`writev(false)`) were not tried: they copy every body into hyper's buffer, which only helps this small-body test.

| 64 conns (`-1797121874`) | req/s | p50 ms | p99 ms | CPU µs/req | mem MiB |
|---|---:|---:|---:|---:|---:|
| direct | 73,203 | 0.82 | 1.95 | | |
| ployrix-gateway | 43,191 | 1.39 | 2.84 | 42.49 | 17.0 |
| nginx | 47,721 | 1.21 | 3.11 | 38.89 | 8.2 |
| traefik | 20,689 | 2.25 | 24.09 | 96.64 | 41.5 |
| caddy | 16,221 | 3.44 | 11.35 | 118.74 | 24.5 |

| 256 conns (`-1797122176`) | req/s | p50 ms | p99 ms | CPU µs/req | mem MiB |
|---|---:|---:|---:|---:|---:|
| direct | 86,271 | 2.49 | 8.24 | | |
| ployrix-gateway | 42,277 | 5.93 | 11.28 | 43.85 | 38.8 |
| nginx | 46,180 | 5.22 | 11.80 | 38.98 | 11.9 |
| traefik | 19,852 | 9.26 | 49.44 | 100.78 | 96.9 |
| caddy | 2,339 | 78.33 | 340.74 | 848.22 | 61.0 |

nginx remains ahead by 10.5 % (64) and 9.2 % (256) in req/s, at 3.6–4.9 µs less CPU per request. The gateway's own kernel time per request is below nginx's; the difference is user space spread over hyper (parse/encode, body channels), allocation, copies and the tokio scheduler, with no single item above 4 %.

### Round 3 (2026-12-13): connection driven in the request task, not kept
The upstream HTTP/1.1 connection was polled by the request and its response body instead of a task of its own (idle connections polled once at checkout and by the reaper to see a backend close). Against round 2, 8 interleaved rounds each: 64 connections 41,898 → 42,498 req/s, CPU 43.98 → 45.14 µs/request (`2026-12-13-gwbench-1797123773.jsonl`); 256 connections 41,640 → 42,674 req/s, CPU 44.47 → 43.27 µs/request (`-1797124093.jsonl`). Both within noise, so it was reverted; two tests it added stay (an idle connection the backend closed is not reused; a request already sent is never retried).

## Browser cache policies (2026-12-13)

`tests/browser_cache_bench.rs` (`cargo test --release -p ployrix-gateway --test browser_cache_bench -- --ignored --nocapture --test-threads=1`), macOS arm64, a shared laptop under load (load average 7 to 16 from other work):

- The policy step itself, building a response included: no policy 69 ns, a page the policy leaves alone 83 ns, an asset that gets headers 250 ns (most of it the `Expires` date), a versioned asset 245 ns.
- A route without `browser_cache` compiles to nothing: its requests read one empty `Option`. An in-process A/B of the same harness built from the commit before and after (32 connections, 5 rounds, interleaved 4 times) gave medians of 92/84/95/51 k req/s before and 94/91/71/62 k req/s after: within the host's noise, no difference that this machine can resolve. A Docker A/B with `scripts/bench.sh` on a quiet Linux host is still to be done.

## Regression gate (G-PERF-02, 2026-12-13)

`scripts/bench-gate.sh [options] BASELINE_IMAGE CANDIDATE_IMAGE` answers one question before a change is accepted: is the candidate slower than the baseline on this host? It runs `scripts/bench.sh` with A and B interleaved (A, B, A, B, ...), so drift on the host (thermal, other work, the VM) hits both alike, and judges the rounds in pairs:

- Per round: `d = ln(rps_B / rps_A)` and `e = ln(p99_B / p99_A)`. Logs make a 10 % drop and a 10 % rise symmetric and let ratios be averaged.
- Effect: the median of `d` (and of `e`) over the rounds. One wild round does not move a median.
- Noise: 1.4826 × the median absolute deviation of the same values, a robust estimate of the standard deviation of one round's comparison on this host.
- A metric regresses only when its median is worse than both the minimum effect (`--max-drop`, default 5 % throughput; `--max-p99-rise`, default 10 % p99) and `--noise-k` (default 2) times the noise. The minimum effect keeps real but irrelevant changes from failing the gate; the noise term keeps a host as loud as a laptop VM from failing it on chance. The noise term is deliberately not divided by √n: the gate prefers a missed small regression to a false alarm, and a regression it misses on a loud host shows up on a quiet one.
- Any request error in a candidate round fails the gate too.
- Exit codes: 0 no regression, 1 regression, 2 usage or setup error. Options: `--rounds` (default 5, at least 3), `--secs` (10), `--conns` (64), `--from FILE` (judge an existing `bench.sh` results file with exactly two proxies, the first being A).

The images are tagged `ployrix-gateway:gate-<run>-a` and `-b` for the run (so A/A works) and those tags are removed afterwards; containers and the network carry `bench.sh`'s run label as before. `--candidate-cpus Q` runs B with a CPU quota of Q instead of 2 (through `bench.sh`'s new `<proxy>%<cpus>` form): it exists to prove the gate catches a known regression and is never used for real comparisons.

Proof on the development Mac (OrbStack, 12 CPUs, shared with other work), 5 rounds of 5 s at 64 connections:

| Run | Throughput median (noise) | p99 median (noise) | Gate | Exit | Results |
|---|---|---|---|---|---|
| A/A: `ployrix-gateway:dev` vs itself | +1.3 % (4.8 %) | −3.0 % (4.8 %) | PASS | 0 | `bench/results/2026-12-13-gwbench-1797157637.jsonl` |
| Injected: B throttled to 1.5 CPUs | −38.0 % (18.5 %) | +52.9 % (44.4 %) | FAIL (throughput) | 1 | `bench/results/2026-12-13-gwbench-1797157857.jsonl` |

The p99 rise of the throttled run stayed inside its noise (one round +13 %, others +36 % to +131 %), so only throughput tripped: the rule is conservative by design. On this host round-to-round noise is about 5 % for an A/A pair, so a regression has to be over about 10 % to fail here; on a quiet Linux host the same rule resolves smaller ones. Replaying the earlier 8-round A/B of tuning round 3 (`--from bench/results/2026-12-13-gwbench-1797124093.jsonl`) gives throughput +4.6 % (noise 2.8 %): PASS, as expected for an improvement.

First use, production-readiness work, part 1 (2026-12-13): `ployrix-gateway:p2-base` (a development build of 2026-12-13, before that work) against `ployrix-gateway:p2-head` (a development build of 2026-12-13 with the browser cache merge, idle and slow-reader connection watch, upstream body idle watch, per-client connection limit at its new default, with the bench config setting it to 0), 5 rounds of 10 s at 64 connections on the same Mac: throughput median −2.0 % (noise 1.4 %; rounds −8.0, +0.4, −1.1, −2.4, −2.0 %), p99 +0.5 % (noise 0.7 %): PASS, `bench/results/2026-12-13-gwbench-1797160284.jsonl`. The 2 % is below the 5 % minimum effect but larger than the noise, so it is probably real: every response now passes through the connection watch's body wrapper (one allocation, a few clock reads and atomics) and the upstream body watch. It is recorded for G-PERF-03 to win back (for example by folding the watch into the proxy's existing response wrapper).

Won back (production-readiness work, part 2, item 0): the watch's body wrapper is no longer boxed on top of the response. The service now returns one unboxed body type for every response (`conn_watch::ConnBody`) that carries the watch when there is one and only forwards otherwise, so a response costs no extra allocation and no second dynamic call per piece; the idle and slow-reader rules are unchanged (`tests/idle.rs` 5/5, `tests/slow_reader.rs` 4/4). Gate `ployrix-gateway:p2b-base` (the same base build) against `ployrix-gateway:p2b-item0` (this change on a development build of 2026-12-13), 6 rounds of 10 s at 64 connections, same Mac: throughput median +0.9 % (noise 3.6 %; rounds +7.9, −1.7, +0.9, +0.9, +14.9, −1.3 %), p99 −0.7 % (noise 7.0 %): PASS, `bench/results/2026-12-13-gwbench-1797160933.jsonl`. The host was louder than in part 1 (noise 3.6 % against 1.4 %), so the result is "within noise, no regression", not a measured gain.

End of the production-readiness work, part 2 (2026-12-13): `ployrix-gateway:p2b-base` (the same base build) against `ployrix-gateway:p2b-head` (a development build of 2026-12-13 with item 0 plus G-PROT-01, -05, -06, -02, -04, -03, -07, all off in the bench document, so the request path pays only the `None` checks), 6 rounds of 10 s at 64 connections, same Mac: throughput median +8.0 % (noise 9.4 %; rounds +16.1, +52.1, −1.7, +9.6, +2.3, +6.5 %), p99 −5.3 % (noise 11.2 %): PASS, `bench/results/2026-12-13-gwbench-1797163427.jsonl`. Round 2 of the base image was disturbed (85k req/s against about 114k in the others), which inflates the noise; leaving it out the median is still positive, so the result is "no regression", not a measured gain. Linux arm64 binary: 9,332,432 bytes (base build) → 9,529,232 (+196,800).

Before a change is accepted, run on the same host and from clean commits:

```bash
scripts/build-image.sh base    # the last accepted build (or keep that image)
scripts/build-image.sh dev     # the candidate
scripts/bench-gate.sh ployrix-gateway:base ployrix-gateway:dev
```

## Release candidate vs optimization pass 3, NGINX, Traefik and Caddy (2026-12-16)
Host: Apple M3 Pro, OrbStack Linux VM (arm64), one Docker host for proxies, backends and load generator. The host was **not quiet**: other work (browser, video encoding, macOS services) kept the load average between 6 and 13 for the whole run, so these are development-host numbers, not published results (see *Publishing results*). Every proxy got 2 CPUs; the load generator 4. Images: `ployrix-gateway:pass3` (the verified build after the third pass of the secure performance optimization), `ployrix-gateway:rc` (this release candidate, default features, binary 11.8 MB), NGINX `stable-alpine`, Traefik and Caddy at the pins in `scripts/bench-matrix.sh`. Three rounds per profile, proxy order rotated between rounds; failed requests are not counted as throughput. Raw lines and the exact configurations: `bench/results/2026-12-16-gwmat-final*` (`.jsonl` and `.run/`).

Successful requests per second, median of 3 rotated rounds (errors in brackets when not zero):

| Profile (64 connections) | Pass 3 | RC | NGINX | Traefik | Caddy |
|---|---:|---:|---:|---:|---:|
| minimal | 148.7 k | 145.2 k | 145.2 k | 66.7 k | 32.4 k |
| short-lived (new connection per request) | 75.5 k | 75.0 k | 74.2 k | 21.4 k | 11.1 k |
| 4 KiB body | 129.1 k | 131.1 k | 119.9 k | 55.5 k | 26.5 k |
| 256 KiB body | 21.1 k | 21.1 k | 16.1 k | 20.2 k | 15.8 k |
| streaming | 113.1 k | 112.6 k | 94.6 k | 40.8 k | 15.2 k |
| production (headers, compression, access log) | 148.4 k | 151.4 k | 163.6 k | 31.8 k | 33.8 k |
| security (headers, limits) | 133.7 k | 134.4 k | 134.2 k | 45.0 k | — |
| cache hit | 233.5 k | 211.4 k | 190.3 k | — | — |
| TLS 1.3, HTTP/1.1 | 136.0 k | 136.2 k | 132.7 k | 61.1 k | 33.9 k |
| TLS 1.3, HTTP/2 | 106.2 k | 107.8 k | 91.3 k | 35.8 k | 26.4 k |
| TLS, new connection per request | 8.4 k | 8.4 k | 2.5 k | 3.5 k | 5.5 k |
| WebSocket echo | 205.8 k | 207.2 k | 230.5 k | 260.6 k | 179.3 k |
| reload every second under load | 148.1 k | 145.8 k | 146.4 k (391 err) | 65.2 k | 33.0 k (430 err) |

Concurrency sweep, minimal profile: successful req/s, p99 and total anonymous memory under load:

| Connections | Pass 3 | RC | NGINX | Traefik | Caddy |
|---|---|---|---|---|---|
| 1 | 14.0 k, 0.1 ms, 2 MiB | 13.9 k, 0.1 ms, 1 MiB | 15.6 k, 0.1 ms, 9 MiB | 26.5 k, 0.1 ms, 20 MiB | 19.9 k, 0.1 ms, 14 MiB |
| 16 | 122.6 k, 0.3 ms, 4 MiB | 121.1 k, 0.3 ms, 4 MiB | 112.8 k, 0.3 ms, 9 MiB | 63.0 k, 3.4 ms, 36 MiB | 45.8 k, 1.4 ms, 17 MiB |
| 64 | 148.7 k, 1.0 ms, 7 MiB | 145.2 k, 1.0 ms, 8 MiB | 145.2 k, 1.0 ms, 9 MiB | 66.7 k, 10.4 ms, 44 MiB | 32.4 k, 14.2 ms, 22 MiB |
| 256 | 182.0 k, 3.1 ms, 20 MiB | 180.1 k, 3.1 ms, 20 MiB | 191.2 k, 2.8 ms, 11 MiB | 36.3 k, 71.5 ms, 112 MiB | 6.9 k, 121.9 ms, 50 MiB |
| 1024 | 139.4 k, 45.8 ms, 62 MiB | 136.5 k, 46.0 ms, 62 MiB | 151.3 k, 10.8 ms, 16 MiB | 20.2 k, 197.5 ms, 311 MiB | 3.2 k, 560.1 ms, 146 MiB |
| 4096 | 123.8 k, 225.9 ms, 208 MiB | 121.3 k, 227.8 ms, 213 MiB | 59.3 k, 347.4 ms, 37 MiB | 18.4 k, 989.2 ms, 985 MiB | 2.7 k, 2449.4 ms, 556 MiB |

Same offered load (64 connections, open loop): CPU microseconds per request and p99:

| Target req/s | Pass 3 | RC | NGINX | Traefik | Caddy |
|---|---|---|---|---|---|
| 1,000 | 70.0 µs, 3.9 ms | 69.5 µs, 4.4 ms | 61.3 µs, 3.2 ms | 198.7 µs, 7.2 ms | 205.1 µs, 13.0 ms |
| 10,000 | 44.6 µs, 2.7 ms | 45.1 µs, 2.9 ms | 41.4 µs, 2.8 ms | 114.0 µs, 5.6 ms | 66.3 µs, 6.0 ms |
| 50,000 | 12.5 µs, 1.2 ms | 12.6 µs, 1.2 ms | 11.4 µs, 1.1 ms | 37.3 µs, 5.5 ms | 52.8 µs, 16.4 ms (reached 30 k) |
| 100,000 | 9.6 µs, 1.1 ms | 10.2 µs, 1.2 ms | 9.4 µs, 1.1 ms | 32.8 µs, 19.3 ms (reached 60 k) | 54.6 µs, 13.4 ms (reached 30 k) |

Notes on these tables:
- **RC against pass 3**: within ±3 % in every profile and inside the round-to-round spread; no regression. Cache hits: the 3-round run gave RC 211 k (rounds 206–234 k) against pass 3 233 k; a 5-round A/B of the two alone gave RC 145 k against pass 3 140 k (`final3-cache-ab`), so the difference is host noise. The cache key now includes the Host the upstream is told (a security fix); for an ordinary request that adds one header comparison.
- **"—"**: Traefik and Caddy have no built-in response cache, and the harness has no Caddy configuration for the security profile; those cells were not measured.
- **Reload under load**: NGINX (391) and Caddy (430) failed requests while their configuration was reloaded every second; the gateway and Traefik had none.
- **1 connection**: rounds are bimodal on this host (13 k and 39 k for the same build), so the single-connection row is not conclusive; it was rerun with 5 rounds (`final2-minimal-1`).
- **Where NGINX is ahead**: memory at high concurrency (4,096 connections: 37 MiB against 213 MiB; at 64 connections the gateway uses less, 8 against 9 MiB), tail latency at 1,024 connections (p99 10.8 ms against 46 ms), throughput at 256–1,024 connections (5–10 %), the production profile (164 k against 151 k), WebSocket echo (230 k against 207 k; Traefik 261 k), and CPU per request at the same load (4–10 % less). At 4,096 connections the gateway serves twice NGINX's rate.
- **Memory per connection**: about 50 KiB of anonymous memory per busy client connection and its upstream connection. Measured contributions: the request future is 6.6 KiB and the connection task 2.2 KiB (`size_of` of the futures); hyper keeps an 8 KiB read buffer and a write buffer on each of the two connections. No single large allocation; reducing it means changing hyper's buffer strategy (a dependency fork, not done).

### Management overhead (2026-12-16)
`scripts/mgmt-overhead.sh --bin-dir dist/rc-arm64 --rounds 3 --secs 15`: the gateway alone in its container (2 CPUs) under the same HTTP/1.1 load (64 keep-alive connections); the panel in another container, so the gateway's cgroup measures the data plane only. Modes rotate between rounds. Raw: `bench/results/2026-12-16-gwmgmt-1797421591.jsonl` (A–H) and `-1797423324.jsonl` (A and I: mode I's three rounds in the first run failed in the harness, whose node setup raced the node's start; rerun against A, failures recorded in the raw file).

| Mode | ok req/s | vs A | p99 | CPU µs/req | errors |
|---|---:|---:|---:|---:|---:|
| A minimal gateway (file, no admin API) | 89.2 k | — | 1.97 ms | 14.8 | 0 |
| B panel attached, idle | 88.9 k | −0.2 % | 1.92 ms | 14.8 | 0 |
| C web admin screens polled every 500 ms | 87.4 k | −2.0 % | 1.97 ms | 14.9 | 0 |
| D terminal center polling | 87.5 k | −1.9 % | 1.87 ms | 15.1 | 0 |
| E a version applied every 2 s | 92.3 k | +3.6 % | 1.87 ms | 14.7 | 0 |
| F remote node (mutual TLS), version pushed every 5 s | 91.6 k | +2.8 % | 1.85 ms | 14.8 | 0 |
| G route without retry or mirror | 87.1 k | −2.3 % | 1.89 ms | 14.8 | 0 |
| H same route, retry (2 attempts) and 10 % mirror | 88.4 k | −0.8 % | 1.89 ms | 16.1 | 0 |
| I remote node, idle (second run: A 90.9 k) | 88.8 k | −2.3 % | 1.81 ms | 15.3 | 0 |

Every difference in throughput is inside the host's noise (±4 %). Management (panel, terminal, applies, node pushes) adds no measurable data-plane cost; retry and mirroring cost nothing when off (G) and about 8 % CPU per request with a 10 % mirror (H: the mirrored copies are real requests to a second upstream).

### Integrated soak, 120 minutes (2026-12-16)
`scripts/soak-integrated.sh --minutes 120 --bin-dir dist/rc-arm64` (method in the script's header): the release candidate (gateway and panel in one 2-CPU container, a remote node over mutual TLS, two backends) under four loads at once for 50 s of every minute, with a version applied through the panel every 30 s (212 reloads, each pushed to the node), management reads every minute, a cache purge every 5 minutes, the access log moved every 15 minutes and backend b2 restarted every 10 minutes (minute 7, 17, 27…). Raw: `bench/results/2026-12-16-gwisoak-1797424785.jsonl`.

| Load (per minute) | Requests in 120 min | Errors | Timeouts | p99 median / worst minute | p99.9 worst minute |
|---|---:|---:|---:|---:|---:|
| HTTP/1.1, 32 connections, 4,000 req/s | 23,994,479 | 16 | 0 | 1.08 / 1.55 ms | 12.0 ms |
| HTTPS + HTTP/2, 16 connections, 2,000 req/s | 11,997,216 | 0 | 0 | 1.05 / 1.63 ms | 11.4 ms |
| WebSocket echo, 8 connections | 682,177,198 messages | 48 | 0 | 0.37 / 0.46 ms | 1.0 ms |
| Response cache hits, 8 connections, 2,000 req/s | 11,997,683 | 0 | 0 | 0.59 / 0.95 ms | 7.4 ms |

- Every error fell in a minute where b2 was restarted: 4 WebSocket connections to b2 cut per restart (12 restarts, 48), and 16 HTTP/1.1 requests in flight to b2 in 3 of those minutes (17, 77, 117). No error in any other minute.
- Management: all 120 rounds of reads answered; n1 ran the panel's version in all 120 samples; no failed apply. The cache purges did not run: the script passed the panel's `--url` after `cache purge`, where the command line reads `--url` as a page, so each purge was refused as a usage error. Fixed in the script (connection flags first) and in the error, which now says so; checked in the 6-minute run below.
- Memory: gateway RSS 19.5 MiB at minute 1, 19.9 MiB at minute 20, 22.2 MiB at minute 60, 25.6 MiB at minute 120 (at most 26.5 MiB). The slow rise follows the backend connections below.
- Access log: 48,005,018 lines in 9 files (8 moves and the open one), matching the requests sent: none lost across the moves.
- Shutdown: SIGTERM after the run, every connection closed inside the grace period, no panic and no `ERROR` line in the gateway's log.
- Two problems found by the run:
  - The gateway's own log repeated every access log line (target `access`, level info), 18 GB in two hours next to the access log file. With `--access-log-file` these lines are now off unless `RUST_LOG` turns them on (`an_access_log_file_keeps_requests_out_of_the_process_log_unless_rust_log_asks`).
  - Open files grew from 135 (minute 1) to 348 (minute 120) during the load, and from 68 to 280 measured just after each load stopped. The client connections were constant (56); the growth was in established connections to the backends. See the follow-up run below.

Follow-up, 25 minutes (`bench/results/2026-12-16-gwisoak-1797432252.jsonl`), same script with the established sockets to the backends sampled and a 150 s wait after the load (longer than an idle upstream connection is kept, 90 s, plus one pool sweep, 30 s):
- Backend sockets during the load: 57 at minute 1, 116 at minute 6, 159 at minute 15, 175 at minute 25; each b2 restart drops b2's share (minute 7: 116 → 92).
- 150 s after the load: 0 backend sockets and 13 open files (15 at start). Nothing leaks: the growth is the HTTP/1.1 pool keeping connections that are still used at least every 90 s.
- Why the pool grows past the 56 client connections: a checkout looks in its worker's shard and only tries the others without waiting, so a busy moment opens a new connection while idle ones sit in another shard; given back, it stays as long as bursts keep reaching it. The pool is bounded (512 idle connections per target) and the growth slows over time (120-minute run, open files just after the load: +68 in the first 10 minutes, +11 in the last 20). Tighter reuse would change the hot path and needs its own benchmark; it is not changed in this release.
- Errors: only in b2-restart minutes (minute 7: 5 HTTP/2, 4 WebSocket; minute 17: 4 WebSocket). Access log 10,018,417 lines. The per-request lines are no longer in the process log (fixed binary).

Check, 6 minutes (`bench/results/2026-12-16-gwisoak-1797433775.jsonl`), with the script's connection flags fixed: the purge at minute 5 succeeded and no management call failed; 150 s after the load, 0 backend sockets and 13 open files; clean SIGTERM drain.

## 0.1.0-beta.1 vs NGINX, Traefik and Caddy on a Linux VPS (2026-12-18)
Host: a rented Linux VPS (x86-64, 4 vCPU), one Docker host. Each proxy is pinned to one core, the backend to another, the load generator to the remaining two (`scripts/bench-matrix.sh`). The host is shared hardware and runs a few small services: round-to-round spread is about ±6 % in requests per second, and differences inside it are reported as equal. This is a one-core comparison on one host, with the competitors at the pins and settings in the script; it is not a claim about other hardware or tuned setups. Five rounds per scenario, proxy order rotated, medians shown; failed requests are not counted as throughput. Raw lines: `bench/results/2026-12-18-vps-release/`.

Successful requests per second / CPU per request (µs; in brackets the part in the program itself, the rest is the kernel's) / peak memory (MiB) / p99 (ms):

| Scenario | Gateway | NGINX | Traefik | Caddy |
|---|---|---|---|---|
| minimal, 64 connections | 28,190 / 35.5 (7.1) / 2.0 / 3.0 | 20,534 / 48.7 (8.6) / 9.3 / 5.6 | 11,305 / 88.8 (44.0) / 33.7 / 13.9 | 7,542 / 131.4 (76.7) / 23.0 / 28.8 |
| minimal, 512 | 21,808 / 46.2 (12.2) / 7.1 / 30.4 | 22,036 / 44.6 (9.3) / 12.6 / 30.6 | 8,450 / 120.4 (60.2) / 115.3 / 90.4 | 4,736 / 213.5 (117.0) / 80.6 / 210.7 |
| minimal, 1024 | 18,172 / 55.1 (12.4) / 13.1 / 69.0 | 16,755 / 59.7 (11.3) / 16.1 / 73.9 | 8,478 / 123.9 (67.7) / 238.3 / 199.9 | 4,299 / 262.2 (130.3) / 144.8 / 852.0 |
| minimal, 2048 | 21,208 / 48.8 (13.3) / 24.6 / 125.3 | 21,491 / 48.4 (11.2) / 22.4 / 112.9 | 5,204 / 206.1 (110.8) / 517.0 / 620.0 | 3,476 / 407.8 (140.7) / 269.9 / 930.3 (6,860 errors) |
| minimal, 4096 | 20,327 / 53.8 (14.2) / 46.3 / 248.2 | 20,887 / 51.0 (11.3) / 38.2 / 300.3 | 3,411 / 335.3 (154.7) / 1,062.7 / 2,144.3 (3,582 errors) | 3,227 / 444.2 (158.2) / 520.8 / 2,009.1 (19,004 errors) |
| prod (log, headers, timeouts, two backends), 64 | 23,624 / 41.3 (8.8) / 2.6 / 4.9 | 19,937 / 50.0 (9.3) / 9.3 / 5.6 | 6,299 / 158.5 (101.1) / 34.1 / 23.4 | 6,870 / 146.0 (91.6) / 22.6 / 29.7 |
| prod, 1024 | 16,334 / 60.6 (14.3) / 13.7 / 79.6 | 15,955 / 62.3 (12.7) / 15.5 / 77.0 | 5,648 / 186.1 (119.7) / 203.9 / 249.0 | 4,069 / 252.2 (146.5) / 145.2 / 448.8 |
| slow backend, 1024 | 18,849 / 50.1 (12.2) / 14.0 / 63.3 | 19,060 / 49.5 (10.6) / 19.9 / 60.1 | 6,579 / 160.5 (84.9) / 301.1 / 229.8 | 4,283 / 238.9 (128.5) / 152.0 / 372.2 |

The gateway and NGINX had no failed request in any round. What the numbers say, and what they do not:
- Against NGINX: ahead at 64 connections (about a third more requests, less CPU, a fifth of the memory); from 512 connections up, throughput is equal within the spread, and so is the CPU per request (between 8 % less and 6 % more; 9–32 % more of it in the program, less in the kernel), and the gateway uses less memory up to 1024 connections and more at 2048 (+10 %) and 4096 (+21 %).
- Against Traefik and Caddy: two to six times the throughput at a fraction of the CPU and memory; neither stayed error-free at 4096 connections on this host.
- What the settings of that day did, found later (2026-12-25; the script gives everybody the same now, and the rows are to be measured again): NGINX ran two workers on its one core, where its documentation advises one, which may explain part of the distance at 64 connections. Traefik and Caddy kept their default number of idle connections to the application (200 and 32), so with more connections than that they were measured opening new ones. In the `prod` rows the gateway's log did not fit its 64 MiB folder, NGINX's was not buffered.
- `GATEWAY_HTTP1_FLAT=0` (the general chain for every request) costs 1–2 µs of user CPU per request and about a third more memory per busy connection; `GATEWAY_HTTP1_FAST=0` (hyper for HTTP/1) costs more (previous build: 18.6 vs 14.8 µs and 47.6 vs 17.9 MiB at 1024).

Soak of the same build (2048 connections, 3,000 requests per second, configuration reload every 20 s, 120 minutes, development VM): no failed request, memory 9.0 → 10.2 MiB (highest 11.4), p99 median 2.0 ms (`bench/results/2026-12-18-gwsoak-1797576969.jsonl`).

## Many routes: 0.1.0-beta.2 vs 0.1.0-beta.1 (2026-12-22)
Host: the development Mac's Linux VM (arm64), shared with other work (load average 5 to 6). Gateway limited to 2 CPUs, 64 connections, access log off, two alternating runs per version with two measurements each; medians. `scripts/bench-scale.py`.

| Document | req/s beta.1 | req/s beta.2 | idle memory beta.1 | idle memory beta.2 |
|---|---|---|---|---|
| 1 route | 159,127 | 155,707 | 2.4 MiB | 2.9 MiB |
| 10,000 hosts, an upstream each | 156,943 | 167,837 | 89.7 MiB | 77.0 MiB |
| 10,000 hosts, one upstream | 153,461 | 170,496 | 67.1 MiB | 52.0 MiB |
| one host, 1,000 paths | 140,931 | 169,478 | 11.1 MiB | 8.6 MiB |
| one host, 5,000 paths | 87,588 | 168,604 | 39.0 MiB | 32.3 MiB |

- The request goes to the last route of the list (hosts) or to `/`, behind all others (paths): the worst case of going through them one by one, which beta.1 does and beta.2 does not.
- Only the two rows with many paths on one host differ by more than this host's noise in speed. Memory does not depend on the load.
- One route, seven interleaved rounds (`scripts/bench-gate.sh`): median -2.3 % requests per second at 5.1 % noise, p99 +0.2 % at 18.3 %: no difference that can be told from noise (`bench/results/2026-12-22-gwbench-1797945286.jsonl`).

## HTTPS against beta.1 (2026-12-22)
Same host and limits as above (load average 4 to 9), 64 connections, five rounds of 6 s with the order of the versions rotating; medians. `scripts/bench-matrix.sh --profile tls-h1|tls-h2|tls-short`; the last row with `LOADGEN_TLS_PROVIDER=aws-lc-pq`. No request failed.

| Load | beta.1 | beta.2 | CPU per request beta.1 | beta.2 |
|---|---:|---:|---:|---:|
| HTTPS, HTTP/1.1, connections kept | 133,757/s | 139,959/s | 8.3 us | 8.0 us |
| HTTPS, HTTP/2, connections kept | 83,498/s | 96,010/s | 14.7 us | 12.2 us |
| New connection per request, client without post-quantum groups | 7,396/s (X25519) | 4,591/s (P-384) | 197 us | 382 us |
| New connection per request, X25519MLKEM768 | 7,568/s | 6,915/s | 190 us | 220 us |

- Third row: a real slowdown, in every round. Since rustls 0.23.49 the server takes P-384 before X25519 for clients that do not offer a post-quantum group; it is the stronger one and dearer to compute, and this client pays a retry for it. Kept on purpose (ADR-G0004). Kept connections do not pay it, and current browsers are in the fourth row.
- The other rows: the rounds of the two versions overlap or differ by less than this host's noise.
- Raw: `bench/results/2026-12-22-gwmat-tls-*`.

## Soak of the access settings, 120 minutes, twice (2026-12-22)
`scripts/soak-access.py` (method in the script's header): one gateway limited to 2 CPUs with 2,000 routes, five HTTPS loads at once for 50 s of every minute, another document applied every 20 s that revokes a client certificate or gives it back, and backend b2 restarted every 10 minutes (minute 7, 17, 27...). Same host as above, shared with other work. The first run found a fault; the second is the fixed build.

| Load | Requests, run 1 / run 2 | Errors | p99 median, run 1 / run 2 | p99 worst minute |
|---|---:|---:|---:|---:|
| Client certificates, connections kept, 1,000 req/s | 5,996,577 / 5,996,276 | 0 / 0 | 1.15 / 1.66 ms | 25.0 / 32.8 ms |
| Client certificates, new connection each, 100 req/s | 599,003 / 599,038 | 0 / 0 | 2.09 / 3.05 ms | 35.7 / 41.9 ms |
| Forward auth, HTTP/2, 1,000 req/s | 5,996,131 / 5,995,374 | 0 / 0 | 1.69 / 2.61 ms | 32.5 / 41.9 ms |
| Sticky sessions, CORS, IP deny list, query condition, 2,000 req/s | 11,991,544 / 11,991,460 | 12 / 5 | 1.15 / 1.77 ms | 22.8 / 23.8 ms |
| Last of 2,000 paths, HTTP/2, 2,000 req/s | 11,989,020 / 11,988,523 | 0 / 0 | 1.20 / 1.65 ms | 14.7 / 17.6 ms |

- No timeout in either run. Every error fell in a minute in which b2 was restarted (run 1: 87, 107, 117; run 2: 7).
- Fault found by run 1: in 36 of its 120 minutes a certificate just revoked was still let in at the check after the reload. Reproduced under the same load without the soak: the reload had been skipped because the document read as cut off, exactly at the length of the document before it. The file was whole a moment later. It is mounted from a macOS folder, where a replaced file can show the old length briefly; without load, 237 reloads had none of this. Run 1 did not keep the gateway's warnings, so for its 36 minutes this cause is inferred.
- The gateway now reads such a file again for up to 1.5 s, and reports a reload that still fails in `/status` and the metrics. Run 2: 240 reloads, 6 needed a second reading, none skipped, no wrong answer in 120 minutes.
- Memory (RSS, minute 1 / minute 120 / highest): 27.9 / 28.4 / 35.9 MiB in run 1, 28.4 / 27.7 / 29.9 MiB in run 2. Open files 140 to 145 and 156 to 147; 19 after the load in both.
- Shutdown on SIGTERM within a second, status 0, no panic and no `ERROR` line in both.
- p99 was higher in run 2. The host's other load was not controlled, so the two runs do not show whether the fix has a part in it; it only runs on a reload.
- Raw: `bench/results/2026-12-22-gwasoak-1797955764.jsonl` (run 1), `bench/results/2026-12-22-gwasoak-1797966598.jsonl` (run 2).

## 0.1.0-beta.2 in work vs NGINX, Traefik and Caddy (2026-12-23)
Replaced by the section of 2026-12-26 below: since then every server gets as many workers as CPUs and the same room for idle connections, and the gateway itself has changed.

Host: an Apple Silicon Mac with a Docker VM (12 CPUs) that did other work as well (load average 4 to 11). `scripts/bench-matrix.sh`, three rounds of 5 s with the order of the proxies rotating, 64 connections unless the row says otherwise; each proxy has the script's CPU limit and settings. NGINX 1.30.8, Traefik v3.5, Caddy 2.11.9. Medians. No request failed.

Requests per second / CPU per request (us):

| Load | Gateway | NGINX | Traefik | Caddy |
|---|---:|---:|---:|---:|
| Small answer | 144,864 / 7.8 | 129,533 / 9.8 | 56,005 / 36.8 | 31,241 / 48.8 |
| Small answer, 512 connections | 175,190 / 9.8 | 92,433 / 19.6 | 36,997 / 61.7 | 4,476 / 201.3 |
| New connection per request | 57,779 / 19.4 | 66,074 / 18.0 | 29,817 / 63.9 | 16,961 / 62.7 |
| 4 KiB answer | 121,896 / 9.0 | 67,555 / 18.1 | 49,087 / 42.1 | 30,080 / 54.6 |
| 256 KiB answer | 22,757 / 64.6 | 15,440 / 112.6 | 18,991 / 108.0 | 15,683 / 103.8 |
| Streamed answer, 8 chunks of 1 KiB | 107,951 / 10.5 | 90,757 / 14.4 | 40,209 / 53.5 | 17,725 / 80.5 |
| Access log, headers, two backends (`prod`) | 170,220 / 10.8 | 148,005 / 11.0 | 28,547 / 69.8 | 26,982 / 65.1 |
| Rate limit, headers, body limit (`security`) | 130,597 / 8.3 | 81,093 / 13.6 | 34,553 / 53.7 | no rate limiter built in |
| Answer from the cache | 249,619 / 5.0 | 218,383 / 7.9 | no cache built in | no cache built in |
| HTTPS, HTTP/1.1 | 114,666 / 10.5 | 125,606 / 9.7 | 40,217 / 48.9 | 28,791 / 61.9 |
| HTTPS, HTTP/2 | 76,302 / 16.5 | 77,743 / 17.4 | 23,749 / 85.5 | 21,779 / 72.0 |
| HTTPS, new connection per request | 4,661 / 392 | 2,121 / 821 | 2,517 / 774 | 4,676 / 359 |
| WebSocket messages | 210,160 / 4.8 | 212,645 / 4.5 | 205,214 / 10.3 | 155,804 / 6.7 |

Highest memory over all rows: gateway 2.5 to 10.6 MiB, NGINX 8.9 to 13.2, Traefik 24 to 179, Caddy 18 to 86.

What the numbers say, and what they do not:
- Ahead of NGINX in every round: small answers, 256 KiB answers, streamed answers, `prod`, new HTTPS connections. A streamed answer cost 25 us on this host before chunks were sent together (`bench/PERFORMANCE_PROGRESS.md`, exp-38).
- Ahead in the median, but with single rounds that overlap: 512 connections (NGINX 72,000 to 184,000), 4 KiB, `security` (gateway 93,000 to 148,000, NGINX 34,000 to 122,000) and the cache. Take the direction from these, not the size.
- Level with NGINX: kept HTTPS connections and WebSocket. The differences are smaller than the spread.
- Behind NGINX: a new plain connection for each request, 13 % fewer requests and 8 % more CPU.
- New HTTPS connections depend on what the client offers; this one has no post-quantum groups, and each proxy chooses its own curve. Level with Caddy there.
- Against Traefik and Caddy the gateway needs a fraction of the CPU everywhere but in the 256 KiB, HTTPS handshake and WebSocket rows, where they come closer.
- It is one shared machine. The comparison on a Linux server above is the steadier one, and it is of beta.1.

`security` and the cache were measured with a build of a few hours later; nothing on the path of these requests changed in between. Raw: `bench/results/2026-12-23-gwmat-*` with the numbers 1798013377 to 1798015259, `-security-64c-1798016616` and `-cache-hit-64c-1798016525`.

## 0.1.0-beta.2 vs NGINX, Traefik and Caddy (2026-12-26)
Host: an Apple Silicon Mac with a Docker VM (12 CPUs) that did other work as well (load average 4 to 10). `scripts/bench-pairs.py`: all servers run at once and idle; each round loads one after the other for 2 s, after 1 s of warm-up, in a new random order; five rounds. Each server has two CPUs, as many workers as CPUs, and room for 512 idle connections to the application. 64 connections, unless the row says otherwise. The load generator has seven CPUs. NGINX 1.30.8, Traefik 3.5.6, Caddy 2.11.9. Medians. No request failed.

NGINX ran twice: once with what the work needs, once with what its manual has for such loads (`open_file_cache`, a listening socket per worker, larger buffers). Each row shows the one that served more. Its image is `nginx:stable-alpine`, whose program is compiled for size; the Debian build was not measured and may be faster.

Requests per second / CPU per request (µs); `-` where the server cannot do it or was not measured:

| Load | Gateway | NGINX | Traefik | Caddy |
|---|---:|---:|---:|---:|
| Small answer | 138,810 / 7.8 | 134,594 / 9.6 | 64,184 / 24.3 | 47,358 / 37.5 |
| New connection per request | 62,154 / 17.3 | 63,814 / 19.8 | 33,747 / 46.4 | 28,349 / 57.3 |
| 4 KiB answer | 107,721 / 10.2 | 115,593 / 11.5 | 58,364 / 29.5 | 39,875 / 42.4 |
| 256 KiB answer | 19,911 / 65.2 | 20,439 / 83.4 | 18,391 / 94.0 | 17,392 / 97.3 |
| Streamed answer, 8 chunks of 1 KiB | 92,005 / 13.2 | 93,596 / 14.6 | 40,441 / 41.6 | 31,670 / 53.0 |
| WebSocket messages | 210,567 / 4.8 | 219,753 / 4.6 | 160,890 / 6.4 | 160,776 / 6.4 |
| HTTPS, HTTP/1.1 | 120,128 / 9.5 | 107,897 / 13.5 | 59,968 / 26.2 | 46,669 / 38.8 |
| HTTPS, HTTP/2 | 97,880 / 12.2 | 77,707 / 18.1 | 37,433 / 42.5 | 29,399 / 58.8 |
| HTTPS, HTTP/2, 256 KiB answer | 10,447 / 154.5 | 9,746 / 203.3 | 8,040 / 245.1 | 7,481 / 257.8 |
| HTTPS, new connection per request | 7,542 / 212.9 | 2,359 / 747.5 | 3,665 / 495.4 | 4,884 / 377.0 |
| Small answer, 512 connections | 149,713 / 12.0 | 153,315 / 11.8 | 59,772 / 31.5 | 41,060 / 45.7 |
| HTTPS, HTTP/2, 512 connections | 103,286 / 18.2 | 70,995 / 25.3 | 32,640 / 57.2 | 23,954 / 75.7 |
| One CPU: small answer | 107,780 / 7.6 | 131,200 / 7.6 | 38,583 / 25.9 | 25,344 / 39.4 |
| One CPU: new connection per request | 73,635 / 12.8 | 60,528 / 15.1 | 21,129 / 45.1 | 17,590 / 55.0 |
| One CPU, 256 connections: small answer | 100,832 / 9.8 | 97,979 / 9.3 | 32,016 / 31.0 | 21,314 / 46.4 |
| One CPU, 256 connections: new connection per request | 68,654 / 14.4 | 63,578 / 15.3 | 18,190 / 52.8 | 15,417 / 61.6 |
| File of 1 KB | 221,567 / 6.0 | 223,331 / 5.8 | - | 69,993 / 23.0 |
| File of 30 KB | 174,603 / 8.9 | 164,723 / 9.1 | - | 42,496 / 38.6 |
| File of 300 KB | 20,986 / 25.5 | 21,229 / 26.5 | - | 13,683 / 135.9 |
| File of 3 MB | 7,050 / 113.4 | 6,991 / 117.7 | - | 1,635 / 978.1 |
| File of 1 KB, HTTPS, HTTP/2 | 151,786 / 8.8 | 86,252 / 20.3 | - | 30,033 / 56.4 |
| File of 60 KB, compressed (gzip) | 170,280 / 9.5 | 10,959 / 173.5 | - | 6,775 / 270.8 |
| Answer from the cache | 249,195 / 5.8 | 246,412 / 6.2 | - | - |
| 5 KB of JSON, compressed for a browser | 88,468 / 19.3 | 51,903 / 33.4 | 40,757 / 46.4 | 35,990 / 52.7 |
| Page of 60 KB, compressed for a browser | 28,806 / 64.4 | 15,870 / 123.6 | 11,607 / 155.3 | 12,847 / 146.8 |
| 5 KB of JSON, client takes gzip alone | 53,646 / 32.1 | 52,340 / 33.1 | 41,110 / 45.6 | 33,200 / 58.0 |
| Page of 60 KB, client takes gzip alone | 12,043 / 156.5 | 15,766 / 122.9 | 11,409 / 153.9 | 10,771 / 163.2 |
| PHP page | 95,632 / 16.9 | 96,670 / 15.9 | - | - |
| PHP page from the cache | 190,667 / 8.0 | 167,330 / 8.9 | - | - |
| HTTP/2 to the application, small answer | 102,341 / 11.3 | 130,518 / 9.0 | 61,257 / 24.1 | 43,863 / 36.6 |
| HTTP/2 to the application, 256 KiB answer | 14,751 / 114.0 | 18,498 / 89.2 | 6,882 / 183.7 | 8,178 / 156.9 |
| Small answer, each request in a log file | 142,533 / 8.3 | 140,209 / 9.3 | 44,090 / 43.1 | 44,010 / 41.4 |
| HTTPS, HTTP/2, each request in a log file | 106,432 / 11.9 | 77,394 / 18.5 | 25,719 / 67.3 | 22,734 / 74.4 |

Highest memory over these rows, read right after each load and not while it ran: gateway 4 to 38 MiB, NGINX 6 to 12, Traefik 25 to 167, Caddy 19 to 98.

What the numbers say, and what they do not:
- **Plain HTTP, against NGINX:** level in requests per second (at most 7 % apart, and single rounds overlap), with 9 to 22 % less CPU per request. With 512 connections NGINX served 2 % more, in every round. With one CPU and 64 connections NGINX served 22 % more small answers at the same CPU per request: the gateway left an eighth of its CPU unused there, though single rounds reached NGINX's number. With 256 connections they are level again. With a new connection for each request the gateway is ahead on one CPU, by 22 and 8 %.
- **HTTPS, against NGINX:** ahead in every round: 11 % over HTTP/1.1, 26 % over HTTP/2, 45 % with 512 connections, 7 % with 256 KiB answers. New connections: three times as many. With all four servers each of them used the hybrid post-quantum key exchange that current browsers offer (X25519MLKEM768) and resumed no session. How large the distance is depends on the OpenSSL in NGINX's image.
- **Files:** level with NGINX over HTTP at every size; 1.8 times as many small ones over HTTPS with HTTP/2. A compressed file is not equal work: the gateway keeps the compressed form of a file that is asked for often, NGINX compresses it each time unless someone puts a `.gz` beside it (`gzip_static`, not set here). The row says what a site gets without preparation.
- **Compressed answers of an application:** browsers take Zstandard, which the gateway chooses and NGINX's image does not have: 1.7 to 1.8 times as many answers. They were asked with the header a browser sends over HTTPS, but over plain HTTP, where browsers ask for gzip alone. For a client that takes gzip alone the gateway is 2 % ahead with 5 KB of JSON, and NGINX with a page of 60 KB: 31 % more answers for a fifth less CPU.
- **PHP:** level with NGINX for a page that PHP makes (6 % more CPU), 14 % more pages from the cache. Every server had its own PHP-FPM with 128 processes, one for each connection that its two workers can want at once.
- **WebSocket:** NGINX passes on 4 % more messages.
- **Applications that speak HTTP/2:** NGINX is ahead, by 28 % for small answers and 25 % for large ones. Both give each request a connection of its own.
- **Traefik and Caddy:** fewer requests per second in every row. For small answers they serve a fifth to three fifths of what the gateway does and need two to six times the CPU. They come close for 256 KiB answers over plain HTTP (8 and 13 % fewer; 23 and 28 % over HTTPS) and for large pages with gzip alone (5 and 11 % fewer).
- **A log line for each request:** every server wrote its usual format (NGINX `combined`, buffered; the others JSON). The lines were counted and none was missing. In another run of the same hour the gateway served 3 % fewer requests with lines in its process log than without any, for 4 to 8 % more CPU.
- It is one shared machine and not the Linux host that "Publishing results" asks for. Take the direction from these numbers, not the exact size.

What a connection for each request costs with applications that speak HTTP/2: the build before, with one shared connection as in beta.1, served 117,548 small answers a second for 7.9 µs, this one 98,499 for 11.5 µs in the same rounds; with 256 KiB answers 12,524 for 110.4 µs and 13,348 for 113.9 µs. With 1,000 requests at once (two rounds) the memory was 25 and 29 MiB with the shared connection and is 93 and 207 MiB now. On the shared connection one visitor who left an answer unread could hold up everybody else.

Raw: `bench/results/2026-12-26-gwab-fin-*`, with the configuration of each server in the `.run` folder of the same name, and `2026-12-26-gwab-mem-h2app-*`. Two files there are not used: `fin-php-1798260491`, where NGINX's workers waited for PHP processes that the other worker kept idle, and `fin-logfile-1798261468`, which broke off. In `fin-logfile-1798261757` Caddy wrote no lines for HTTPS; `fin-logfile2` has that row.

## Noise and limits
- The direct baseline moved between 216 k and 311 k req/s across rounds, and the gateway between 67 k and 99 k: the VM, the load generator and the proxies share one machine. Compare medians, not single rounds; differences under about 30 % are not meaningful on this setup.
- The early runs above were HTTP only; TLS, HTTP/2, WebSocket, cache and reload are measured in the release-candidate section.
- Loopback-style bridge networking inside one VM; real NICs and kernels will differ. Public-host benchmarks come after development (Ployrix's rule for public tests).

## Reload under load
Not a throughput benchmark but recorded here: `invalid_configurations_never_interrupt_traffic` applies 30 valid and 30 invalid documents while 8 clients send requests continuously, and asserts zero failed requests.

## Publishing results
Every run of `scripts/bench.sh` or `scripts/bench-php.sh` writes, next to `bench/results/<date>-<run>.jsonl`, a folder `<date>-<run>.run/` with the exact configuration each server received (gateway JSON, Traefik YAML, nginx.conf, Caddyfile, PHP-FPM pools, test pages), the images resolved to digests, the Docker host (OS, kernel, architecture, CPUs, memory), the commit and the arguments. Runs recorded before 2026-12-10 have only the `.jsonl`; their configurations are the ones in the scripts at that commit.

Numbers are published only from a run that meets all of these, and with its `.jsonl` and `.run/` folder:
- A Linux host with nothing else running (not a laptop VM); the load generator on a separate machine or pinned to separate cores; CPU frequency scaling fixed.
- `scripts/bench.sh 64 30 5` (and the PHP script with the same rounds) from a clean commit: `environment.txt` must not say `dirty`.
- Medians across rounds with the spread (lowest and highest round); results within the noise band of the host are reported as equal.
- Every server's configuration as recorded, without per-server tuning beyond what the scripts set; any change to a competitor's configuration is a script change, reviewed and recorded like any other.
- Sections recorded on the development Mac (one OrbStack VM) say so and are not published results. The 2026-12-18 release section comes from a Linux VPS with pinned cores and five rotated rounds; it meets these rules except that the host is shared (spread about ±6 %) and frequency scaling is the provider's.

## Reproduce
```bash
cd gateway
scripts/build-image.sh dev
scripts/bench.sh 64 15 3                 # all targets
scripts/bench.sh 64 15 3 ployrix-gateway traefik
scripts/bench.sh 64 15 8 ployrix-gateway:old ployrix-gateway:dev   # A/B of two builds
scripts/profile.sh 64 15 ployrix-gateway   # perf profile (Linux host with perf)
scripts/bench-matrix.sh --profile prod ployrix-gateway nginx traefik caddy   # one kind of traffic; the list is in the script
# Many kinds of traffic, one server after the other in a new order each round:
scripts/bench-pairs.py --servers gw:dev,nginx,nginx-tuned,traefik,caddy \
  --scenarios minimal,short,4k,tls2,static,zippage --rounds 5
```

`nginx` is the image `nginx:stable-alpine`, whose program is compiled for size (`-Os`, musl). To compare with another build, such as the Debian one of `nginx:stable`, give its tag: `nginx:stable` and `nginx-tuned:stable` as servers of `bench-pairs.py`, `NGINX_IMAGE=nginx:stable` for `bench-matrix.sh`.
