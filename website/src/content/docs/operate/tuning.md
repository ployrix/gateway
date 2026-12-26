---
title: Performance tuning
description: "The documented switches that change speed, memory and resource limits, with defaults, allowed values and what goes wrong."
---

The defaults are meant to be safe and fast. This page lists the switches that change speed, memory use and resource limits, so you can tune them when you have a reason: a very busy gateway, a small machine, or slow backends. Change one setting at a time and measure on your own hardware. Benchmark methods are in [BENCHMARKS.md](https://github.com/ployrix/gateway/blob/main/docs/BENCHMARKS.md).

At the end you will know which setting limits what, and which values are safe. Words used here: [upstream](/start/concepts/#upstream-and-target), [middleware](/start/concepts/#middleware).

## A complete example

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "limits": {
    "max_connections": 20000,
    "idle_connection_timeout_ms": 75000,
    "client_write_timeout_ms": 60000,
    "memory_shedding": {}
  },
  "resolver": {"refresh_ms": 5000, "timeout_ms": 2000},
  "cache": {"memory_bytes": 268435456},
  "upstreams": [{
    "id": "app", "tenant": "me",
    "targets": [{"address": "127.0.0.1:8080"}],
    "limits": {"max_connections": 500},
    "timeouts": {"connect_ms": 5000, "response_header_ms": 30000}
  }],
  "routes": [{
    "id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
    "middlewares": {"compress": true, "cache": {"default_ttl_seconds": 60}},
    "action": {"type": "forward", "upstream": "app"}
  }]
}
```

What this does: at most 20,000 open connections in all. Idle clients are closed after 75 seconds, and clients that stop reading are dropped after 60 seconds. Memory shedding is on at its defaults. The backend gets at most 500 requests at once, and the cache has 256 MiB of memory. Check it with `ployrix-gateway --check-config`: `ok (1 listeners, 1 routes, 1 upstreams, 0 certificates)`.

## Open files

A proxied connection holds two file descriptors: the client's and, while a request is in flight, the upstream's. Plan for `2 × limits.max_connections + 256` open files (the 256 are for files, listeners and logs); with `max_connections` 20,000 that is 40,256. At start the gateway raises its soft limit on open files to the hard limit (the log says `limit on open files raised from=... to=...`). Keep that number under the process limit (`LimitNOFILE` in the unit, `ulimit -n`, or `--ulimit nofile` in Docker). Doctor warns about it (`RES-001`).

## Connection workers

| Variable | Default | Effect |
|---|---|---|
| `GATEWAY_CONNECTION_WORKERS` | one per core | How many single-threaded workers serve client connections. `0` serves them on the shared runtime. On Linux each worker has its own listening socket, so a new connection is served where it arrives. |
| `GATEWAY_HTTP1_FAST` | on | `0` or `false`: use hyper for HTTP/1.1 instead of the gateway's own loop. |
| `GATEWAY_HTTP1_FLAT` | on | `0` or `false`: every request takes the general request chain. |

The last two are ways back to the earlier engine if you suspect a problem. They never change what a configuration means. All three are read once at start (set them in the service's environment and restart).

## The log of requests

A line for each request takes some processor time. You notice it with many small answers and hardly with large ones. One thread formats and writes the lines; the threads that serve requests only hand them over, so no request waits for a disk or for whoever reads the log.

| You want | How |
|---|---|
| The requests in a file. An installed gateway has it: `/var/log/ployrix-gateway/access.log` | `--access-log-file <file>`. The process log then has no line per request. |
| The requests in the process log. So it is when you start the gateway by hand or in a container | Nothing to set. |
| Both | `--access-log-file <file>` and `RUST_LOG=info` in the environment. Each request is written twice. |
| Neither | `RUST_LOG=info,access=off` in the environment, and no `--access-log-file`. On an installed gateway also `GATEWAY_ACCESS_LOG_FILE=`, with nothing behind it. |

On a test machine that served nothing but very small answers, the lines cost 3 % of the requests per second and 4 to 8 % more processor time for each. The measurements in [BENCHMARKS.md](https://github.com/ployrix/gateway/blob/main/docs/BENCHMARKS.md) run without these lines, except where they name an access log. What a line says is in [Logs, metrics and tracing](/operate/observability/#access-log).

## Timeouts and limits

| Setting | Default | Allowed | Meaning | If set badly |
|---|---|---|---|---|
| `limits.idle_connection_timeout_ms` | `75000` | `0` (off) or 100 to 86,400,000 | Frees slots held by idle connections. | Off lets idle clients hold slots for ever. Shorter than a load balancer's own (often 60 s), and it answers `502` now and then. |
| `limits.client_write_timeout_ms` | `60000` | `0` (off) or 100 to 86,400,000 | Drops clients that stop reading. | Off lets slow readers pin memory. |
| `limits.max_connections_per_client` | `256` | 0 (off) to 1,000,000 | Open connections one client may hold. | Behind a proxy or NAT, many users share one address and hit it. |
| `limits.request_header_timeout_ms` | `10000` | 100 to 600,000 | Time to send the request head. | Too low drops slow mobile clients. |
| `limits.max_request_body_bytes` | 100 MiB | 0 to 2^40 | Largest request body. | Too low blocks uploads (`413`). |
| `upstreams[].timeouts` | connect 5 s, headers 60 s | see [Upstreams](/configure/upstreams/) | Bound backend waits. | Too high lets a stuck backend hold requests. |
| `upstreams[].limits.max_connections` | none | | Caps requests in flight toward a backend. | It caps throughput at about `max_connections` divided by the backend's response time, so set it at or above your peak. |
| `resolver` | `refresh_ms` 5000, `timeout_ms` 2000 | | How target names are re-resolved. | Slow refresh keeps dead addresses longer. |

`min_response_rate` (off by default) catches slow readers on gateways that face the internet directly.

## Cache and compression

- Size `cache.memory_bytes` for your content (default 64 MiB). Add a `disk` tier for a larger set.
- `compress` is off by default. Turn it on per route for text content that does not mix secrets with reflected input (BREACH).
- Brotli and Zstandard are in the released programs and are preferred where the visitor takes them: Zstandard for answers compressed as they pass, Brotli for what is kept compressed. Your own build needs the features `brotli` and `zstd`; without them it uses gzip.

See [Caching](/configure/caching/) and [Headers, compression and error pages](/configure/headers-errors/).

## Build

Binary size and start-up speed are project goals. Dependencies are behind cargo features. A release build with fewer features is smaller: see [From source](/install/from-source/).

## Memory protection

`limits.memory_shedding` refuses new requests with `503` and `Retry-After: 1` when the gateway is near its memory limit, so the kernel does not kill the process and every connection with it.

| Field | Default | Meaning |
|---|---|---|
| `enabled` | `true` | `false` keeps the settings but turns shedding off. |
| `high_percent` | `90` | 2 to 99. Start shedding at this share of the limit. |
| `low_percent` | `80` | 1 to below `high_percent`. Resume at this share. |
| `interval_ms` | `1000` | 100 to 60,000. Time between samples. |
| `limit_bytes` | detected | Measure against this instead of the cgroup or host limit. |

It is on at its defaults under `"protection": "adaptive"`. Watch it with the metric `gateway_memory_shedding` ([Logs, metrics and tracing](/operate/observability/)).

## Measure first

Do not tune blind. Look at `gateway_request_duration_seconds` and `gateway_connections_active` in the metrics, then change one setting and compare. If the backend is the bottleneck, none of these settings will help.
