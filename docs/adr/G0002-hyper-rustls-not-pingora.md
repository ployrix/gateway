# ADR-G0002: hyper and rustls for the data plane, not Pingora

**Status:** accepted, 2026-12-09

## Context
The brief lists Pingora as a candidate. A measured spike (RESEARCH.md) built the same minimal proxy with Pingora 0.9.1 and with hyper 1.13 + tokio-rustls.

## Decision
Use hyper 1.x (HTTP/1.1 and HTTP/2, server and pooled client, upgrades), hyper-util, rustls 0.23 with the ring provider, and a small server loop of our own. No HTTP, TLS or crypto code is written by hand.

## Reasons
- Pingora pulled 262 crates against 65 and needs CMake and C builds of zlib-ng and zstd, which the musl release image does not have; binary size and a pure-Rust build are product goals.
- Pingora brings its own process model (server, YAML config, daemonization) and has no ACME, FastCGI, static files or HTTP/3, so most of the brief would be built beside it anyway.
- hyper's parsers are already in Ployrix's dependency tree and are widely deployed; its behaviour on smuggling shapes is covered by our tests (CL+TE, duplicate Content-Length, obfuscated Transfer-Encoding).

## Crypto provider
ring, as in the rest of Ployrix. rustls 0.23.48 marks `ring::default_provider()` deprecated because it lacks the post-quantum hybrid key exchange (X25519MLKEM768) that aws-lc-rs offers. Switching to aws-lc-rs adds a larger C build (and CMake on some targets); revisit together with Ployrix's own TLS clients so the whole product moves at once. Outcome of that review: ADR-G0004 (opt-in `post-quantum` feature, measured).

## Revisit when
A benchmark shows a gap that the hyper-based data plane cannot close, or Pingora drops its native build dependencies.
