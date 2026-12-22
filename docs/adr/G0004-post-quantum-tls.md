# ADR-G0004: post-quantum TLS (`aws-lc-rs`) as default server provider

**Status:** accepted (2026-12-09 opt-in; promoted to default 2026-12-15 after Linux `arm64`/`amd64` musl validation)

## Context
ADR-G0002 originally selected `ring` as the default crypto provider and deferred post-quantum key exchange until static Linux musl release builds (`aarch64` and `x86_64`) and comparative TLS benchmarks were measured. Modern browsers and TLS 1.3 clients offer the hybrid post-quantum group `X25519MLKEM768`, which protects recorded sessions against harvest-now, decrypt-later quantum adversaries. `rustls` provides `X25519MLKEM768` alongside hardware-accelerated ARMv8-A / x86-64 assembly for classical `X25519` and `ECDSA P-256` through `aws-lc-rs`.

## Measurements
- **macOS `arm64` (2026-12-09)**: Release binary with `ring`: `5,193,584` B; with `--features post-quantum` (`aws-lc-rs`): `6,601,200` B (`+1,407,616` B).
- **Linux Static `musl` Release Binaries (2026-12-15, `lto = "fat"`, `strip = "symbols"`, `FROM scratch`)**:
  - `aarch64-unknown-linux-musl`: `9,660,432` B (`ring` only) -> **`11,364,800` B (`10.84 MiB`)** with `post-quantum` (`aws-lc-rs`) enabled (`+1,704,368` B, `0` dynamic `NEEDED` libraries).
  - `x86_64-unknown-linux-musl`: **`14,396,448` B (`13.73 MiB`)** static musl binary (`0` dynamic `NEEDED` libraries), verified with `--check-config`, HTTP/1.1 keep-alive load, and hybrid post-quantum `X25519MLKEM768` TLS 1.3 handshakes.
- **Key-Exchange Group Preference Fix (`src/tls.rs`)**:
  - `rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS` orders `[X25519MLKEM768, SECP384R1, X25519, SECP256R1]`, which caused classical clients offering `[secp384r1, x25519]` or fallback selection to prefer `SECP384R1` over `X25519`.
  - `tls::provider()` explicitly configures `[X25519MLKEM768, X25519, SECP256R1, SECP384R1]`, preferring hybrid post-quantum first and `X25519` first among classical groups with zero `HelloRetryRequest` penalty for standard browsers.
- **Comparative Linux `aarch64` Container Benchmarks (`--cpus 2`, `ECDSA P-256` certificate, `c = 64`, 3-round medians)**:
  - **Cold TLS 1.3 Classical `X25519` (`Resumption::disabled()`)**: `aws-lc-rs` achieves **`8,524` handshakes/s (`139.78` CPU us/req)** vs `ring` `5,514` handshakes/s (`316.85` us/req, **`+54.6%` throughput, `-55.9%` CPU**), NGINX `1.30.8` (`OpenSSL 3.5.9`) `2,473` handshakes/s (`688.52` us/req, **`3.45x` faster than NGINX, `-79.7%` CPU**), and Traefik `v3.5.6` `3,748` handshakes/s (**`2.27x` faster**).
  - **Cold TLS 1.3 Hybrid Post-Quantum `X25519MLKEM768` (`Resumption::disabled()`)**: `aws-lc-rs` achieves **`7,824` handshakes/s (`150.08` CPU us/req)** vs NGINX `1.30.8` (`OpenSSL 3.5.9`) `2,365` handshakes/s (`714.37` us/req, **`3.31x` faster than NGINX, `-79.0%` CPU**).
  - **Session-Resumed TLS 1.3 (`psk_dhe_ke`)**: `aws-lc-rs` achieves **`13,915` handshakes/s (`98.60` CPU us/req)** vs `ring` `9,149`–`9,437` handshakes/s and NGINX `1.30.8` (`ssl_session_cache shared:SSL:10m`) `6,820` handshakes/s (`256.65` us/req, **`2.04x` faster than NGINX, `-61.6%` CPU**).

## Decision
- Cargo feature `post-quantum` (`rustls/aws_lc_rs` + `rustls/prefer-post-quantum`) is enabled in `default` features on `ployrix-gateway`, delivering hybrid post-quantum `X25519MLKEM768` protection and hardware-accelerated classical TLS out of the box.
- Building with `--no-default-features` retains the pure-Rust `ring` provider path (verified continuously by `scripts/check-features.sh --locked` and `cargo nextest -p ployrix-gateway --no-default-features --test tls`) for environments without a C toolchain.
- Outbound ACME and auxiliary control-plane clients remain compatible with the workspace lockfile without new runtime dependencies.

## Amendment (2026-12-22): P-384 before X25519 for classical clients
- rustls 0.23.48 and 0.23.49 changed the order: a server takes the strongest group both sides know (hybrid post-quantum, then P-384, then X25519 and P-256), whatever order the provider lists. The smaller curves are expected to fall first to a quantum computer; browsers are moving the same way ([Mozilla](https://blog.mozilla.org/en/mozilla/post-quantum-transition/)).
- The gateway follows it, and `tls::provider()` no longer sets an order of its own. The "Key-Exchange Group Preference Fix" above is withdrawn.
- Cost, for new connections of clients without X25519MLKEM768, and of every client over TLS 1.2, which has no post-quantum groups: 7,396 -> 4,591 a second and 197 -> 382 us of CPU each (`docs/BENCHMARKS.md`, "HTTPS against beta.1"), and with TLS 1.3 one more round trip when the client sent no P-384 share. Connections that are kept or offer X25519MLKEM768 do not pay it.
- Outbound connections (ACME, upstreams over TLS) offer the same four groups; the first message now carries shares for X25519MLKEM768 and P-384 instead of X25519MLKEM768 and X25519. A server that has neither asks again, one more round trip.
- Preferring X25519 again would need a provider without P-384. That is weaker and refuses clients that only have P-384, so it is not offered.
