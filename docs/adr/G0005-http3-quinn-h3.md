# ADR-G0005: HTTP/3 with quinn and h3, behind a feature

**Status:** accepted, 2026-12-10

## Context
This adds HTTP/3. The gateway implements no transport or TLS itself (ADR-G0002), so it needs a QUIC stack and an HTTP/3 layer that fit rustls with ring and tokio.

Options:
- **quinn + h3 (hyperium)**: pure Rust, tokio, rustls with ring (the provider the rest of the gateway uses). quinn is 0.11 and widely used. h3 is maintained under the hyperium organization (the authors of hyper) but is still 0.0.x: its API may change between releases, and reqwest gates its HTTP/3 client behind an unstable flag.
- **quiche (Cloudflare)**: mature, but C (BoringSSL) in the build, its own TLS instead of rustls, and a callback API that does not fit tokio as directly.
- **s2n-quic**: Rust, but brings s2n-tls or its own rustls integration and a larger dependency tree; no HTTP/3 layer of the same maturity.

## Decision
- HTTP/3 uses quinn (features `runtime-tokio`, `rustls-ring`) and h3/h3-quinn without default features, behind the gateway feature `http3`, **off by default**. Documents that enable `http3` on a listener are refused by builds without it.
- Requests over HTTP/3 enter the same `proxy::handle` as HTTP/1.1 and HTTP/2; the only HTTP/3-specific code is the stream adapter (request body channel with back-pressure, response streaming, trailers, connection-specific header removal).
- h3 is pinned by the lockfile and upgraded deliberately: its 0.0.x status is the reason the feature is opt-in. Revisit when h3 reaches 0.1 or when a release image ships HTTP/3 by default.

## Measurements (2026-12-10, macOS arm64, release profile)
`cargo build --release -p ployrix-gateway --no-default-features --features …`:

| Features | Bytes | Added |
|---|---|---|
| acme, hosting, compression, cache (the default set) | 5,806,416 | |
| the default set + http3 | 6,569,264 | +762,848 (+13 %) |

## Consequences
- Operators opt in per listener (`http3: {}`); TCP responses then advertise `Alt-Svc`. A UDP port must be open in front of the gateway.
- Upgrades of h3 need the HTTP/3 suite (`cargo test --features http3 --test http3`) and a look at its changelog.

## Revision (2026-12-24)
The released programs and images now have `http3`: whoever wants HTTP/3 no longer needs a build of their own. It stays a feature of the source and an option per listener. A listener without `http3: {}` opens no UDP port, so nobody gets h3 0.0.x in front of a site by an update alone.
