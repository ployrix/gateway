# ADR-G0009: The WAF reuses Ployrix's Coraza + OWASP CRS engine as an optional hop

**Status:** accepted, 2026-12-13

## Context

The roadmap (ROADMAP.md, Part III §7) lists a professional WAF: OWASP CRS-compatible detection, detection and blocking modes, rule groups, custom rules, exclusions, per-route and per-tenant policies, inspection limits, anomaly scoring, rule versions, false-positive investigation and rule updates. Step 5 of its planned order adds: reuse the existing Ployrix WAF and malware engine, write an ADR first, build no new unverified engine.

What exists, read from the code:

**Ployrix platform (Ployrix repository):**
- The engine is **Coraza** (Go, Apache-2.0) with the **OWASP CRS 4.25.2** (Apache-2.0) inside **Caddy** (Apache-2.0): the CRS project's `coraza-crs` image pinned by digest, with fixed engine settings and vendored CRS application plugins (`deploy/waf/build-image.sh`). One container per Docker host.
- Rust around it is control code, not an engine: typed per-domain settings (mode off/detect/block, paranoia, anomaly threshold, application profile, typed exclusions; tenants never write SecLang — `crates/core/src/waf.rs`), the CRS rule table generated from the image (`waf_crs.rs`), a pure renderer from routes to the Caddy/Coraza configuration and the directives (`crates/network/src/waf.rs`, `render`, `directives`), the Caddy admin-API client that applies a configuration atomically (`WafAdmin`), a JSON log parser that keeps rule ids, variable names, method, path without query, score and action and drops matched data (`LogParser`), container lifecycle (`crates/runtime/src/docker/waf_host.rs`) and the agent's `WafStatus`/`WafEvents` commands.
- The gateway is already a supported front for it: Ployrix's gateway provider (`crates/network/src/gateway.rs`) sends a protected domain's public route to a `<id>-waf` upstream (the WAF container, health-checked on its health port), sets `X-Ployrix-Waf-Site` to the domain id after removing any client value, and uses the gateway's `fallback` upstream to go straight to the app when the WAF is down in detection or fail-open mode, while blocking mode answers 503. Tested against the real container (`crates/network/tests/waf_gateway.rs`: a blocked attack with a reference and no rule details, a spoofed site header replaced, body attacks blocked, a 20 MiB upload passed, WAF down in both modes).
- Malware scanning is **ClamAV** (GPL-2.0) in its own container; Ployrix talks to `clamd` over its socket protocol (`crates/runtime/src/clamd.rs`: `zPING`, `zVERSION`, `zINSTREAM`, bounded replies, timeouts) and scans site files, not requests.

**Standalone gateway:** no WAF code. It has the primitives the hop uses (forward, `request_headers` that replace client values, health checks, `fallback`), and request-level protections that are not a WAF (strict host and path checks, smuggling shapes, limits, login guard, IP and country filters).

## Options

1. **A new Rust WAF engine in the gateway.** Rejected by the project's constraints and on merit: CRS is SecLang (operators, transformations, collections, chained rules, anomaly scoring); a partial reimplementation would be the "simplistic regular expressions" the specification forbids, and could never claim CRS behaviour without a conformance suite we do not have.
2. **libmodsecurity (C++) through FFI.** Rejected: needs `unsafe` (forbidden in every crate), a C++ toolchain and libraries in a static musl build, several MiB, and a project whose stewardship changed in 2024.
3. **Embed Coraza through WebAssembly** (coraza-proxy-wasm). Rejected for now: needs a Wasm runtime in the data plane (wasmtime is several MiB and a large attack surface), and the proxy-wasm ABI is Envoy's; the inspection would run in the gateway process, against ADR G0008's rule that heavy optional work stays out of the traffic plane.
4. **External authorization call** (the gateway asks a WAF for a verdict, then forwards itself, as Envoy's `ext_authz` or HAProxy's SPOE do). Rejected for now: the Coraza builds Ployrix runs (Caddy) speak no verdict protocol, so we would write and maintain one plus a Go service; bodies would cross twice. Kept as a later option if an upstream-supported verdict server appears.
5. **Reuse Ployrix's engine as an optional hop, and share its Rust control code.** The gateway routes protected routes through the Coraza + CRS container exactly as Ployrix's provider does today; the pure Rust parts (typed settings, renderer, log parser, rule table) move into a small shared crate in the gateway workspace that both Ployrix and the gateway's admin process use.

## Decision

Option 5.

- **Engine:** the same pinned `coraza-crs` image and Ployrix's engine settings and plugins. No new engine, no new rules.
- **Data plane (gateway binary):** a typed per-route WAF policy will compile into what the hop needs — the WAF upstream, the site header set after removing client values, the health check and fail-open `fallback` — the same primitives tested today. No inspection code, no new dependency; the cost for routes without a policy stays zero (the policy is resolved when the snapshot is compiled, not per request). The `waf` module (P0 registry) gates it.
- **Control (admin process, ADR G0008):** renders the Coraza configuration from the gateway document's WAF policies, applies it through Caddy's admin API on a Unix socket, reads the WAF's log through the shared parser, and shows events. The gateway never talks to the WAF's admin API.
- **Shared crate:** `ployrix-gateway-waf` (`crates/waf` in the standalone Gateway repository; Apache-2.0, serde only, no I/O): settings, directive renderer, log parser, CRS rule table, the image pin. Ployrix depends on it by path, as it already does on `crates/config` (ADR G0001), and its `crates/core/src/waf.rs` and the pure half of `crates/network/src/waf.rs` become re-exports. Done as one move with Ployrix's WAF tests run in both workspaces.
- **Standalone:** the WAF is optional. A standalone install runs the container beside the gateway (Compose example and systemd unit), or does not run it, and the module stays disabled. Nothing in the gateway requires Docker or Ployrix.
- **Malware:** no request-path malware scanning now. If upload scanning is added later, it reuses Ployrix's `clamd` client (socket protocol, a separate ClamAV process) — ClamAV is GPL-2.0, so it must stay a separate program reached over a socket, never linked.

## Consequences

- One engine, one rule set and one set of tests for Ployrix and the gateway; CRS updates are an image pin bump in one place, with the rule table regenerated.
- The hop costs a second proxy pass for protected routes (Caddy in front of the app); unprotected routes pay nothing. Measured with `scripts/bench.sh` when the policy lands, as "proxy with WAF" (Part X §32).
- Binary size: the gateway binary is unchanged (no new code paths beyond compiling the policy into existing primitives); the admin binary grows by the renderer and parser (serde only, estimated well under 0.2 MiB; measured when built).
- Licences: Coraza, CRS and Caddy are Apache-2.0, as is the gateway; the image is distributed by the CRS project, not bundled into our binaries. ClamAV (GPL-2.0) stays a separate process.
- The WAF container is an operational dependency for protected routes only; when it is down, detection and fail-open routes go to the app, blocking routes answer 503 (as in Ployrix today).

## Security notes

- Tenants and panel users never write SecLang: only typed settings and exclusions validated to characters that cannot leave their slot (Ployrix's rules, moved as they are).
- The site header is set by the gateway after removing any client value, so a client cannot choose another site's policy. The header is a selector, not a credential: the WAF serves a site only to connections from the gateway (`remote_ip` = the trusted proxies, required; 421 otherwise), binds loopback by default, and reads the client from the gateway's `X-Real-IP` only. It passes the gateway's `X-Forwarded-*` through unchanged, so the hop is invisible to applications.
- Security review fixes (2026-12-13): the above; non-Settings users cannot change which route serves a protected host or path; an apply is refused while the WAF runs with an admin API that does not answer (503) and Caddy 5xx counts as a refusal; encoded unreserved characters and `..;` paths are refused before routing; health hysteresis (up after 2 passes, timeout floor 500 ms, interval at least 500 ms); the standalone WAF runs under its own account; the log is read without following links or blocking.
- Blocked responses carry a reference, never rule details or matched data; the log parser drops matched data and query strings before anything is stored.
- Inspection limits (body size, JSON depth) are Coraza's and set by Ployrix's base configuration; uploads beyond the limit pass uninspected rather than being buffered without bound (current behaviour, tested with 20 MiB).
- The admin process reaches Caddy's admin API only on a Unix socket owned by the WAF's user and a group the admin joins (standalone: mode 0660, `deploy/waf/boot.json`; Ployrix: 0600).
- No claim of full CRS compatibility until a conformance run (CRS's regression suite through the hop) is recorded.

## Not done now

- Built 2026-12-13: the shared WAF crate (`ployrix-gateway-waf`), the per-route `waf` policy and top-level `waf` section (CONFIGURATION.md 11d), the admin process's control (`crates/admin/src/waf.rs`) and panel API (`/api/v1/waf`), the standalone Compose example, image builder and systemd unit (`deploy/waf/`). Still open: the security operations dashboard (Part III §9).
- A conformance run of the CRS regression tests through the gateway hop.
- Verdict-style integration (option 4) and Wasm embedding (option 3).
- Malware scanning of requests or uploads.
