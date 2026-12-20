# ADR-G0001: The gateway is a separate Cargo workspace inside the repository

**Status:** accepted, 2026-12-09

## Context
Ployrix's root workspace is checked with several clippy feature configurations, tests on two databases and Docker suites. The gateway brings its own dependencies (hyper server, rustls server, prometheus-client) and will ship as a standalone product with its own releases.

## Decision
`gateway/` is its own workspace with its own `Cargo.lock`, `deny.toml` and `clippy.toml`, excluded from the root workspace (`exclude = ["gateway", "mail", "fuzz", "crates/saml/fuzz", "crates/server/fuzz"]`). Ployrix code talks to the gateway through its admin API; when Ployrix needs the schema types it depends on `gateway/crates/config` by path (serde only). Shared foundation crates with no Platform domain coupling live once in `shared/` and are vendored into `crates/` when exporting `gateway/` as a standalone open-source repository.

## Consequences
- Gateway changes do not lengthen Ployrix's full check, and Ployrix's dependency set does not change.
- Two lock files to audit: `cargo audit` and `cargo deny check` run in both.
- Ployrix's `deny.toml` is copied, not shared; keep both in step.
