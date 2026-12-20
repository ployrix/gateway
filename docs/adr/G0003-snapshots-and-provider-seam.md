# ADR-G0003: Whole-document snapshots, and the provider seam in Ployrix

**Status:** accepted, 2026-12-09

## Decision
1. **Whole documents, not deltas.** The control plane sends the complete desired state; the gateway validates and compiles it into one immutable snapshot (routes, upstreams, certificates, limits) and swaps it with `ArcSwap`. Incremental updates may come later as an optimization, producing the same snapshots.
2. **Fallible work before the swap.** Validation, certificate loading, listener binding and persisting the last-known-good document all happen first; any failure leaves everything as it was.
3. **Health state is keyed by (upstream, target)** and outlives snapshots, so reloads do not reset it.
4. **In Ployrix, `ployrix_network::IngressProvider`** (apply, wait_applied, probe, health, public addresses, capabilities) is the seam. Traefik implements it by delegating to its existing methods, unchanged. `IngressCapabilities` lists every rule Ployrix uses; a provider that lacks one makes Ployrix refuse the domain with a clear error instead of dropping the rule.
5. **`PLOYRIX_INGRESS_PROVIDER`** selects the provider (`traefik` by default). `ployrix-gateway` is refused at startup until the gateway reaches parity (MIGRATION.md), so no installation can switch by accident.

## Consequences
- Large configurations are re-validated in full on every change; to be measured in BENCHMARKS.md with real documents pushed by Ployrix.
- Traffic switching and rollback stay orchestration in `ployrix-deploy`; the gateway only needs atomic apply, readback and a middleware-free probe.
