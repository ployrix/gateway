# ADR-G0013: Remote gateway nodes for the standalone panel: mutual TLS and enrollment

**Status:** accepted and built, 2026-12-16 (remote nodes with mutual TLS). Implementation: `crates/gateway/src/admin_tls.rs`, `crates/admin/src/{pki,enroll,nodes}.rs`, migration 0007; operator guide in `docs/admin/MANAGE.md` → Remote nodes and `docs/admin/HA.md`. Numbered G0011 before release; migration 0007 still names it that way, because a migration file cannot change once applied.

## Context

ADR G0010 makes the standalone admin panel the single writer for several gateways. The first part is built (`crates/admin/src/nodes.rs`): a node list kept on the panel's host, every applied version pushed whole to each node after the primary (rolling, stopping at the first failure), drift by revision, a reconcile every 30 s and on demand, `GET /api/v1/nodes` and `POST /api/v1/nodes/sync`, `node add|remove` on the host and `node list|sync` over the API.

Those nodes must be on the panel's host (loopback or a Unix socket): the bearer token travels in clear, and G0010 forbids sending it over a network alone. Nodes on other hosts need what G0010 left open. Each of these needs an explicit decision, because it changes a security default, adds a dependency or exposes an interface.

## Decisions to take

1. **Mutual TLS on the gateway's admin API.** The gateway would gain `--admin-tls-cert`, `--admin-tls-key` and `--admin-client-ca`. With them it serves its admin API over TLS 1.3 and accepts only client certificates from that CA, in addition to the bearer token, which stays required. The gateway already has rustls and tokio-rustls, so there is no new dependency in the gateway binary. This exposes the admin API off loopback for the first time; the default stays loopback without TLS.
2. **Who makes keys.**
   - **(a) Bundle:** the panel generates each node's key and certificate and the operator copies the bundle to the node (`node add --remote` writes a 0600 bundle). Simple, but the private key leaves the panel's host.
   - **(b) CSR:** the node generates its key and asks for a certificate with a single-use token (`ployrix-gateway enroll --panel <url> --token <t>`), as Ployrix's agent does. The key never leaves the node, but the gateway binary gains certificate-request code (rcgen, or a hand-written PKCS#10 encoder). Binary size is measured for the release builds.
   - Recommendation: (b), with the request code behind the `cluster` feature, so standalone single-node builds do not grow.
3. **The panel's CA.** The panel creates an ECDSA P-256 CA in its data directory (key 0600, sealed with the panel key like other secrets) and pins it into each node at enrollment. Rotation means re-enrolling the nodes. This adds rcgen as a normal dependency of the admin crate; it is already a dev dependency there, and the admin is not the traffic process.
4. **Shared code with Ployrix's agent.** G0010 suggested extracting the agent's `pki` module into a shared crate. That would change code outside this repository. The proposal is to write the small part needed (CA, issue, verify) in the gateway workspace now, and merge it with Ployrix's later.

## Security notes

- The token stays required with mTLS: a stolen client certificate alone does not reach the API.
- Node certificates: 90 days, renewed by the reconcile loop 30 days before expiry (same as the agent).
- The panel never accepts configuration from a node; a compromised node cannot reconfigure others (as G0010).
- A remote node's admin listener should still bind to a private address. Doctor would warn when it binds to every address.

## Not decided here

Distributed rate limiting, ACME ordering by one node with export to others (G0010 describes it; the current export already works per node), software updates of nodes.

## Decision (2026-12-16)

1. **Mutual TLS on the gateway's admin API:** built as proposed (`--admin-tls-cert`, `--admin-tls-key`, `--admin-client-ca`; TLS 1.3 only; `clientAuth` required; the token stays required; the files are reloaded when they change). The default stays loopback without TLS; a non-loopback admin address without mTLS logs a warning (it is not refused, because container deployments bind the admin port for probes).
2. **Who makes keys:** (b), but the certificate request is made by `ployrix-gateway-admin node enroll` on the node, not by the gateway binary: the gateway gains no request code and no dependency. The invite secret is never sent: requests and answers are proved with HMAC-SHA256, and the node's admin token and renewal secret are derived from it on both sides, so enrollment is safe even over plain HTTP.
3. **The panel's CA:** ECDSA P-256, key sealed in the database; `rcgen` (with `x509-parser`) became a normal dependency of the admin crate only. Node certificates carry `serverAuth` only and the panel's certificate `clientAuth` only, so a node's credential cannot call another node.
4. **Revocation:** the panel pins the serials it issued to each node (current and, during a renewal, previous) instead of distributing CRLs; removing a node revokes at once. Rotating the CA itself means enrolling the nodes again.
5. **Shared code with Ployrix's agent:** not shared yet (it lives outside this repository).
