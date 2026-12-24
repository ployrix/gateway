# ADR-G0010: Several gateway nodes reuse Ployrix's agent and control plane; no second distributed system

**Status:** accepted, 2026-12-13

## Context

The roadmap (ROADMAP.md, Part VI) lists several nodes under one control plane: enrollment tokens, node identity, mutual TLS, health, configuration synchronisation, revisions, draining, rolling updates, distributed ACME and rate limiting, while standalone installs need no extra infrastructure and nodes keep serving their last known valid configuration when the control plane is away. Step 6 of its planned order: reuse Ployrix's agent, mTLS and control plane, ADR first, no second distributed system.

What exists, read from the code:

**Ployrix agent (`crates/agent`, Ployrix repository):**
- Enrollment with a single-use token from the dashboard (`POST /agent/v1/enroll`); the agent generates its own P-256 key, the controller signs a 90-day client certificate (common name = server id), renewal 30 days before expiry, rotation on request; one CA per installation whose SHA-256 the agent pins at enrollment (`pki.rs`).
- Outbound-only mutual TLS 1.3 to the controller, long-poll (`/agent/v1/poll`) carrying typed commands (`protocol.rs`, `Command`, protocol version checked, size-bounded envelopes), no inbound port, no remote shell.
- It already drives a Ployrix Gateway on its host: `PLOYRIX_AGENT_INGRESS_PROVIDER=ployrix-gateway` makes the agent render the controller's typed routes into a gateway document and push it to the gateway's loopback admin API (`proxy.rs`, `ployrix_network::PloyrixGateway`); the admin token never leaves the host. Commands exist for certificates, cache purge and stats, country database updates, shadow checks, route probes and target answers (canary).
- The controller reconciles every 30 s: it compares the revision in the gateway's `GET /status` with the last accepted document and pushes that document again on a difference (restart without state, change made elsewhere).

**Standalone gateway:**
- Whole-document snapshots with a `revision` echoed in `/status`, a last known good file applied at start, and refusal of any invalid document (ADR G0003): a node with no control plane keeps serving.
- `--node-id` in `/status` for aggregation; `cluster.challenge_peers` (an HTTP-01 challenge one node does not know is asked of the others, never forwarded twice); `GET /acme/certificates/{name}` exports an issued certificate for the control plane to copy to other nodes.
- Kubernetes: replicas fed by the cluster's Gateway API objects, spread across nodes with a disruption budget (tested on a three-node K3s).
- The admin panel (ADR G0008) drives exactly one gateway.

## Options

1. **A gateway-native cluster** (Raft via openraft, or an embedded etcd-like store) replicating configuration and certificates between nodes. Rejected: a second distributed system next to Ployrix's, with quorum, membership and partition handling to operate; and the data plane does not need consensus, because the control plane already serialises writes into whole documents.
2. **The gateway speaks Ployrix's agent protocol itself** (its own enrollment, mTLS client, poll loop). Rejected: duplicates the agent in the traffic process (ADR G0008 keeps such work out), and the agent already does this next to the gateway.
3. **Mandatory external store** (Redis, Consul KV, etcd) for configuration and state. Rejected for standalone: the specification forbids mandatory infrastructure; may be offered later only for distributed rate limiting (an option, never a requirement).
4. **Reuse.** Ployrix-managed nodes: Ployrix's agent on each server drives its local gateway through the loopback admin API (exists). Standalone nodes: the gateway's own admin process becomes the single writer for a list of gateways, using the agent's PKI design (pinned CA, per-node client certificates, single-use enrollment) for its connections. The gateway binary stays a passive node in both cases.

## Decision

Option 4.

- **Single writer, whole documents.** One control plane (Ployrix, or the standalone admin process) owns the desired document and pushes it whole to each node's admin API; nodes never talk to each other about configuration. No consensus algorithm, no quorum: consistency is "every node converges to the writer's latest accepted revision".
- **Ployrix-managed:** unchanged mechanism — the agent per server, its enrollment, pinned CA and mutual TLS, the typed `ProxyRoutes` command and the 30 s reconcile. New cluster features (drain, rolling apply, drift view) are added as agent commands and controller logic, not in the gateway.
- **Standalone with several nodes (later):** the admin process gains a node list. Enrollment uses a single-use token; each node's admin API is reached over mutual TLS with a CA the admin process creates and nodes pin (the agent's `pki` design; the code is shared by extracting it into a small crate in the gateway workspace when this is built, as ADR G0009 does for the WAF). The gateway's admin API then accepts client certificates in addition to the bearer token.
- **Gateway side stays as it is:** apply validates or refuses the whole document, persists last known good, reports `revision`, `generation` and `node_id` in `/status`. The `cluster` module (P0 registry) gates the node-to-node pieces that do exist (challenge peers, certificate export).
- **Failure behaviour:** control plane down — nodes serve their last applied snapshot and, after a restart, their last known good document; nothing on the request path ever calls the control plane. A node that missed an update is detected by its `revision` and receives the document again on the next reconcile. During a partition, a node serves the last revision it accepted; there is no split-brain because no node accepts writes from another node.
- **Certificates:** one node (chosen by the control plane) orders each certificate; any node answers HTTP-01 through `challenge_peers`; the control plane copies the issued certificate to the others (the existing export). DNS-01 needs no coordination beyond one orderer.

## Consequences

- No new consensus code, store or dependency in the gateway binary; standalone single-node installs are unchanged.
- Drift is visible as a revision mismatch per node; rolling updates are a control-plane loop (apply to one node, check `/status` and `/readyz`, continue), in Ployrix or in the admin process.
- *(Since ADR-G0020: rate limits and quotas are counted over all gateways of a panel, through the panel.)* Cluster-wide rate limiting has no shared state under this decision; local limits stay. If built, it is an optional backend (fail open, fail closed or local fallback chosen per policy), documented with its accuracy limits.
- Standalone multi-node waits for the admin process's node list; until then several standalone nodes are fed by an operator's tooling through the admin API, as today.

## Security notes

- Ployrix: the agent's guarantees apply unchanged — single-use enrollment tokens, CA pinning, unique per-server identities, mutual TLS 1.3, typed command allow-list, no inbound port, the gateway's admin token kept on the host.
- The gateway's admin API stays on loopback or a Unix socket by default; exposing it to an admin process on another host must use mutual TLS (planned), never the bearer token alone over a network.
- Certificate export carries private keys: admin token required, never logged, and refused while the `cluster` module is disabled (P0). Encryption at rest of exported keys and of the state directory is not done yet (files are 0600).
- A node never accepts configuration from another node, so a compromised node cannot reconfigure the cluster.

## Not done now

- Node list, enrollment and mutual TLS in the standalone admin process; client-certificate authentication on the gateway's admin API.
- Draining, rolling configuration and software updates, drift dashboard, cluster alerts, central observability.
- Distributed rate limiting and distributed ACME without a control plane (leader election, shared state).
- Extracting the agent's `pki` module into a shared crate.
