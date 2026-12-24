# High availability with Ployrix Gateway

This guide describes the supported way to run Ployrix Gateway on several independent servers, what each part does, and what happens when a part fails. It describes what is built and tested; read [Verification](#verification) for what has been exercised and how.

## The parts

| Part | What it is | How many | State |
|---|---|---|---|
| Management controller | `ployrix-gateway-admin serve`: the panel, API, CLI back end and the only writer of configuration | one (active) | SQLite in its data directory: versions, audit, node list, node CA (sealed) |
| Configuration distribution | the controller pushes each applied version, whole, to every gateway's admin API: the primary first, then each node, one at a time | — | none beyond the controller's version history |
| Gateway data plane | `ployrix-gateway` on each server: serves traffic from its last valid configuration | one per server | `--state-dir`: `last-known-good.json` and `pushed.json` (sequence and digest) |
| Traffic failover | something in front of the gateways that sends clients only to healthy ones | — | outside Ployrix Gateway |

The gateways do not talk to each other and need no consensus: each one runs a complete, validated document. The controller is not in the traffic path.

## Supported deployment

1. Pick one server for the controller. Run its primary gateway there as usual (loopback admin API).
2. On every other server, run `ployrix-gateway` with `--state-dir` and its admin API on a private address with mutual TLS, enrolled as a remote node ([MANAGE.md → Remote nodes](MANAGE.md#remote-nodes)). Give each a `--node-id`.
3. Put a failover mechanism in front (next section).
4. Every version you apply goes to the primary and then to each node; drift is repaired every 30 seconds.

Static sites uploaded in the panel (`--sites-dir`) reach the nodes as described in [Static site content](#static-site-content): start each node with `--content-dir` set to the same path as the panel's `--sites-dir`.

Requirements: the same gateway version on every node (or a newer one: documents written for an older version stay valid), the same certificates available on every node (ACME accounts per node, or certificates imported through the controller, which are part of the document), and the same backends reachable from every node.

## Traffic failover

Ployrix Gateway does not move IP addresses or answer DNS itself. Use an established mechanism and point its health check at each gateway's `GET /readyz` (200 when a configuration is applied) or at a route you serve:

- **A cloud or hardware load balancer** (TCP or HTTP) in front of the gateways, health-checking each one. This is the simplest and is recommended.
- **A floating IP with VRRP** (keepalived) between two gateways on the same network: the backup takes the address when the master's check fails. Use a check script that calls `/readyz` on the local admin port.
- **DNS with health checks** (several A/AAAA records, removed when a check fails). Failover then takes as long as the records' TTL.

Long connections (WebSocket, HTTP/2, streaming) on a gateway that stops end and must be reopened by clients; requests in flight on a gateway that is stopped with SIGTERM are drained for `--drain-seconds` (default 30) while the load balancer or VRRP moves new traffic away.

## What happens when

| Event | Behaviour |
|---|---|
| The controller is down | Gateways keep serving their last valid configuration, each counting rate limits and quotas alone (ADR G0020); nothing can be changed until it is back. On restart a gateway loads `last-known-good.json` from its state directory. Back up the controller's data directory ([BACKUP.md](BACKUP.md)). |
| A gateway is down or unreachable | The rollout of a new version stops at that node (it is tried twice, one second apart, for at most 30 seconds in all); later nodes keep their version and show as drift; the apply itself succeeds on the primary. A rollout starts no further node after 40 seconds: the rest are `waiting`. The scheduled reconcile (every 30 s) retries it with backoff: 60 s after the first failed attempt, doubling to at most 10 min, reset by the first success; **Sync drifted nodes** retries at once. A node whose site releases need longer than that has not failed: it is `waiting`, the later nodes get the version, and it takes the version when the releases are there. The scheduled reconcile looks at all nodes at once and keeps changes of the configuration waiting only while it brings one back; a node that takes long then, or takes a version and forgets it, is not asked again for twenty times as long (at most 10 min). It does not stop at a node that fails, and begins with those it has spent no time on lately, so no node keeps another from its turn. So a node that comes back after a short outage is reconciled within about 90 s of the failed rollout without any action; after a long outage, within the current backoff step (at most 10 min plus 30 s). The failover mechanism keeps traffic away from it. |
| A network partition | Each side keeps serving what it runs (a node restarted during the partition loads its last known good document). The controller cannot reach the far side and shows it unreachable and out of sync; versions applied meanwhile run on the primary and the reachable nodes. A rollout cut in the middle of a static release transfer leaves the release uncommitted on the node (a staging folder, never visible to routes) and the node on its previous document. When the partition heals, the reconcile brings those nodes to the running version without action (see the row above for the timing). Only the controller writes, and a node refuses an older sequence than the one it runs; this is not consensus (see "Two people apply at once"). |
| Certificate validation fails (expired, revoked, wrong CA) | The connection is refused in both directions; the node shows the TLS error and keeps serving. Renew (`node renew`) or enroll again with a new invite. Certificates are renewable from 30 days before expiry, and the panel warns. |
| A node refuses a document | The node keeps its previous configuration (validation happens before anything changes); the rollout stops there and reports the node's error. Nothing is retried until the document changes or an operator syncs. |
| A push arrives late or is replayed | Refused with 409: its sequence is older than the running one. A body altered in transit is refused with 400 (digest). |
| Nodes run different revisions | Shown as drift per node. Traffic on each node follows its own document until the reconcile updates it. Applying is sequential, not atomic: for a short time after an apply, nodes may run different versions. |
| Two people apply at once | The controller serializes applies (one lock) and each apply names the version it started from (`base`); the second writer gets 409 (CLI exit 4) and must re-read. A second controller pointed at the same nodes (for example one restored from an older backup of the data directory, which holds the node CA and tokens) is refused while its version ids are **older** than a node's sequence, and at the node's own sequence unless it sends the same document (same digest): a node accepts only a **newer** sequence or a re-push of the version it runs. Once the copy's ids pass a node's sequence it does overwrite that node, and the two controllers then overwrite each other. Run only one; after restoring a backup, stop the old controller for good. Removing a node revokes its certificate in this controller's database only: an older copy of the data still reaches the node. |

## Static site content

A static (or PHP) route of a document names its root as a path. Releases uploaded in the panel live in the panel's `--sites-dir`; a node on another server gets them from the panel, not from shared storage:

1. Start every node with `--content-dir <path>`, the **same absolute path** as the panel's `--sites-dir` (for example `/srv/ployrix-sites` on every server), owned by the gateway's account and writable by no one else (`chown ployrix-gateway: /srv/ployrix-sites && chmod 0755 /srv/ployrix-sites`). Add `--content-php` only if PHP sites from the panel must run on the node (see below). Roots in a document are the same strings on every node, so the folders must match; a node without a content folder, or with one at another path, fails its rollout step with a message saying which flag to give, and keeps its previous version.
2. Before pushing a version to a node, the panel lists the releases the version serves from the sites folder, asks the node which it holds (`GET /content`), and for each one missing or held with another digest uploads its manifest, the files the node still lacks (streamed from disk, at most 4 at once) and a commit. Only then is the document pushed. One node may take 30 seconds of a rollout, all of this included, because every other change of the configuration waits for it; releases that need longer go on being sent in the background, and the node takes the version once it has them. A failure (unreachable, refused file, disk full) fails that node's step with `content <site>/<release>: <reason>`; the node keeps its previous document, later nodes are not tried, and the reconcile retries with the usual backoff.
3. The node checks every file against the manifest's size and SHA-256 before it takes its name, writes the release into `<site>/.incoming-<id>/`, and makes it visible by renaming that folder into `<site>/releases/<id>` after writing the stamp `<id>.digest`. Independently of the panel, a node with `--content-dir` refuses (422) any document whose roots inside that folder are not committed releases, so a route is never activated on a node without its content.
4. The node list (panel, `GET /api/v1/nodes` → `content`, `node list`) shows per node how many of the needed releases it holds, which are missing, or why content cannot be sent. A node missing content counts as drift and the reconcile sends it again (also after the release folder was removed on the node; files changed inside a committed release are not detected, see below).
5. Rolling back to an older version takes the same path: releases the node no longer holds are uploaded again first. Deleting a release in the panel is refused while the running version serves it; copies on nodes are deleted too unless that node still serves them (best effort, reported in the audit entry).

A gateway on the panel's own host may run with `--content-dir` equal to `--sites-dir` when that folder belongs to the gateway's account; the panel stamps each release itself, so nothing is copied. Usually the panel's account owns the sites folder, so a local node runs without `--content-dir` and reads the sites folder directly, as before.

Security of the content folder (see also [SECURITY.md](../SECURITY.md#several-nodes)):

- `/content` answers only over mutual TLS (enrolled nodes), the admin Unix socket or loopback (a local node); a plain TCP admin listener on another address gets 403.
- The node refuses to start when the content folder is owned by another account or is writable by group or others, or when a folder above it is (sticky folders excepted).
- Uploaded files are served as static files only: a document with a PHP root inside the content folder is refused (422) unless the node runs with `--content-php`. Without it the node's admin token is enough to change what a site shows, but not to run code on the node; with it, PHP releases uploaded in the panel run on the node like on the panel's host. Turn it on only for nodes where the panel's operators may run code.
- An upload that stalls (30 s without data) or is too slow (60 s plus 1 s per 256 KiB of the file) is refused and its temporary file removed; it never blocks configuration pushes, `/status` or certificate installs. A push waits at most 30 s for the content folder, then the node answers 503 and the panel's rollout step fails and is retried.

Guarantees, exactly:

- **Per node, content is verified before activation**: every file's size and SHA-256 match the manifest, and the manifest matches its digest. Files are not re-verified after commit; a release changed on disk afterwards is not detected (its digest stamp stays).
- **Per node, activation is atomic**: a document is validated (including its content) and swapped in one step; requests see the old or the new document, never a mix.
- **Across nodes, nothing is atomic**: nodes are updated one after another. During a rollout, and while a node is failing, different nodes can serve different releases of the same site. Put the content in place first (the panel does) and use your load balancer's health checks if a mixed period matters.
- **A node lacking content keeps its previous document** and shows the missing releases.
- **Not replicated**: anything outside the sites folder (PHP applications, files you placed yourself, roots elsewhere), the panel's own database, and ACME state. Releases are copied by the panel, with no distributed file system and no node-to-node copy; the panel must reach each node to copy content.

## Upgrades

Upgrade one gateway at a time: take it out of the load balancer (or let VRRP move the address), stop it with SIGTERM (it drains), install the new version, start it (it loads its last known good document), check `/readyz`, put it back. Upgrade the controller last or first; it does not serve traffic. The controller restored from an older backup has older version ids than the nodes' saved sequence, so its pushes are refused until it applies a new version past them, or until the nodes' `pushed.json` is removed (stop the gateway, remove the file, start it).

## Verification

- Automated (in `cargo test`): content folder rules, manifests, staging, commit and refusal (`crates/gateway/src/content.rs`, `crates/gateway/tests/binary.rs`), and the panel copying releases to a node with another content folder, the node refusing uncommitted roots, digest and byte mismatches, switching and rolling back releases (`crates/admin/tests/api/content.rs`). Remote enrollment, mutual TLS, sequence and digest checks, renewal, revocation, drift and sync against real gateway processes on loopback (`crates/admin/tests/api/nodes.rs`, `crates/gateway/tests/admin_mtls.rs`).
- Isolated multi-node network test: `scripts/ha-docker.sh --bin-dir DIR` runs a controller and two gateways in separate containers on two private Docker networks (management; clients and backend), enrolls both, applies versions, stops one node and checks drift, recovery and the last-known-good restart, and the static site workflow above (release in the node's content folder and committed before the version that serves it; resent after removal; rollback). Then: two writers on the same base at once (one 200, one 409); a node without `--content-dir` refused a site version with the flag to give; the node refusing TLS clients without the panel's client certificate (none, a foreign CA's, another node's server certificate); a real partition (`docker network disconnect` of the management network) during which the node serves every client request and the panel refuses impostors answering under its name (another node's certificate, a foreign CA's); a partition cut in the middle of a 4,001-file release transfer (old release served throughout, nothing committed, last known good after a restart, drift shown, then reconciled by the schedule alone, about 60 s after the heal in the recorded run); and a second controller started from an old copy of the panel's data (its older sequence refused by the node, and another document at the node's own sequence refused as well). It prints each check as it passes and exits non-zero on the first failure; every container and network carries the run's label and is removed on exit (about 5 minutes on an Apple Silicon laptop).
- Not exercised by it: a cut in the middle of the `PUT /config` request itself (a single request; the node applies a complete, digest-checked body or nothing), packet loss or slow links (the cut is clean), and a node-side refusal of uncommitted roots reached without the panel (covered by `cargo test`, above).
- The traffic failover mechanism itself (load balancer, VRRP, DNS) is outside Ployrix Gateway and is not tested here; test it in your environment with the gateways' `/readyz`.
