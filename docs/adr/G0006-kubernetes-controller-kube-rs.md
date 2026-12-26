# ADR-G0006: Gateway API controller with kube-rs, behind a feature

**Status:** accepted, 2026-12-10

## Context
This makes the gateway a Kubernetes Gateway API implementation. It has to watch Gateway API objects, Services, EndpointSlices, TLS Secrets and Namespaces, and write status back. The gateway implements no HTTP or TLS itself (ADR-G0002) and should not implement a Kubernetes client either.

Options:
- **kube-rs (kube 5.2, k8s-openapi 0.29)**: the Rust Kubernetes client with watchers and reflectors; Ployrix's control plane already uses these exact versions with rustls on ring, so the two share a dependency set and an upgrade path.
- **A hand-written client over hyper**: fewer bytes, but list/watch with resource versions, bookmarks, relists after expiry, backoff, kubeconfig and in-cluster authentication would all be ours to get right.
- **A separate controller process** that renders documents for the gateway's admin API: keeps the gateway binary small but adds a second deployment, a second identity and a network hop for every change.

## Decision
- The translation (`ployrix-gateway-kubernetes`, module `translate`) is pure and has no Kubernetes dependency: it is tested without a cluster and could serve a separate controller later.
- The controller (module `controller`, crate feature `controller`) uses kube with `client`, `rustls-tls`, `ring`, `runtime` and k8s-openapi with `v1_33`, no default features. The gateway exposes it as its feature `kubernetes`, **off by default**; `--kubernetes-controller` is refused by builds without it.
- It runs in the gateway process and applies documents through `Gateway::apply`, the same validated path as the admin API.

## Measurements (2026-12-10, macOS arm64, release profile)
`cargo build --release -p ployrix-gateway [--features kubernetes]`:

| Features | Bytes | Added |
|---|---|---|
| default set (acme, hosting, compression, cache) | 5,872,656 | |
| default set + kubernetes | 9,928,480 | +4,055,824 (+69 %) |

The static Linux (aarch64 musl) binary built by `GATEWAY_FEATURES=kubernetes scripts/build-image.sh` is 10,698,856 bytes.

## Consequences
- Hosts that do not run Kubernetes pay nothing; Kubernetes images are built with the feature (about 4 MB more).
- kube and k8s-openapi move together with Ployrix's control plane; upgrades need `scripts/k8s-e2e.sh --in-cluster <image>`.
- The real-cluster test runs against K3s v1.33.4 with the Gateway API v1.2.1 standard CRDs bundled in that image; TLSRoute and TCPRoute (experimental channel) are covered by translation tests only.

## Revision (2026-12-24)
Releases carry a second image, `ghcr.io/ployrix/gateway:<version>-kubernetes`: the released features and `kubernetes`. It is 4.6 MB larger than the other one, which most installations have no use for, so the two stay apart. `deploy/kubernetes/ployrix-gateway.yaml` names it.
