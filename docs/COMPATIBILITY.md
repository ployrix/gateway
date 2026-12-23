# Compatibility with what Ployrix uses from Traefik

Status: **implemented** (code and tests), **planned**.

| Feature Ployrix uses | Traefik | Ployrix Gateway |
|---|---|---|
| Host routing, exact | `Host()` | implemented |
| Wildcard hosts | `HostRegexp` / `*.` certificates | implemented (single label) |
| Path prefix routing on segment boundaries | `PathPrefix` + rule-length priority | implemented (explicit order: exact host, priority, longest prefix) |
| Host header passed through | default | implemented |
| HTTP to HTTPS redirect | `redirectScheme` | implemented (`redirect_https`, 301/302/307/308) |
| Static/uploaded certificates by SNI | file provider `tls.certificates` | implemented (checked against hosts and key) |
| Default certificate | `tls.stores.default` | implemented |
| Verified blue-green switch: readback | Traefik API `/api/http/services` | implemented (`GET /upstreams/{id}`) |
| Verified blue-green switch: verify entrypoint without middlewares | `ployrix-verify` entrypoint + header | implemented (header-gated route on loopback) |
| Hot reload without dropping connections | file provider watch | implemented (atomic snapshot; reload-under-load test: 0 failed requests) |
| Upstream by container name | Docker DNS | implemented (names resolved off the request path, refreshed) |
| ACME HTTP-01 | lego | implemented (feature `acme`) |
| ACME DNS-01 / wildcards through Ployrix's DNS | lego `httpreq` | implemented (`acme.dns_hook`) |
| Middlewares: stripPrefix, replacePath(Regex), redirectRegex, headers, basicAuth, ipAllowList, rateLimit | yes | implemented as typed middlewares and path rewrites (no regular expressions) |
| External `name@file` middlewares, admin dynamic files | yes | not planned: Traefik-specific; domains using them stay on Traefik |
| WAF hop with failover | `failover` + `healthCheck` services | implemented (upstream `fallback`) |
| Access log read by Ployrix (requests, traffic) | Traefik JSON | implemented (`--access-log-file`, Traefik's field names) |
| Health checks | service `healthCheck` | implemented (active and passive) |
| WebSocket | yes | implemented (HTTP/1.1 Upgrade) |
| HTTP/2 to clients | yes | implemented (ALPN h2) |
| gRPC to upstreams (HTTP/2 upstream) | `h2c` and `https` schemes | implemented (upstream `protocol: h2c`, or `h2` with `https://` targets) |
| HTTPS to upstreams | `https` scheme, `serversTransport` | implemented (`https://` targets, `upstreams[].tls`: authority, name, pins, client certificate); no counterpart of `insecureSkipVerify`: use `pins` or `ca` |
| HTTP/3 | yes | implemented (feature `http3`, off by default) |
| Kubernetes Gateway API | yes | implemented (feature `kubernetes`; see below) |
| Several nodes with ACME | Traefik's ACME store is single-node (Enterprise adds a distributed store) | challenge forwarding between nodes (`cluster.challenge_peers`) and certificate export (`GET /acme/certificates/{name}`); one node orders, the control plane copies |
| Tracing (OpenTelemetry) | OTLP gRPC/HTTP exporters, many span attributes | OTLP/HTTP protobuf traces with W3C trace context (feature `otel`); no gRPC exporter, no metrics or logs over OTLP |
| Prometheus metrics | yes | implemented (own metric names, see ARCHITECTURE.md) |

Ployrix refuses, rather than drops, any rule the gateway lacks (`IngressCapabilities::PLOYRIX_GATEWAY` in `crates/network/src/ingress.rs`).

## Kubernetes Gateway API

`ployrix-gateway-kubernetes` turns Gateway API objects into one gateway document plus status conditions; with the feature `kubernetes` the gateway runs its controller (`--kubernetes-controller <name>`), which watches the cluster, writes referenced TLS Secrets to its state directory (0600 files, only Secrets of its own Gateways) and writes status back. What it supports:

| Object | Supported | Refused (route or listener not accepted, with a reason) |
|---|---|---|
| GatewayClass | `controllerName` match; Accepted | |
| Gateway | listeners HTTP, HTTPS (Terminate, Secret certificates, cross-namespace with ReferenceGrant), TLS Passthrough, TCP; `allowedRoutes` (Same, All, Selector with labels and expressions; kinds); ports shared by listeners of one protocol with distinct host names | `spec.addresses`, UDP, TLS Terminate on `TLS` listeners, protocol and host conflicts on a port |
| HTTPRoute | path PathPrefix and Exact, exact header and query parameter matches, method matches, RequestHeaderModifier, ResponseHeaderModifier, RequestRedirect (scheme https, or host name and port; 301/302), URLRewrite path (ReplaceFullPath; ReplacePrefixMatch on prefix matches), weighted Service backends, cross-namespace backends with ReferenceGrant | regular expressions, RequestMirror, ExtensionRef, CORS, URLRewrite host name, redirect path changes, backend filters, rule timeouts |
| GRPCRoute | exact service/method matches, header matches, header modifiers; backends over h2c | regular-expression method matches, other filters |
| TLSRoute, TCPRoute | one rule, weighted backends; TLS by server name | more than one rule |

Backends: Services only (never `ExternalName`), addressed by their ready EndpointSlice addresses; `appProtocol: kubernetes.io/h2c` selects h2c. A rule whose backends do not resolve answers 500; one whose backends have no ready endpoints answers 503.

Differences from the specification, by design:
- A host name belongs to one namespace: the one whose route claimed it first (oldest route). Routes of other namespaces for that host, or for a wildcard covering it, are not accepted. This keeps tenants apart on a shared gateway.
- A route without host names (catch-all) falls through for unmatched paths of other hosts only within its own namespace: a host owned by another namespace answers 404 there.
- At most 32 ports for all Gateways together, and never the admin API's port; listeners beyond that are refused (`PortUnavailable`), the oldest Gateways first served.
- `*.example.com` matches exactly one label (`a.example.com`, not `a.b.example.com`).
- `RequestHeaderModifier.add` and `ResponseHeaderModifier.add` replace an existing value instead of appending.
- Unsupported matches and filters refuse the whole route instead of being ignored, so matching is never broader than written.

Controller behaviour:
- Nothing is applied until every watched kind has been listed once; until then the last known good document is served.
- A certificate the gateway cannot load (not a certificate, wrong key) is found before applying and left out with the rest applied; the listener reports `ResolvedRefs=False` and its port stays closed. Checks are cached by file content. One the check passes but the gateway still refuses (for example a host name it does not cover) is left out after a refused attempt. TLS Secrets over 256 KiB are left out.
- Status is written only when it differs, with the version read as a precondition (a concurrent change by another controller is re-read, never overwritten); several replicas compute the same status. `spec.addresses` is refused; Gateway `status.addresses` is not written.
- In this mode SIGHUP does not re-read `--config` (it is only the template for limits, resolver, cache and ACME); documents pushed to the admin API are replaced at the next change.
