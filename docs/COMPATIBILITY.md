# Compatibility with what Ployrix uses from Traefik

Status: **implemented** (code and tests), **planned**.

| Feature Ployrix uses | Traefik | Ployrix Gateway |
|---|---|---|
| Host routing, exact | `Host()` | implemented |
| Wildcard hosts | `HostRegexp` / `*.` certificates | implemented (single label) |
| Path prefix routing on segment boundaries | `PathPrefix` + rule-length priority | implemented (explicit order: exact host, priority, longest prefix) |
| Path expressions | `PathRegexp` | implemented (`path_regex`; as close as the text it begins with) |
| Host header passed through | default | implemented |
| The application's own host | `passHostHeader: false` | implemented (`Host` in the route's `request_headers`) |
| HTTP to HTTPS redirect | `redirectScheme` | implemented (`redirect_https`, 301/302/307/308) |
| Static/uploaded certificates by SNI | file provider `tls.certificates` | implemented (checked against hosts and key) |
| Default certificate | `tls.stores.default` | implemented |
| Verified blue-green switch: readback | Traefik API `/api/http/services` | implemented (`GET /upstreams/{id}`) |
| Verified blue-green switch: verify entrypoint without middlewares | `ployrix-verify` entrypoint + header | implemented (header-gated route on loopback) |
| Hot reload without dropping connections | file provider watch | implemented (atomic snapshot; reload-under-load test: 0 failed requests) |
| Upstream by container name | Docker DNS | implemented (names resolved off the request path, refreshed) |
| ACME HTTP-01 | lego | implemented (feature `acme`) |
| ACME DNS-01 / wildcards through Ployrix's DNS | lego `httpreq` | implemented (`acme.dns_hook`) |
| Middlewares: stripPrefix, replacePath(Regex), redirectRegex, headers, basicAuth, ipAllowList, rateLimit | yes | implemented as typed middlewares and path rewrites (no regular expressions in rewrites) |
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
| Gateway | listeners HTTP, HTTPS (Terminate, Secret certificates, cross-namespace with ReferenceGrant), TLS Passthrough, TCP; `allowedRoutes` (Same, All, Selector with labels and expressions; kinds); ports shared by listeners of one protocol with distinct host names | `spec.addresses`, `spec.tls` (client certificates of visitors, and the gateway's own towards applications), `tls.frontendValidation`, UDP, TLS Terminate on `TLS` listeners, protocol and host conflicts on a port |
| HTTPRoute | path PathPrefix, Exact and RegularExpression (the whole path), header matches (Exact and RegularExpression, the whole value), exact query parameter matches, method matches, RequestHeaderModifier, ResponseHeaderModifier, RequestRedirect (scheme, host name, port and path; 301, 302, 307, 308; without a scheme that of the request, and then the listener's port), URLRewrite (host name; path with ReplaceFullPath, or ReplacePrefixMatch on prefix matches), RequestMirror (one per rule, whole percents), CORS, `timeouts`, `retry`, weighted Service backends, cross-namespace backends with ReferenceGrant | regular expressions for query parameters, ExtensionRef, redirects with status 303 or that change nothing, backend filters, CORS with `*` and credentials, more than 4 retries or other codes than 429 and 500-599, timeouts over 1h |
| GRPCRoute | exact and regular-expression service/method and header matches, header modifiers; backends over h2c | other filters |
| TLSRoute, TCPRoute | one rule, weighted backends; TLS by server name | more than one rule |
| BackendTLSPolicy (v1, v1alpha3) | Services, one port by `sectionName`; `caCertificateRefs` to ConfigMaps (`ca.crt`), `wellKnownCACertificates: System`, `hostname`; the older of two for one Service counts, one for a port before one for the Service; status per Gateway | authorities from Secrets, `subjectAltNames` without the host name itself; backends of one rule with different settings (the route) |

Backends: Services only (never `ExternalName`), addressed by their ready EndpointSlice addresses; `appProtocol: kubernetes.io/h2c` selects h2c. A rule whose backends do not resolve answers 500; one whose backends have no ready endpoints answers 503.

Differences from the specification, by design:
- A host name belongs to one namespace: the one whose route has it already, and among new ones the oldest route. Routes of other namespaces for that host, or for a wildcard covering it, are not accepted. This keeps tenants apart on a shared gateway.
- What is served stays: a listener keeps its port, host name and certificate, and a route its host names (without one, its matches on the port, or the whole port for TCP and TLS), when an older Gateway or route is changed to ask for them. It stays also while it cannot be served for a time (a Secret is missing, a filter is not supported), as long as the listener or route still asks for it. The controller reads what each has from the statuses it wrote, the condition `ployrix.dev/Serves` (`HTTPS on port 443 for www.example.com with Secret shop/tls (ployrix.dev/gateway)`; `False` with the reason `Kept` while it is not served), so every replica decides the same, also after a restart. Give tenants no right to write `gateways/status` or the `status` of routes. A listener that changes its port, protocol or host name counts as new. One that changes its Secret keeps both; of several listeners with one Secret for a name, those that still ask for it come first, and one that asks for another waits. A ReferenceGrant that is withdrawn stops the listener, but gives its name to nobody: take the host name out of the listener, or delete it, to free it. Visitors of a route see the certificate of the listener they arrive at, or a closer one of the route's own namespace or its Gateway's. That of a listener elsewhere for the same name, or for a wildcard above it, is not shown there; the listener says so in its condition `Programmed`. With `--kubernetes-no-status` nothing is remembered: age alone decides. A name nobody has yet goes to the first who asks, so let only those create Gateways who may have certificates for any free name.
- A route without host names (catch-all) falls through for unmatched paths of other hosts only within its own namespace: a host owned by another namespace answers 404 there, on every HTTP and HTTPS port, also while the route that has it cannot be served. On an HTTP port, a catch-all route that only redirects to HTTPS at the same name (`RequestRedirect` with `scheme: https` and nothing else that changes the address) answers for every host, where the host's own routes take nothing.
- One namespace may make up to 25,000 routes of the gateway (one for each match of a rule and listener), 12,500 upstreams and 2,500 TCP and TLS routes, a quarter of what the gateway holds. Its host names, counted once for each port they are served on, may be 500,000 together: 250,000 names on two ports. A route over that is not accepted, with the reason in its status; those before it, and those of other namespaces, are served.
- TLSRoutes and TCPRoutes that want a server name another one already has on a port get their other names only; the older route keeps it. One certificate Secret serves at most 10,000 host names; a listener over that is not accepted. Neither keeps other routes or namespaces from being served.
- A listener with `tls.options` is not accepted: they are settings of another gateway (client certificates, TLS versions), and leaving them out without a word would weaken it.
- Path and header expressions (`RegularExpression`) of one namespace may use 4 MiB of memory, those of all together 32 MiB; the time to prepare them is limited in the same way. A route over that is not accepted (the oldest first served); the others are served. After many expressions of a namespace that are refused or do not fit, its younger routes with expressions are refused without being looked at.
- When the controller may not read BackendTLSPolicies, or the cluster does not have them, plain HTTP goes on and each Gateway says so in the condition `ployrix.dev/BackendTLSPolicy`. Permissions and kinds added later are noticed within five minutes.
- At most 32 ports for all Gateways together, and never the admin API's port; listeners beyond that are refused (`PortUnavailable`): those served already come first, then the oldest Gateways. So is one on a port the gateway cannot listen on (something else has it): the others are served, and the port is tried again every minute.
- `*.example.com` matches exactly one label (`a.example.com`, not `a.b.example.com`).
- `timeouts` end when the response starts; its body has the gateway's idle limit (five minutes without a byte), so a long download is not cut off.
- A copy of a request (RequestMirror) never carries credentials (`Authorization`, `Cookie`, API keys), carries a body of a known length up to 64 KiB (a request with a larger one is not copied), and at most 32 are in flight for a rule.
- `retry` repeats GET, HEAD and OPTIONS without a body only, within the gateway's retry budget.
- A Service whose BackendTLSPolicy cannot be followed (an authority is missing, a field is not supported) is not reached: the rule answers 500, never without TLS. TCPRoute and TLSRoute pass bytes on and do not look at the policy.
- `RequestHeaderModifier.add` and `ResponseHeaderModifier.add` replace an existing value instead of appending.
- Unsupported matches and filters refuse the whole route instead of being ignored, so matching is never broader than written.

Controller behaviour:
- Nothing is applied until every watched kind has been listed once; until then the last known good document is served.
- A certificate the gateway cannot load (not a certificate, wrong key) is found before applying and left out with the rest applied; the listener reports `ResolvedRefs=False` and its port stays closed. Checks are cached by file content. A certificate that is not valid for the host name of a listener closes that listener only (`InvalidCertificateRef`); others that use the same Secret stay. TLS Secrets over 256 KiB are left out.
- TLS Secrets of one namespace may use 8 MiB, those of all together 32 MiB. Those already in use come before new ones, small ones first, so one that grows takes no room from the others; new ones go by age; a listener whose Secret is over that is not served and says so.
- Status is written only when it differs, with the version read as a precondition (a concurrent change by another controller is re-read, never overwritten); several replicas compute the same status. `spec.addresses` is refused; Gateway `status.addresses` is not written.
- In this mode SIGHUP does not re-read `--config` (it is only the template for limits, resolver, cache and ACME); documents pushed to the admin API are replaced at the next change.
