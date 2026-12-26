---
title: Kubernetes
description: "Run the gateway as a Kubernetes Gateway API controller, route with Gateway and HTTPRoute objects, and understand what it is allowed to read."
---

Kubernetes runs your containers on a cluster of servers. The Gateway API is its standard way to say "this host name goes to that service": you write `Gateway` and `HTTPRoute` objects, and a controller turns them into real routing. Ployrix Gateway is such a controller; its image is `ghcr.io/ployrix/gateway:<version>-kubernetes`. It watches the cluster, builds one gateway document from the objects, and writes the status back, so `kubectl` shows whether a route is accepted.

If your applications have `Ingress` objects, the gateway serves those too: see [Kubernetes Ingress](/install/kubernetes-ingress/).

Use this page if your applications run on Kubernetes and you want this gateway as the entry point. At the end you have the controller installed and one site routed. You need `kubectl` access to a cluster. Words used here: [route](/start/concepts/#host-path-and-route), [upstream](/start/concepts/#upstream-and-target).

## Install

The Gateway API CRDs (standard channel) must be installed. The controller was checked with release v1.2.1:

```bash
kubectl apply -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.2.1/standard-install.yaml
```

`TLSRoute` and `TCPRoute` from the experimental channel (`experimental-install.yaml` of the same release) are used when present; without them the controller logs that they are not served and goes on.

The manifest names the released image, `ghcr.io/ployrix/gateway:<version>-kubernetes`. Apply it:

```bash
kubectl apply -f deploy/kubernetes/ployrix-gateway.yaml
```

The manifest creates a namespace, a service account, RBAC, a `GatewayClass` and an `IngressClass` named `ployrix`, a ConfigMap for [Ingresses](/install/kubernetes-ingress/#who-may-do-what), a Deployment (2 replicas), a PodDisruptionBudget and a LoadBalancer Service. The GatewayClass uses the controller name `ployrix.dev/gateway`. The pods run:

```text
--kubernetes-controller ployrix.dev/gateway --state-dir /var/lib/ployrix-gateway --admin 127.0.0.1:9901 --log-format json
```

## A Gateway and a route

This needs a namespace `apps` with a Service `shop` on port 80.

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: web
  namespace: apps
spec:
  gatewayClassName: ployrix
  listeners:
    - name: http
      port: 80
      protocol: HTTP
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: shop
  namespace: apps
spec:
  parentRefs: [{name: web}]
  hostnames: [shop.example.com]
  rules:
    - backendRefs: [{name: shop, port: 80}]
```

Each Gateway listener port is opened in the pod. The Service in the manifest must list the ports your Gateways use (80 and 443 by default).

## What the controller is allowed to do

The ClusterRole grants:

- `get`, `list` and `watch` on Gateway API objects, Ingresses, IngressClasses, Services, Namespaces and EndpointSlices.
- `get`, `list` and `watch` on ConfigMaps. It watches their names only and reads those a BackendTLSPolicy names as an authority.
- `patch` on the status of Gateway API objects and Ingresses, and `create` and `patch` on Events, which say what is wrong with an Ingress. In its own namespace it may also `patch` the ConfigMap `ployrix-gateway-ingress`. Nothing else is written.
- `list` and `watch` on **Secrets of the whole cluster**.

The last point matters. A Gateway or Ingress in any namespace may name a TLS Secret, and RBAC cannot grant "only TLS Secrets" for a cluster-wide watch. The controller asks the API server for `kubernetes.io/tls` Secrets only and keeps only those named by its own Gateways and Ingresses. But the service account's token could list every Secret. Treat it like a cluster-admin credential for secrets:

- Keep the gateway in its own namespace, with no other workload.
- Let nobody but cluster operators create pods or use `pods/exec` there.
- Give `create` on Gateways only to namespaces you trust.

## What is supported

| Object | Supported | Refused, with a reason in the status |
|---|---|---|
| GatewayClass | `controllerName` match. | |
| Gateway | Listeners HTTP, HTTPS (Terminate, with Secret certificates, cross-namespace with a ReferenceGrant), TLS Passthrough and TCP. `allowedRoutes`. | `spec.addresses`, `spec.tls` and `tls.frontendValidation` (client certificates), UDP (the listener is refused with `UDP listeners are not supported; use HTTP, HTTPS (TLS mode Terminate), TLS (TLS mode Passthrough) or TCP`), TLS Terminate on `TLS` listeners, port or host conflicts. |
| HTTPRoute | Path `PathPrefix`, `Exact` and `RegularExpression` (which must match the whole path), header matches (exact, or a regular expression for the whole value), exact query parameter and method matches, request and response header modifiers, redirects, path rewrites, `CORS`, `RequestMirror`, `timeouts`, `retry`, weighted Service backends. | Regular expressions for query parameters, `ExtensionRef`, backend filters, CORS for `*` with credentials. |
| GRPCRoute | Service and method matches, exact or by regular expression, header matches, backends over h2c. | Other filters. |
| TLSRoute, TCPRoute | One rule, weighted backends. | More than one rule. |
| BackendTLSPolicy | HTTPS to a Service, its certificate always checked (see below). | Authorities from Secrets, `subjectAltNames` without the host name itself. |

Backends are Services only (not `ExternalName`), addressed by their ready endpoints. `appProtocol: kubernetes.io/h2c` selects h2c. A rule whose backends do not resolve answers `500`. One whose backends have no ready endpoint answers `503`.

## HTTPS to your applications

By default requests go from the gateway to the pods without encryption. A BackendTLSPolicy turns on HTTPS for a Service and says how its certificate is checked. You need Gateway API 1.4 (`v1`), or the experimental CRDs of 1.2 or 1.3 (`v1alpha3`).

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: BackendTLSPolicy
metadata: {name: shop-tls, namespace: apps}
spec:
  targetRefs: [{group: "", kind: Service, name: shop}]
  validation:
    hostname: shop.apps.svc
    caCertificateRefs: [{group: "", kind: ConfigMap, name: shop-authority}]
```

`hostname` is the name the certificate must be for. The ConfigMap holds the authority's certificate under `ca.crt`, in the same namespace. For a certificate of a public authority write `wellKnownCACertificates: System` instead of `caCertificateRefs`.

If the policy cannot be followed, for example because the ConfigMap is missing, requests get `500`. They are never sent without TLS. `kubectl -n apps describe backendtlspolicy shop-tls` says why.

## Check that it works

```bash
kubectl get gatewayclass ployrix
kubectl -n apps get gateway web
kubectl -n apps describe httproute shop
```

`kubectl get gatewayclass` shows `ACCEPTED True` and `kubectl get gateway` shows `PROGRAMMED True`; the `Accepted` condition of the Gateway and of the route is in the `describe` output (or in `.status`). If a route is refused, `describe` names the reason, for example `rules[0]: filter ExtensionRef is not supported`. A route to a Service that does not exist is accepted with `ResolvedRefs=False` (`BackendNotFound`). Then send a request:

```bash
curl -H 'Host: shop.example.com' http://<service external address>/
```

## Uninstall

Delete your Gateways and routes first if you want them gone, then the controller:

```bash
kubectl delete -f deploy/kubernetes/ployrix-gateway.yaml
```

This removes the namespace, the Deployment, the Service, the RBAC, the GatewayClass and the IngressClass. Gateways, routes and Ingresses you created stay in the cluster, with the last status the controller wrote (it is not cleared). The Gateway API CRDs stay too; deleting them (`kubectl delete -f <the standard-install.yaml you applied>`) deletes every Gateway and route with them.

## Behavior to know

- A host name belongs to the namespace whose route has it already; among new routes the oldest gets it. Routes of other namespaces for that host are not accepted.
- What is served stays: an older Gateway or route that is changed later takes no port, host name or certificate from one that is served, nor while that one is broken for a time (its Secret is missing, for example). The controller reads this from the statuses it writes, so give tenants no right to write `gateways/status` or the `status` of routes.
- Unsupported route matches or filters refuse the whole route. They are never ignored.
- `externalTrafficPolicy: Local` is set so clients keep their addresses.
- `SIGHUP` does not re-read `--config` in this mode. The file is only a template for limits, resolver, cache and ACME.
- At most 32 ports for all Gateways together, and never the admin API's port. Listeners beyond that are refused (`PortUnavailable`); those served already come first, then the oldest Gateways.
- `*.example.com` matches exactly one label.
- `timeouts` count until the response starts, so a long download is not cut off. `0s` turns a limit off.
- `RequestMirror` copies never carry cookies, `Authorization` or API keys. Bodies up to 64 KiB are copied; a request with a larger one is not.
- `retry` repeats only GET, HEAD and OPTIONS.
- Nothing is applied until every watched kind was listed once. Until then the last good document is served. If that takes more than 2 minutes the reason is logged and the start is tried again; without a last good document the pod stays not ready until then.
- A TLS Secret that cannot be loaded leaves that listener closed with `ResolvedRefs=False`. TLS Secrets over 256 KiB are left out.
- Several replicas compute the same status, and a change by another controller is re-read, never overwritten.
- A route in another namespace is accepted only if the Gateway listener's `allowedRoutes` lets that namespace in (the default is the Gateway's own namespace).

The supported objects and fields are listed in [COMPATIBILITY.md](https://github.com/ployrix/gateway/blob/main/docs/COMPATIBILITY.md). Security notes: [SECURITY.md](https://github.com/ployrix/gateway/blob/main/docs/SECURITY.md).

## If it does not work

| Symptom | Likely cause |
|---|---|
| The Gateway stays `Pending` | `gatewayClassName` is not `ployrix`, or the CRDs are missing. |
| A route is not accepted | It uses something refused above, or another namespace already owns the host. |
| `404` for a host | The route's `parentRefs` or `allowedRoutes` do not match. |
| Nothing listens on a port | The Service does not list that port. |
| `500` | A backend does not exist, or its BackendTLSPolicy cannot be followed. `describe` the route and the policy. |
| `503` | The Service has no ready endpoints. With a BackendTLSPolicy: the pod's certificate is not for `hostname` or not from the authority. |
| The pods do not become ready | The cluster cannot be read. The log says why (`Kubernetes controller could not start`): the API server does not answer, the RBAC of the manifest is not applied, or the CRDs are missing. |
