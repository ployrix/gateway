---
title: Kubernetes Ingress
description: "Serve your cluster's Ingress objects with Ployrix Gateway: class, HTTPS, the ingress-nginx annotations it takes over, and what differs."
---

An Ingress is the older and still most common way to say "this host name goes to that Service" in Kubernetes. Ployrix Gateway serves Ingress objects as they are, and understands the annotations of ingress-nginx, so you can move without rewriting them. It does not need the Gateway API for this.

Use this page if your applications already have Ingresses. For new ones, `Gateway` and `HTTPRoute` can do more: see [Kubernetes](/install/kubernetes/). Both work side by side.

## Install

```bash
kubectl apply -f deploy/kubernetes/ployrix-gateway.yaml
```

On a cluster without the Gateway API the command ends with `no matches for kind "GatewayClass"`. Everything else was applied, and Ingresses work.

The manifest creates an `IngressClass` named `ployrix`. An Ingress chooses it with `ingressClassName: ployrix`. The old annotation `kubernetes.io/ingress.class: ployrix` works too. To have Ingresses without a class served as well, make it the default class before you create them:

```bash
kubectl annotate ingressclass ployrix ingressclass.kubernetes.io/is-default-class=true
```

## An Ingress with HTTPS

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop
  namespace: apps
spec:
  ingressClassName: ployrix
  tls:
    - hosts: [shop.example.com]
      secretName: shop-tls
  rules:
    - host: shop.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend: {service: {name: shop, port: {number: 80}}}
```

The certificate comes from the Secret, as cert-manager writes it. Requests over HTTP are led to HTTPS (`308`) for host names that `tls` names. The paths below `/.well-known/acme-challenge` stay on HTTP, so a certificate can be issued and renewed.

While the Secret is missing, the host does not answer over HTTPS, and HTTP still leads there. The page is never shown without encryption instead.

## Check that it works

```bash
kubectl -n apps get ingress shop
kubectl -n apps describe ingress shop
```

`ADDRESS` is filled in when the Ingress is served. If it is not, or not completely, `describe` shows a `Warning` with the reason, for example `annotations that are not supported, and the Ingress is not served without what they ask for: auth-url`. The addresses are those of the gateway's LoadBalancer Service. If yours is reached at others, name them with `--kubernetes-address` in the Deployment (it can be repeated).

## Annotations

All of these work with the prefix `nginx.ingress.kubernetes.io/` or `ployrix.dev/`. If both are there, `ployrix.dev/` counts.

| Annotation | What it does |
|---|---|
| `ssl-redirect` | HTTP leads to HTTPS. On by default where `tls` names the host. |
| `force-ssl-redirect` | The same, also for the Ingress's hosts that `tls` does not name. Nothing answers there until they have a certificate. |
| `rewrite-target`, `use-regex` | The path is a regular expression; `$1` to `$9` are its parts. |
| `app-root` | `/` leads to this path. |
| `backend-protocol` | `HTTP`, `HTTPS`, `GRPC` or `GRPCS`. TLS needs a BackendTLSPolicy, which says how the certificate is checked. |
| `proxy-body-size` | Largest request body, `8m` for example; `0` is no limit. |
| `proxy-connect-timeout`, `proxy-read-timeout` | Seconds. |
| `allowlist-source-range`, `whitelist-source-range`, `denylist-source-range` | Networks that may or may not ask. |
| `limit-rps`, `limit-rpm`, `limit-burst-multiplier` | Requests per second or minute for each visitor. |
| `enable-cors` and the `cors-*` ones | Other websites may ask from the browser. |
| `affinity: cookie`, `session-cookie-name`, `session-cookie-max-age` | A visitor stays with one pod. |
| `upstream-hash-by` | Requests with the same `$remote_addr`, `$uri`, `$request_uri`, `$http_…`, `$cookie_…` or `$arg_…` go to the same pod. |
| `upstream-vhost`, `x-forwarded-prefix` | The `Host` and `X-Forwarded-Prefix` the application gets. |

Settings for how NGINX does its work, such as `proxy-buffering` or `proxy-next-upstream`, have no effect here and do no harm. For the few that are about security, `ssl-ciphers` for example, an Event says that the gateway decides this itself.

**Everything else refuses the Ingress.** That includes `auth-url`, `auth-type`, `configuration-snippet`, `canary` and annotations of other controllers. An Ingress that asks for a sign-in the gateway would leave out would be open to everybody. The hosts and paths of a refused Ingress answer `503`, also when another Ingress of the same host has a broader path: `/` of one never shows what `/admin` of the other was to protect. A path the gateway cannot read closes more of the host, not less. Remove the annotation, or use what the gateway has instead, for example an HTTPRoute.

## What differs from ingress-nginx

- **Closest path first.** Paths that are regular expressions are ordered by the fixed text they begin with, not by their length. They have an effect on their own Ingress only; with ingress-nginx one `use-regex` changes all paths of the host.
- **A host belongs to one namespace.** The first Ingress or route that has it keeps it, also when an older one of another namespace is changed to ask for it, or when others grow until there is not enough room for all. An Ingress of the same namespace can add paths.
- **One certificate for a host.** If one Ingress of a namespace has `tls` for a host, all of them serve it over HTTPS.
- **No made-up certificate.** ingress-nginx answers over HTTPS with a certificate of its own where none is set. Here such a host answers over HTTP only.
- **A Gateway's listener comes first.** If you also use the Gateway API and a listener names a host, only the namespaces its `allowedRoutes` lets in can serve that host on its port, also before the listener has its certificate. A namespace that already served the host there keeps it, on the ports it had. One that has it because the listener lets it loses it when the Gateways of the listener's namespace leave it out, and a wildcard also when they leave it out of a name below it; a listener another namespace makes later cannot take it away. An Ingress of another namespace for a wildcard over that name (`*.example.com` over `login.example.com`) is refused. The same goes for a wildcard over a host that another namespace has. If the refused Ingress was to protect something and its namespace also serves a site for every host, that site answers for the other names below the wildcard; an Event says so.
- **`tls` without `secretName`** uses the certificate a Gateway has for the host, if that Gateway allows the namespace.
- **Limits count in each replica.** `limit-rps` counts in each gateway pod by itself, as with ingress-nginx.
- **Memory decides how much fits.** The manifest's 512 MiB are enough for about 120,000 host names in few Ingresses, 26,000 paths, or 14,000 Ingresses with a host each; about half of that with both HTTP and HTTPS. Services with many pods and long address lists count too. One namespace gets at most half; when it is not enough for all, the namespaces get equal parts. An Ingress that has no room is refused with an Event, and its hosts go to nobody else. Raise the memory limit of the pod for more.
- A Service that does not exist answers `503`.

## Who may do what

- Whoever may create Ingresses with this class can take any host name that nobody has yet. Limit that with an admission policy if your namespaces do not trust each other, and limit how many objects each may create with a ResourceQuota (`count/ingresses.networking.k8s.io`, and the same for Services, EndpointSlices and Secrets): they take memory in the gateway even when they are refused.
- The gateway writes down which Ingress has which host in the ConfigMap `ployrix-gateway-ingress` in its own namespace. Let nobody else change it. If you delete it, the oldest Ingress for each host gets it at the next start. It has room for tens of thousands of similar hosts of a namespace. If one has more, the hosts that others ask for too are written first, and the log says how many Ingresses have no room.
- It writes the status of Ingresses and Events about them. It changes nothing else in your namespaces.

## If it does not work

| Symptom | Likely cause |
|---|---|
| No `ADDRESS` and no `Warning` | The class is not `ployrix`, or the LoadBalancer Service has no address yet. |
| `404` | No path matches, or another namespace has the host (`describe` it). |
| `503` | The Ingress is refused (`describe` it), or its Service does not exist or has no ready pod. |
| HTTPS fails, HTTP redirects | The Secret is missing or its certificate is not for this host. `describe` says which. |
| No Ingress is served after an update | The ClusterRole is older than the gateway. Apply the current manifest. |
