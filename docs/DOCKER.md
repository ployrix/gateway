# Routing Docker containers by their labels

For standalone use (no Ployrix): the gateway reads the running containers from the Docker Engine API and routes those that ask for it by label, like Traefik's Docker provider. It is in the released programs and images (cargo feature `docker`) and off unless `--docker` is given. Ployrix never turns it on: under Ployrix the routes come from the control plane, and Ployrix refuses `ployrix.gateway.*` labels in tenant Compose files.

## Quick start (Compose)

```yaml
services:
  gateway:
    image: ghcr.io/ployrix/gateway:0.1.0-beta.2
    command: ["--docker", "tcp://docker-proxy:2375", "--docker-network", "web",
              "--docker-allow-host", "*.example.com",
              "--email", "you@example.com", "--state-dir", "/var/lib/ployrix-gateway"]
    ports: ["80:80", "443:443"]
    cap_add: [NET_BIND_SERVICE]
    volumes: ["gateway-state:/var/lib/ployrix-gateway"]
    networks: [web, docker-api]
  docker-proxy:                         # read-only Docker API: see "Docker access"
    # Pinned by digest: see "Pinning the socket proxy".
    image: tecnativa/docker-socket-proxy@sha256:1f5038b54f06c3e18422902cf00ba21803d1c97805aae032e5e6673d532d3459  # v0.5.0
    environment: { CONTAINERS: 1, NETWORKS: 1, EVENTS: 1, POST: 0 }
    volumes: ["/var/run/docker.sock:/var/run/docker.sock:ro"]
    networks: [docker-api]
  app:
    image: your-app:1.0   # any container that serves HTTP
    labels:
      ployrix.gateway.enable: "true"
      ployrix.gateway.hosts: app.example.com
    networks: [web]
networks:
  web: { name: web }                    # --docker-network matches the real name; Compose would prefix it
  docker-api: { internal: true }
volumes:
  gateway-state: {}
```

`app.example.com` gets a Let's Encrypt certificate and a redirect from HTTP. Scale it (`docker compose up --scale app=3`) and the replicas share the traffic. The routes, and any refused container with its reason, are in `GET /providers` on the admin API.

Without Compose, on the host: `ployrix-gateway --docker unix:///var/run/docker.sock`. With the socket mounted into the gateway's container instead of a proxy, the container needs the socket's group (`group_add: ["<gid of /var/run/docker.sock>"]`). Wildcard names (`*.apps.example.com`) need DNS-01: declare the certificate in the file (`acme.certificates` with `"challenge": "dns-01"` and `acme.dns_provider` for Cloudflare, or `acme.dns_hook`) and label the container `tls=file`; certificates are chosen by name, so the container's route is served with it.

## Labels

Only containers with `ployrix.gateway.enable=true` are read. Every other `ployrix.gateway.*` key must be one of these; an unknown key or a bad value refuses the whole container (it is reported, never half-routed). Keys are lower case with underscores between words (`strip_path`, `max_connections`); dots separate a key from its sub-key (`cache.ttl`, `response_headers.<Name>`).

| Label | Value | Default |
|---|---|---|
| `enable` | `true` | required |
| `hosts` | comma-separated host names, up to 16; `*.example.com` needs `tls=off` or `tls=file` | required |
| `port` | the container port | the only exposed TCP port |
| `path` | path prefix, e.g. `/api` | whole host |
| `path_regex` | A regular expression the path must match too, such as `^/users/[0-9]+$` | none |
| `strip_path` | `true`: the prefix is removed before forwarding | `false` |
| `tls` | `auto`: HTTPS with ACME when every host is a public name, else plain HTTP; `acme`; `file` (a certificate of `--config`); `off` | `auto` |
| `priority` | -10000 to 10000 | 0 |
| `network` | the Docker network to reach the container on | `--docker-network`, else its only network |
| `scheme` | `https`: the container itself speaks TLS. Its certificate is checked, so it needs `server_name` or `pins` | `http` |
| `server_name` | with `scheme=https`: the name its certificate is for, signed by an authority the system trusts | none |
| `pins` | with `scheme=https`: comma-separated `sha256:<64 hex digits>` fingerprints of the only certificates accepted, for a self-signed one | none |
| `health_path` | active health check path, e.g. `/healthz` | passive checks only |
| `compress` | `true` | `false` |
| `allow` | comma-separated IPs or CIDRs allowed in | everyone |
| `deny` | comma-separated IPs or CIDRs refused with 403, even if `allow` has them | nobody |
| `rate_limit` | `<per second>` or `<per second>/<burst>` per client | none |
| `basic_auth` | comma-separated `user:<bcrypt hash>` (in Compose write `$` as `$$`) | none |
| `request_headers.<Name>` / `response_headers.<Name>` | value to set (empty removes) | none |
| `cache` | `static`: browser cache policy for static assets (CONFIGURATION.md, `browser_cache` preset `static`) | none |
| `optimize` | `wordpress`: the WordPress browser cache preset (assets under `/wp-content` and `/wp-includes`, `?ver=` as a version; pages are not cached); wins over `cache=static` | none |
| `protection` | `off`, `standard` or `adaptive`: the protection profile of the container's route and upstream (CONFIGURATION.md, "Protection profiles") | the file's `limits.protection` |
| `max_connections` | 0 to 1000000: requests at once toward the container (its upstream's `limits.max_connections`; 0 off) | the profile's, else none |
| `max_queue` | 0 to 1000000: requests that may wait for one of those places (`limits.max_queue`); needs `max_connections` or a profile | the profile's, else 0 |
| `security` | `disabled`, `standard` or `strict`: the security header profile of the container's route (`middlewares.security_headers`, CONFIGURATION.md). `custom` is refused: set single headers with `response_headers.<Name>` | the file's `security_headers`, else none |
| `cache.ttl` | lifetime of unversioned assets: seconds or `30d`, `12h`, `90m`, `600s`, at most `365d`; needs `cache` or `optimize` | `30d` |

Example for a WordPress container:

```yaml
labels:
  - "ployrix.gateway.enable=true"
  - "ployrix.gateway.hosts=blog.example.com"
  - "ployrix.gateway.optimize=wordpress"
  - "ployrix.gateway.cache.ttl=30d"
```

becomes `"middlewares": {"browser_cache": {"preset": "wordpress", "ttl_seconds": 2592000}}` on the container's route. The proposed `ployrix.cache=static` form maps to `ployrix.gateway.cache=static` (one prefix for every gateway label); the response cache, compression and the other values of the web acceleration plan are not labels yet.

All keys carry the `ployrix.gateway.` prefix. Containers of one Compose service (`com.docker.compose.project` + `service`) are one upstream; their labels must agree, otherwise the later ones are refused.

## Which route wins

1. `--config` / `--proxy` always win. A container naming one of their hosts is refused.
2. Between containers, the oldest service (by creation time, then name) keeps a host; a later container naming it is refused with one sentence in `GET /providers` and the log (`host app.example.com is already used by <older container or service>`). When the older one stops, the next one takes the host at the next sync.
3. Refusals never stop the others: the gateway keeps serving everything valid.

Docker is read at start, on every container or network event (bursts are combined, 300 ms), every 60 s, and when the event stream has been quiet for 2 minutes (it is reopened, which also notices a dead connection). Every request has a 15 s limit. If Docker cannot be reached, the last routes stay live and it retries with backoff (1 s to 30 s). SIGHUP re-reads `--config` and merges it again. `PUT /config` on the admin API is refused (409) while labels drive the routes.

## Keeping other containers out

Labels are not authenticated: whoever can start a container on the host can set `ployrix.gateway.*`, and also copy another service's `com.docker.compose.*` labels to join its upstream. Treat everyone who can start containers as able to route.

- `--docker-allow-host example.com` / `--docker-allow-host '*.apps.example.com'` (repeatable): the only names containers may claim; others are refused. This is the setting that bounds what a container can take, and the recommended one on any shared host.
- `--docker-network web` and `--docker-constraint key=value` choose which containers are read (hygiene, not a trust boundary: a container can join the network or copy the label).
- A container route for a host the file does not name is matched before the file's catch-all (`*`) route.

## Swarm services

`--docker-swarm` reads Swarm services instead of containers (the endpoint must be a manager). Labels go under `deploy.labels` in a stack file (`--label` on `docker service create`), not on the containers:

```yaml
services:
  shop:
    image: nginx:alpine
    networks: [web]
    deploy:
      replicas: 3
      labels:
        ployrix.gateway.enable: "true"
        ployrix.gateway.hosts: shop.example.com
        ployrix.gateway.port: "80"
networks:
  web:
    driver: overlay
    attachable: true
```

- Each service is one target: its virtual IP on the network (`--docker-network web`, or its only network); Swarm spreads the requests over the tasks. Services in `dnsrr` endpoint mode have no virtual IP and are refused (`endpoint mode dnsrr has no virtual IP to route to; use endpoint mode vip`). With `--docker-network`, a labelled container that is not on that network is listed as refused too (`not on network <name>, the network the gateway reads (--docker-network)`) and logged once.
- The gateway must be on that overlay network: as a service of the same stack, or a container on an `attachable` network.
- A service scaled to 0 replicas keeps its route; requests to it fail until a task runs (the virtual IP answers nothing).
- The gateway also reads `GET /services` and `GET /networks` (a socket proxy needs `SERVICES=1 NETWORKS=1`). Read at start, on service events and every 60 s, like containers. `scripts/swarm-e2e.sh <image>` checks routing, a label change and removal in a disposable Docker-in-Docker swarm.

For Consul and Nomad, see CATALOGS.md.

## Discovery in the panel and the label builder

The management panel's **Containers** page (terminal: the Containers screen;
command line: `ployrix-gateway container list`) shows what this provider
reads, within its scope (`--docker-network`, `--docker-constraint`): name,
Compose project and service, networks and addresses, TCP ports, and whether
the container opted in with `ployrix.gateway.enable=true`. Environment
variables, commands, mounts and other labels are never shown, and the admin
panel never connects to Docker itself: it reads the gateway's provider
report (`GET /providers`).

Listing exposes nothing. Two ways to route a container, both explicit:

- **Route a domain** opens the domain wizard with the container's address
  (`name:port`, which resolves when the gateway shares a user-defined
  network with it, or `address:port`). Nothing is applied until you apply
  the plan; the container is not touched.
- **Labels** writes the `ployrix.gateway.*` labels for your choices as a
  Compose `labels:` list and as `docker run --label` arguments
  (`POST /api/v1/containers/labels`). Text only: the container runs
  unchanged until you recreate it with the labels yourself
  (`docker compose up -d`).

## Docker access

The gateway only reads: `GET /containers/json` and `GET /events`, and with `--docker-swarm` `GET /services` and `GET /networks`. Docker's socket, however, grants root on the host to whoever can write to it, so prefer not to give the gateway the socket itself:

- **Recommended:** a socket proxy that allows only these reads (`tecnativa/docker-socket-proxy` with `CONTAINERS=1 NETWORKS=1 EVENTS=1 POST=0`, as above) on an internal network, and `--docker tcp://docker-proxy:2375`.
- **Pinning the socket proxy.** The proxy stands between the gateway and a root-equivalent socket, so run an image you chose, not whatever `:latest` points to today. The example names the digest the registry gave for release v0.5.0 on 2026-12-22 (amd64 and arm64); it was looked up, not reviewed by us. To use another release: take the digest of the release you reviewed from the registry (the index digest covers amd64 and arm64):

  ```bash
  docker buildx imagetools inspect tecnativa/docker-socket-proxy:<release tag> | grep '^Digest:'
  # or, after a pull: docker image inspect --format '{{index .RepoDigests 0}}' tecnativa/docker-socket-proxy:<release tag>
  ```

  and write `image: tecnativa/docker-socket-proxy@sha256:<that digest>`. Renew it deliberately (read the changes, then update the digest), never by pulling a moving tag.
- **Remote daemon:** `--docker tcp://host:2376 --docker-tls-ca ca.pem --docker-tls-cert cert.pem --docker-tls-key key.pem` (TLS 1.2+ through rustls; the daemon's certificate must name `host`).
- **Socket:** `--docker unix:///var/run/docker.sock`. Mounting it `:ro` does not stop API writes; the gateway needs the socket's group, which is root-equivalent. Plain `tcp://` to a public address is logged as a warning: anyone on the path could change the labels.

## Health checks

The image is `FROM scratch`: the gateway and nothing else, no shell and no
HTTP client. The gateway therefore probes itself:

```text
ployrix-gateway --healthcheck [--ready] [--admin <addr> | --admin-socket <path>]
```

asks the admin API of the running gateway for `GET /healthz` once, within
3 s, and exits 0 when the answer is 200 and 1 otherwise (one line on
standard error says why). It reads no configuration and no state directory
and needs no token. Without a flag it asks `127.0.0.1:9901`, the default
admin address. It speaks plain HTTP or the Unix socket; an admin API with
TLS (`--admin-tls-cert`) asks for a client certificate and is not probed
this way: add `--admin-socket` to the gateway and probe the socket.

The image declares this as its `HEALTHCHECK` (every 30 s, 5 s limit, three
failures in a row make the container `unhealthy`), which fits the image's
default command (`--admin 127.0.0.1:9901`). `/healthz` says the process is
up and answering; whether a configuration is being served is `/readyz`,
which `--healthcheck --ready` asks instead. When the container is started with another admin
address, say so in the check, or turn it off where there is no admin
listener it could reach (`--admin off` without a socket):

```yaml
services:
  gateway:
    image: ghcr.io/ployrix/gateway:0.1.0-beta.2
    command: ["--config", "/etc/ployrix-gateway/gateway.json",
              "--state-dir", "/var/lib/ployrix-gateway",
              "--admin", "off", "--admin-socket", "/run/gateway/admin.sock"]
    healthcheck:
      test: ["CMD", "/ployrix-gateway", "--healthcheck",
             "--admin-socket", "/run/gateway/admin.sock"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 10s
      # or, with no admin listener at all:  disable: true
```

On Kubernetes the image's `HEALTHCHECK` is ignored. The admin API is bound
to loopback inside the pod, where the node cannot reach it, so the manifest
(`deploy/kubernetes/ployrix-gateway.yaml`) uses exec probes:

```yaml
livenessProbe:
  exec:
    command: ["/ployrix-gateway", "--healthcheck"]
  periodSeconds: 10
  timeoutSeconds: 5
  failureThreshold: 6
readinessProbe:
  exec:
    command: ["/ployrix-gateway", "--healthcheck", "--ready"]
  periodSeconds: 5
  timeoutSeconds: 5
  failureThreshold: 6
```

Keep the admin address private either way: bind it to loopback, a socket
or the container's address on an internal network (`--admin <address>:9901`
with `--admin-token-file`), never publish the port.

`restart: unless-stopped` (or a Swarm restart policy) restarts a gateway
that exits; it does not notice one that is up and unready, which is what
the probe is for.

## Binary size

The feature adds no dependency (the client uses the gateway's hyper and rustls). See CHANGELOG.md for the measured size.

## Client addresses behind published ports

Ports published with `-p 80:80 -p 443:443` reach the gateway through Docker.
With Docker's NAT rules (rootful Docker, `iptables` on, and for IPv6
`ip6tables` on, the default since Docker 27) the gateway sees each client's
own address. Through Docker's userland proxy it sees one address (the
proxy's) for every client instead:

- rootless Docker (its port driver forwards through a proxy);
- `"iptables": false` (every published port goes through the proxy);
- IPv6 clients while `ip6tables` is off (Docker before 27 unless set) on a
  host with a public IPv6 address.

Everything keyed on the client address then applies to all those clients
together: `max_connections_per_client` (256 by default) would refuse
unrelated visitors once 256 connections are open, and access logs, IP
allow lists, country filters and per-client rate limits see the proxy.
Ployrix's `install.sh --gateway` and `switch-proxy.sh --to gateway` check the
daemon (`/etc/docker/daemon.json`, `dockerd`'s flags, `docker info`, the
server version) and, when addresses are shared, turn the per-client
connection limit off in the routing document they make
(`PLOYRIX_GATEWAY_MAX_CONNECTIONS_PER_CLIENT=0`) and print a warning. Turning
it off rather than raising it: any fixed number is either an outage under
normal load or no protection, while the listener's `max_connections`, the
route and upstream limits and the timeouts still bound one client's share.
To keep per-client limits, give the gateway real addresses: set
`"ip6tables": true` (and `"ipv6": true` where IPv6 is used) or
`"userland-proxy": false` in `/etc/docker/daemon.json`, or run rootful
Docker; then remove the line and restart Ployrix. A gateway run on the host
network (`--network host`) or behind a load balancer that sends the PROXY
header (a trusted proxy) sees real addresses too.

