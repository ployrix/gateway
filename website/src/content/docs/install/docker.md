---
title: Docker and Compose
description: "Run the gateway as a container, route other containers by labels, keep untrusted containers out, use Swarm, and check health."
---

A container is a packaged program that runs isolated from the rest of the server. Docker runs containers, and Compose describes several of them in one file. This page shows how to run the gateway itself as a container, and how it can find your other containers by reading labels (small notes you attach to a container) and route traffic to them without a configuration file.

Use it when your applications already run in Docker. At the end you have a gateway container with HTTPS in front of a labelled application. Words used here: [route](/start/concepts/#host-path-and-route), [upstream](/start/concepts/#upstream-and-target). If you want the installer to do this for you, see [Install on a server](/guides/install-server/).

## A complete Compose file

This starts the gateway, a read-only Docker socket proxy and one application. Replace `you@example.com`, the host names, and the proxy digest (see [Docker access](#docker-access)).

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
  docker-proxy:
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
  web: { name: web }
  docker-api: { internal: true }
volumes:
  gateway-state: {}
```

The network is named `web` on purpose: Compose adds the project name to a network name otherwise (`myproject_web`), and `--docker-network web` must match the real name, or the gateway finds no container. What this does: the gateway reads the running containers through the proxy, sees that `app` asked for `app.example.com`, gets a Let's Encrypt certificate for it and redirects HTTP to HTTPS. Scale it with `docker compose up --scale app=3` and the replicas share the traffic. The `docker-api` network is internal, so the proxy is not reachable from outside. Check what the gateway found.

The routes, and any container that was refused with its reason, are listed at `GET /providers` on the admin API. The admin API is on the gateway container's loopback, and `/providers` needs a token: without `--admin-token-file` it answers `403`. Add `"--admin-token-file", "/run/admin-token"` to the command, mount the file (`./admin-token:/run/admin-token:ro`, readable by user `65532`) and make it as described in [The admin API listener](/manage/admin-api/). The image has no `curl` or shell, so call the API from a second container that shares the gateway's network namespace:

```bash
docker run --rm --network container:<gateway container> -v "$PWD/admin-token:/t:ro" \
  curlimages/curl -s -H "Authorization: Bearer $(cat admin-token)" http://127.0.0.1:9901/providers
```

## The image

Every release has one for `linux/amd64` and `linux/arm64`: `ghcr.io/ployrix/gateway:<version>`. To build it yourself, from the `gateway/` folder of the repository:

```bash
docker build -f Dockerfile.source -t ployrix-gateway .
```

The image is `FROM scratch`. It holds the binary and the CA bundle for ACME. It runs as user `65532` and exposes ports 80 and 443. For HTTP/3 publish UDP as well: `-p 443:443/udp`. Its default command is:

```text
--config /etc/ployrix-gateway/gateway.json --state-dir /var/lib/ployrix-gateway --admin 127.0.0.1:9901
```

Add features with a build argument (they are added to the defaults):

```bash
docker build -f Dockerfile.source --build-arg FEATURES=release,kubernetes -t ployrix-gateway .
```

## Run it

```bash
docker run -d --name gateway -p 80:80 -p 443:443 --cap-add NET_BIND_SERVICE \
  -v /etc/ployrix-gateway:/etc/ployrix-gateway:ro -v gateway-state:/var/lib/ployrix-gateway \
  ghcr.io/ployrix/gateway:<version>
```

- Reload: `docker kill -s HUP gateway`.
- Stop with time to drain: `docker stop -t 45 gateway`.

To try a first site without a configuration file, give the image the quick start flags instead of a file. The image keeps the ACME account and certificates in `/var/lib/ployrix-gateway`, so mount a volume there to keep them when the container is recreated:

```bash
docker run -d --name gateway -p 80:80 -p 443:443 --cap-add NET_BIND_SERVICE \
  -v gateway-state:/var/lib/ployrix-gateway \
  ghcr.io/ployrix/gateway:<version> \
  --proxy example.com=<host:port of your application> --email ops@example.com --acme-staging
```

Put your own domain in place of `example.com`, and drop `--acme-staging` once it works, to get a certificate that browsers trust. In a container `127.0.0.1` is the container itself: name the application's container (both on one Docker network), or `host.docker.internal:<port>` for a program on the machine (on Linux with `--add-host host.docker.internal:host-gateway`). The log says at the start which application does not answer.

A folder of files needs no application at all. Mount it and name it:

```bash
docker run -d --name gateway -p 8080:8080 -v "$PWD/public:/srv/www:ro" \
  ghcr.io/ployrix/gateway:<version> --proxy :8080=/srv/www
```

The repository also has `deploy/docker/compose.yaml`. It runs the image read-only with all capabilities dropped except `NET_BIND_SERVICE`. It mounts the `deploy/examples` folder read-only, not a single file (many editors save by replacing the file, and a container that has the old file mounted keeps reading the old content), and picks `minimal.json` with `--config`.

Before you start it, change the address under `targets` in `deploy/examples/minimal.json`. It is `127.0.0.1:8080`, which in a container is the container itself, so the gateway would answer everything with `503`. Write `<service>:<port>` for an application that you add to the Compose file, or `host.docker.internal:<port>` for a program on the machine. That program must listen on more than its own `127.0.0.1`. Then:

```bash
docker compose -f deploy/docker/compose.yaml up -d
curl -i http://localhost/
```

## Route containers with labels

With `--docker <endpoint>` the gateway reads running containers and routes those with `ployrix.gateway.enable=true`.

```yaml
services:
  app:
    image: your-app:1.0   # any container that serves HTTP
    labels:
      ployrix.gateway.enable: "true"
      ployrix.gateway.hosts: app.example.com
```

All labels start with `ployrix.gateway.`. Names are lower case with underscores. At most 16 host names. `*.example.com` needs `tls=off` or `tls=file`. Containers of one Compose service (same project and service name) are one upstream, and their labels must agree.

| Label | Meaning |
|---|---|
| `enable` | `true` to opt in. Required. |
| `hosts` | Comma-separated host names. Required. |
| `port` | The container port. Default: the only exposed TCP port. |
| `path` | A path prefix. Default: the whole host. |
| `path_regex` | A regular expression the path must match too, for example `^/users/[0-9]+$`. |
| `strip_path` | `true` removes the prefix before forwarding. |
| `tls` | `auto` (default), `acme`, `file` or `off`. |
| `scheme` | `https` if the container itself speaks TLS. It also needs `server_name` or `pins`. Default: `http`. |
| `server_name` | With `scheme=https`: the name in the container's certificate, from a public authority. |
| `pins` | With `scheme=https`: `sha256:` and the fingerprint of the container's self-signed certificate. |
| `health_path` | Path for an active health check, for example `/healthz`. Default: passive checks only. |
| `priority` | -10000 to 10000. Default 0. Higher wins when routes overlap. |
| `network` | The Docker network to reach the container on. Default: `--docker-network`, else its only network. |
| `compress` | `true` turns on compression. |
| `allow` | Comma-separated IPs or CIDRs allowed in. Default: everyone. |
| `deny` | Comma-separated IPs or CIDRs refused with `403`, even if `allow` has them. |
| `rate_limit` | `<per second>` or `<per second>/<burst>` per client. |
| `basic_auth` | Comma-separated `user:<bcrypt hash>`. In Compose write each `$` as `$$`. |
| `request_headers.<Name>`, `response_headers.<Name>` | The value to set. An empty value removes the header. |
| `cache` | `static`: the static browser-cache preset. |
| `optimize` | `wordpress`: the WordPress browser-cache preset. Wins over `cache=static`. |
| `cache.ttl` | Lifetime of unversioned assets: seconds or `30d`, `12h`, `90m`, `600s`; at most `365d`. Needs `cache` or `optimize`. Default `30d`. |
| `protection` | `off`, `standard` or `adaptive`: overload profile of the container's route and upstream. |
| `max_connections`, `max_queue` | Requests at once toward the container, and how many may wait (0 to 1,000,000). |
| `security` | `disabled`, `standard` or `strict`: the security-header profile. `custom` is refused. |

A container with an unknown label or a bad value is refused as a whole and reported in `GET /providers` on the admin API: it is never half-routed. The full label table is in [DOCKER.md](https://github.com/ployrix/gateway/blob/main/docs/DOCKER.md).

### Which route wins

1. A route from `--config` or `--proxy` always wins. A container that names one of its hosts is refused.
2. Between containers, the oldest service keeps a host. A later container naming it is refused, with one sentence in `GET /providers` and the log: `host app.example.com is already used by <older container>`. When the older one stops, the next one takes the host.
3. A refusal never stops the others.

Docker is read at start, on every container or network event, every 60 seconds, and again after a quiet event stream. If Docker cannot be reached, the last routes stay live and the gateway retries (1 s to 30 s apart).

### Keep other containers out

Labels are not authenticated. Anyone who can start a container can set them. Limit what containers may claim:

```bash
ployrix-gateway --docker unix:///var/run/docker.sock \
  --docker-allow-host '*.example.com' --docker-network web \
  --email ops@example.com --state-dir /var/lib/ployrix-gateway
```

- `--docker-allow-host` is repeatable and bounds the names containers may take. It is the recommended setting on any shared host.
- `--docker-network` and `--docker-constraint <label>=<value>` choose which containers are read.

### Docker access

The Docker socket gives root on the host to whoever can write to it. The Compose file above uses a read-only socket proxy on an internal network and `--docker tcp://docker-proxy:2375`. The proxy is set to allow only reading (`POST: 0`): containers and events for this page, and also networks for Swarm. Pin its image by digest, not by tag (`docker pull tecnativa/docker-socket-proxy`, then `docker inspect --format '{{index .RepoDigests 0}}' ...`). If you mount the socket directly into the gateway's container, the container needs the socket's group: `group_add: ["<gid of /var/run/docker.sock>"]`. Wildcard names (`*.apps.example.com`) need DNS-01: declare the certificate in the file ([HTTPS and certificates](/configure/tls-acme/)).

Routes in `--config` or from `--proxy` always win over labels. While labels drive the routes, `PUT /config` on the admin API is refused with 409.

### Swarm services

`--docker-swarm` reads Swarm services instead of containers (the endpoint must be a manager). Put labels under `deploy.labels`, not on the containers:

```yaml
services:
  shop:
    image: your-shop:1.0   # any container that serves HTTP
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

Each service is one target: its virtual IP on the network (Swarm adds the stack name to the network name: `<stack>_web`), so adding or removing replicas changes nothing in the gateway. The gateway must be on that overlay network. Services in `dnsrr` mode have no virtual IP and are refused (`endpoint mode dnsrr has no virtual IP to route to; use endpoint mode vip`); use `vip`. A labelled container that is not on the network named by `--docker-network` is listed as refused, naming that network. A socket proxy needs `SERVICES=1 NETWORKS=1` for this.

### Containers in the panel

With the admin panel, the Containers page shows what this provider sees, which containers are routed, and which were refused and why. A label builder there writes the `ployrix.gateway.*` labels for your choices. On the command line: `ployrix-gateway container list`.

Consul and Nomad services work the same way with tags: see [CATALOGS.md](https://github.com/ployrix/gateway/blob/main/docs/CATALOGS.md).

## Health check

The image has no shell, so the gateway checks itself:

```bash
ployrix-gateway --healthcheck [--ready] [--admin <addr> | --admin-socket <path>]
```

It asks `GET /healthz` of the running gateway once, within 3 seconds. It exits `0` on a 200 answer and `1` otherwise. Without a flag it asks `127.0.0.1:9901`.

The image declares this as its `HEALTHCHECK` (every 30 s, 5 s limit, three failures make the container `unhealthy`). If you start the container with another admin address, give the same address to the check in Compose:

```yaml
healthcheck:
  test: ["CMD", "/ployrix-gateway", "--healthcheck", "--admin-socket", "/run/gateway/admin.sock"]
  interval: 30s
  timeout: 5s
  retries: 3
```

`/healthz` says the process is up. `/readyz` says a configuration has been applied. A TLS admin listener cannot be probed this way.

## Client addresses

Ports published with `-p` can hide client addresses. With Docker's userland proxy (rootless Docker, `"iptables": false`, or IPv6 clients while `ip6tables` is off) every client looks like one address, and the per-client connection limit (256 by default) then applies to all of them together. See [DOCKER.md](https://github.com/ployrix/gateway/blob/main/docs/DOCKER.md#client-addresses-behind-published-ports) for the fixes.

## Hardening the container

`deploy/docker/compose.yaml` in the repository shows the recommended settings: a read-only root file system, user `65532`, all capabilities dropped except `NET_BIND_SERVICE`, `no-new-privileges`, and a `stop_grace_period` of 45 seconds so connections drain on stop.

## If it does not work

| Symptom | Likely cause |
|---|---|
| A container is not routed | The label `enable` is not exactly `"true"` (quote it in YAML), or `hosts` is missing or outside `--docker-allow-host`. See `GET /providers` for the reason. |
| `502` for a labelled container | The gateway is not on the container's network, or `port` is wrong. |
| The gateway cannot read Docker | The proxy lacks `CONTAINERS=1` (the `403` is shown as `last_error` in `GET /providers`), or the socket group is missing. For Swarm it also needs `SERVICES=1 NETWORKS=1`. |
| Every client has the same address | See [Client addresses](#client-addresses) above. |
| A change of the configuration through the API is refused with `409` | Labels drive the routes: change the labels. |
