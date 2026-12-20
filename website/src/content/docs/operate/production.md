---
title: Production checklist
description: "A checklist of what to check before you put the gateway on the public internet, with the command that proves each item."
---

Putting a gateway on the public internet means strangers will send it requests, some of them hostile. This page is a checklist of what to set up first, so the gateway is safe by default and you can see when it is not. Each item says why it matters and how to check it.

Use it before you go live, and again after a big change. At the end you will have a complete configuration that is safe to start from, and a list of commands that prove the important items. The installer sets up the items marked (installer). On a hand-made or container setup, check them yourself.

## A good starting configuration

This complete document puts a site behind HTTPS with a redirect from HTTP, overload protection, security headers, health checks, compression and automatic certificates. Replace the host name, the contact and the targets.

```json
{
  "version": 1,
  "listeners": [
    {"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
    {"name": "websecure", "address": "0.0.0.0:443", "protocol": "https"}
  ],
  "limits": {"protection": "standard", "max_connections": 20000},
  "security_headers": {"profile": "standard"},
  "upstreams": [{
    "id": "app", "tenant": "me",
    "targets": [{"address": "10.0.0.5:8080"}, {"address": "10.0.0.6:8080"}],
    "health_check": {"path": "/health"},
    "passive_health": {"max_failures": 5, "ejection_seconds": 30}
  }],
  "routes": [
    {"id": "to-https", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
     "action": {"type": "redirect_https"}},
    {"id": "site", "tenant": "me", "listeners": ["websecure"], "hosts": ["example.com"],
     "middlewares": {"compress": true},
     "action": {"type": "forward", "upstream": "app"}}
  ],
  "acme": {
    "directory_url": "https://acme-v02.api.letsencrypt.org/directory",
    "agree_to_terms": true,
    "contact": ["mailto:ops@example.com"],
    "storage_dir": "/var/lib/ployrix-gateway/acme",
    "certificates": [{"name": "site", "hosts": ["example.com"]}]
  }
}
```

What this does: `limits.protection: standard` sets sensible overload limits (see [Limits](/configure/limits/)). `max_connections` bounds the total number of open connections. A proxied connection holds two file descriptors (the client's and the upstream's), so the process's open-file limit must be at least `2 × max_connections + 256` (here 40,256); see [Tuning](/operate/tuning/#open-files). `security_headers` adds browser protections. The health checks take a broken backend out of rotation. Check it:

```bash
ployrix-gateway --check-config gateway.json
ployrix-gateway-admin doctor --config gateway.json --no-host
```

Expected: `gateway.json: ok (2 listeners, 2 routes, 1 upstreams, 0 certificates)`, and a Doctor report with no critical finding. ACME certificates are not counted at this point.

## Release and accounts

- [ ] **Verify the release** before installing it. See [Installation](/install/). Never use `--allow-unsigned` on a production server.
- [ ] **Run as unprivileged accounts** (installer). The gateway keeps only `CAP_NET_BIND_SERVICE`. Never run it as root. In a container, use a non-root user and drop all capabilities but that one. Check: `ps -o user= -C ployrix-gateway` prints `ployrix-gateway`, not `root`.
- [ ] **Keep the systemd sandbox** (installer). Check it with `systemd-analyze security ployrix-gateway ployrix-gateway-admin`. A drop-in that loosens a unit shows up there.

## Network

- [ ] **Open only 80 and 443** to the world, and `443/udp` if you use HTTP/3. Check from another machine: `nmap -p 1-65535 your.server` shows only those ports. The admin API and the panel must not appear.
- [ ] **Keep the admin API private.** Use loopback or a Unix socket (installer: a socket). If it must be reached from another machine, use mutual TLS. `/healthz`, `/readyz` and `/metrics` answer without a token on every address the listener is bound to.
- [ ] **Keep the panel on loopback**, or behind the gateway's TLS with `--public-url https://...`. Use two-factor sign-in or passkeys for owners.
- [ ] **`trusted_proxies` names only your own proxies**, per listener. Leave it empty when clients connect directly. `0.0.0.0/0` is refused unless `trust_all_peers` is set, which is right only when nothing but the proxy can reach the listener.

## Secrets

- [ ] **Admin token in a file** of at least 32 characters, readable only by the accounts that need it. Not on the command line, not in an environment variable. Installer: `/etc/ployrix-gateway/admin-token`.
- [ ] **Credential files** (admin token, DNS provider tokens, the DNS hook password, OTLP headers) are regular files of at most 64 KiB with mode `0600`. The gateway warns otherwise.
- [ ] **Key files** readable only by the gateway's account. State directory mode `0700`.

## Containers and Kubernetes

- [ ] **Docker labels:** use a read-only socket proxy pinned by digest, with `--docker-allow-host`. Never give the socket to a gateway on a host where untrusted users can start containers.
- [ ] **Kubernetes:** the controller's service account can list every TLS Secret of the cluster. Give it its own namespace. See [Kubernetes](/install/kubernetes/).
- [ ] **Health checks from outside:** the image has a built-in check for the default admin address. Check `/readyz` from your load balancer.

## Operations

- [ ] **Validate before you apply:** `ployrix-gateway --check-config`, and Doctor. See [Doctor](/operate/doctor/).
- [ ] **Back up** the panel data and keep `admin.key` apart from the backups. See [Backup](/manage/backup/).
- [ ] **Updates:** set an update source or run the new installer's `upgrade` on a routine. Watch the repository's security advisories.
- [ ] **Watch:** `/metrics`, the access log, `journalctl -u ployrix-gateway -u ployrix-gateway-admin`, and certificate expiry.
- [ ] **Overload protection:** consider `"limits": {"protection": "standard"}`. See [Limits](/configure/limits/).

## How to read the checks

| Mark | Meaning |
|---|---|
| (installer) | The installer already did it. Verify, do not redo. |
| Check: | A command whose output proves the item. |

If an item does not apply (no containers, no Kubernetes), skip it. Do not skip the network and secret items.

## Known limits

- Volumetric DDoS protection is out of scope. Use your network provider's.
- Breached-password checks use an online range service by default. On a server without outbound access, set `--breached-passwords off` or a local mirror.

Source: [PRODUCTION.md](https://github.com/ployrix/gateway/blob/main/docs/PRODUCTION.md).
