# Production readiness (standalone gateway and admin panel)

What has been proven, how, and what still needs a public server before a
release is called production-ready. Status as of 2026-12-12, branch
`feature/gateway-standalone-admin`. Nothing here has been published.

## Verified locally

| Area | Evidence |
|---|---|
| Proxy, TLS, routing, load balancing, health checks, retries, limits | `cargo test --workspace` (gateway, config, kubernetes, admin, installer); failure injection over real sockets; six fuzz targets ([IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md)) |
| Stability under load | 30 min soak, 64 connections, reload every 20 s: 143.7 M requests, 0 errors, memory flat 5.1–8.8 MiB ([BENCHMARKS.md](BENCHMARKS.md)) |
| Reload safety | invalid documents never interrupt traffic (`invalid_configurations_never_interrupt_traffic`); restart with a broken file serves the last known good document (`scripts/systemd-test.sh`) |
| ACME | HTTP-01 and DNS-01 (hook, and the Cloudflare and Hostinger APIs against fakes) against Pebble, with wildcards, renewal, failed orders and concurrent orders (`tests/acme_pebble.rs`); the other provider APIs and acme-dns against fakes; `rfc2136` against a real PowerDNS (`scripts/rfc2136-e2e.sh`); HTTP-01 issue, reuse, renewal and recovery against Let's Encrypt **staging** on a public test server (2026-12-16); TLS-ALPN-01 against Pebble, on an `https` listener without port 80 and on a `tcp` listener. |
| systemd unit | real systemd 255: dynamic user, `CAP_NET_BIND_SERVICE` only, system call filter, reload, drain (`scripts/systemd-test.sh`) |
| Installer | real systemd, arm64 and amd64 (emulated): install, health, socket permissions, no secret in units or logs, panel crash leaves traffic alone, backup and restore, refused reinstall, upgrade, repair, failed install rolled back, uninstall (`scripts/installer-e2e.sh`, 15 checks each) |
| Unix socket upstreams | HTTP/1.1 and h2c targets `unix:/path` with balancing, health checks, metrics (`tests/unix_upstream.rs`); the panel's public route uses one, so only the gateway can vouch for a client address |
| Admin panel | owner setup with a one-time token, TOTP and passkeys, recovery codes, roles, scoped API tokens, CSRF, sessions, audit, versioned configuration with rollback, guard against exposing host files ([admin/THREAT_MODEL.md](admin/THREAT_MODEL.md), `crates/admin/tests/api.rs`); exercised in a browser against the real backend |
| Releases | static musl binaries for amd64 and arm64 (gateway, admin, installer), CycloneDX SBOMs, signed manifest, `SHA256SUMS`; `scripts/verify-release.sh` checks a folder; the installer carries the release public key and installs or upgrades only from a folder whose manifest that key signed and whose programs match the manifest, and refuses a downgrade without `--allow-downgrade` |
| Dependencies | `cargo audit` and `cargo deny` clean (one documented, non-applicable advisory; MPL-2.0 allowed for the passkey crates only) |

## Needs a public server (not done yet)

These cannot be proven on a laptop; they are the first things to run on
the server you provide, in this order:

1. Install from a signed release folder with the installer; check the panel through an SSH tunnel.
2. Let's Encrypt production issuance (staging HTTP-01 issue, renewal and recovery are done, see above). TLS-ALPN-01 has been tried only against Pebble.
3. DNS-01 with a real provider account and a wildcard certificate against Let's Encrypt staging (for example Hostinger, one of the supported providers; needs a temporary token).
4. SMTP delivery of password-reset and security mails through a real mail server.
5. Passkeys from a real device (the tests use a software authenticator; the local browser has none).
6. Done 2026-12-16 on a dedicated VPS with pinned cores against NGINX, Traefik and Caddy (raw data: [bench/results/2026-12-16-final-vps/](../bench/results/2026-12-16-final-vps/)).
7. A 24 h soak with real certificates and periodic reloads; restart and reboot survival. (A 120-minute soak with fault injection on the release candidate passed on the VPS; raw data: [bench/results/2026-12-16-gwisoak-1797452950.jsonl](../bench/results/2026-12-16-gwisoak-1797452950.jsonl).)

## Operating checklist

- Keep the panel on loopback or behind TLS with `--public-url https://…`; passkeys need a host name.
- Open only 80 and 443 to the world; the gateway's admin API is a Unix socket and has no TCP port.
- Run by hand or under another supervisor, the gateway's TCP admin API (`--admin`, default `127.0.0.1:9901`) needs `--admin-token-file` on any address that is not loopback and refuses to start without it; add `--admin-tls-cert`, `--admin-tls-key` and `--admin-client-ca` there so the token does not travel in clear.
- Behind a load balancer or CDN, list its addresses in the listener's `trusted_proxies`. `0.0.0.0/0` or `::/0` is refused unless the listener also sets `trust_all_peers`, which is only right when nothing but the balancer can reach the listener.
- Files that hold credentials (the admin token, DNS provider tokens, the DNS hook password, catalog tokens, OTLP headers) must be regular files of at most 64 KiB; keep them at mode 0600 (the gateway warns otherwise).
- With Docker or catalog labels and ACME: labelled services share 60 certificate orders an hour (one service at most 10 of them); a first start with more labelled HTTPS services than that issues the rest in the following hours (`GET /providers`, `docker.acme_orders`).
- Backups: automatic in the panel, or `ployrix-gateway-admin backup create` (sealed); keep the key file apart from the backups ([admin/BACKUP.md](admin/BACKUP.md)).
- Upgrades: from the panel's System page once an update source (release URL and key) is set (`ployrix-gateway-installer update-source`), or by hand: run the new release's installer with `upgrade` (it verifies the folder's signature and hashes first and refuses an older release). Either way, if the new version is not healthy, the previous binaries are restored and restarted.
- Alerts: set up mail or a webhook in the panel (Settings, Alerts) and send a test; watch one site from outside too, the panel cannot report its own death ([admin/MANAGE.md](admin/MANAGE.md#alerts)).
- Watch: `/metrics` (Prometheus), the access log (`/var/log/ployrix-gateway/access.log`), `journalctl -u ployrix-gateway -u ployrix-gateway-admin`, certificate expiry in the panel.

## Hardening checklist

What the installer sets up is marked "installer"; check the rest yourself,
above all on a hand-made or container setup.

- [ ] **Release verified** before it is installed: `scripts/verify-release.sh
  <folder> --public-key <key>` or the official installer, which does it by
  itself ([SECURITY.md](../SECURITY.md), "Verifying a release"). No
  `--allow-unsigned` on a production server.
- [ ] **Unprivileged accounts** (installer): the gateway and the panel run
  as their own system accounts; the gateway keeps only
  `CAP_NET_BIND_SERVICE`, the panel no capability. Never run either as
  root; in a container, set a non-root user and drop all capabilities but
  that one.
- [ ] **systemd sandbox** (installer): `NoNewPrivileges`, read-only system
  (`ProtectSystem=strict`), no home, private `/tmp` and devices, a
  system-call filter, only the address families in use. Check with
  `systemd-analyze security ployrix-gateway ployrix-gateway-admin
  ployrix-gateway-host`; a drop-in that loosens a unit shows up there. The
  root service that carries out the panel's host requests
  (`ployrix-gateway-host`) keeps two capabilities, may write only the
  installation's own paths and reaches the network on loopback only
  ([admin/INSTALLER.md](admin/INSTALLER.md)).
- [ ] **Admin API on loopback or a Unix socket** (installer: a socket). If
  it must be reachable from another machine, give it mutual TLS
  (`--admin-tls-*`), never a plain TCP address: `/healthz`, `/readyz` and
  `/metrics` answer without a token wherever the listener is bound.
- [ ] **Admin token in a file**, 32 characters or more, readable only by
  the accounts that need it (`--admin-token-file`; installer:
  `/etc/ployrix-gateway/admin-token`, 0640 `root:ployrix-gateway`; 0600
  when only the gateway reads it). Not on the command line, not in an
  environment variable, not in an image layer.
- [ ] **`trusted_proxies` names only your own proxies or load balancers**,
  by address or narrow range, per listener. Empty when clients connect
  directly. A range that covers clients lets them choose their own address
  for allow lists, rate limits and the access log; the proxy in front must
  overwrite `X-Forwarded-*`, not pass a client's values on
  ([SECURITY.md](SECURITY.md), "Trusted proxies").
- [ ] **Panel on loopback or behind the gateway's TLS** with
  `--public-url https://…`; two-factor sign-in or passkeys for owners.
- [ ] **Only 80 and 443 open** to the world (and 443/udp with HTTP/3).
- [ ] **Docker labels**: through a read-only socket proxy pinned by digest,
  with `--docker-allow-host`; never the socket itself on a host that
  untrusted users can start containers on ([DOCKER.md](DOCKER.md)).
- [ ] **Kubernetes**: the controller's service account can list every TLS
  Secret of the cluster. Its own namespace, no other workload in it, no
  `create` on pods or `pods/exec` there for anyone but cluster operators
  (`deploy/kubernetes/ployrix-gateway.yaml` explains what is granted and
  why).
- [ ] **Key files** (certificates, tokens of route sources) readable only
  by the gateway's account; the state directory 0700.
- [ ] **Health checks** (`/healthz`, `/readyz`): the container image checks
  itself with `ployrix-gateway --healthcheck` on a plain or socket admin
  listener ([DOCKER.md](DOCKER.md), "Health checks"); watch it from outside
  as well.
- [ ] **Updates**: an update source with the release key
  (`ployrix-gateway-installer update-source`), or a routine of running the
  new installer's `upgrade`; watch the repository's security advisories.

## Known limits

- Every release so far is a beta (`0.1.0-beta.N`).
- "Connect to Ployrix Platform" in the installer only explains the agent path.
- Breached passwords: checked online through a k-anonymity range service (Have I Been Pwned by default; only 5 hex digits of the SHA-1 leave the server). On a server without outbound access set `--breached-passwords off` (or a local mirror); if the service cannot be reached, passwords stand on the local rules and that is logged and audited.
- Volumetric DDoS protection is out of scope; use the network provider's.
