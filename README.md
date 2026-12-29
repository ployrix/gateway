# Ployrix Gateway

[![Release](https://img.shields.io/github/v/release/ployrix/gateway?include_prereleases&label=release)](https://github.com/ployrix/gateway/releases) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](https://github.com/ployrix/gateway/blob/main/LICENSE) [![CI](https://img.shields.io/github/actions/workflow/status/ployrix/gateway/ci.yml?branch=main&label=CI)](https://github.com/ployrix/gateway/actions/workflows/ci.yml)

Ployrix Gateway is a reverse proxy, TLS terminator, ACME client and PHP/static web host in one small static Rust binary, with an optional web admin panel and installer. It exists because routing, certificates and caching in front of a handful of servers should not need a 50 MiB runtime and a page of configuration: one line starts a site with automatic HTTPS, and every configuration change is validated and applied whole or not at all, so a bad edit never interrupts traffic.

## Features
- Reverse proxy over HTTP/1.1, HTTP/2 and HTTP/3, load balancing, health checks, path rewrites, header rules, rate and connection limits, WebSocket, and TCP and UDP services (TLS passed through or ended here).
- Automatic HTTPS: ACME HTTP-01 and DNS-01 (Cloudflare, DigitalOcean, Hetzner, deSEC, Gandi, Vultr, Linode, Porkbun, Hostinger and Route 53, your own name server through signed updates, acme-dns for any other provider, or a hook), wildcard certificates, hot-reloaded certificates, post-quantum key exchange. HTTPS to the applications too, with the certificate checked.
- Atomic configuration: an immutable snapshot replaced in one step; invalid documents, certificates or listeners are refused before they reach traffic. `--check-config` validates offline.
- Access control per route: basic auth, sign-in services such as Authelia and Authentik (forward auth), OpenID Connect, LDAP directories, JWT and API keys, client certificates (mutual TLS), IP allow and deny lists, CORS. Whole networks (ASN), countries and lists of known bad addresses can be blocked.
- Routing by host, path (also by regular expression), method, header and query; sticky sessions by cookie; slow or failing targets get less traffic by themselves.
- Static files and PHP (FastCGI), response compression, a page cache with purge and WordPress/WooCommerce presets.
- Routes from Docker labels, Swarm, Consul and Nomad, or Kubernetes (Gateway API and Ingress).
- Several gateways from one panel: configuration, site files, and rate limits and quotas counted over all of them.
- Imports from NGINX, Traefik and Caddy. What cannot be converted stays closed and is reported.
- Prometheus metrics, JSON access logs, OpenTelemetry traces.
- Admin panel (accounts, MFA and passkeys, configuration history, live requests, alerts by mail and webhook) and an interactive or unattended systemd installer.
- Preview, not in the beta binaries and images: an AI gateway (one OpenAI-compatible endpoint over OpenAI, Anthropic, Gemini, Ollama and compatible servers, with budgets). Build it in with `cargo build --release --features ployrix-gateway/ai-gateway,ployrix-gateway-admin/ai-gateway`.
- `unsafe` is forbidden in every crate; fuzz targets, a threat model and security reviews are in `docs/`.

## Quick start
Nothing to build. Pick one.

**Linux server with systemd** (amd64 or arm64; the gateway as a service, with the admin panel if you choose it):
```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh
```
The script downloads the latest release from GitHub Releases, verifies it (the Ed25519 signature of its manifest with the release key in the script, then every program's SHA-256) and only then runs the release's installer. To read the script before it runs:
```bash
curl -fsSLo install.sh https://github.com/ployrix/gateway/releases/latest/download/install.sh
less install.sh
sudo sh install.sh
```
Run again, the line updates the gateway. `curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- status` shows what is installed; `repair` and `uninstall` in place of `status` do what they say. Unattended installs, a fixed version (`--version`), `--dry-run`, mirrors and offline installs (`--from`), upgrades and rollback: [docs/admin/INSTALLER.md](docs/admin/INSTALLER.md#install-with-one-command) and [docs/STANDALONE.md](docs/STANDALONE.md). A hand-written systemd unit is in `deploy/systemd/`.

**Docker** (the image of a release, `linux/amd64` and `linux/arm64`; put a release's number in place of `<version>`):
```bash
docker run -d --name gateway -p 80:80 -p 443:443 --cap-add NET_BIND_SERVICE \
  -v "$PWD:/etc/ployrix-gateway:ro" -v gateway-state:/var/lib/ployrix-gateway \
  ghcr.io/ployrix/gateway:<version>
```
`gateway.json` in the current folder is your configuration: the minimal document below, or a copy of one in `deploy/examples/`. The folder is mounted, not the single file, because an editor that saves by replacing the file would leave the container reading the old one. More in [docs/DOCKER.md](docs/DOCKER.md).

**The binaries alone**: every release on the GitHub Releases page has static musl binaries for `linux-x86_64` and `linux-aarch64` with a signed manifest ([SECURITY.md](SECURITY.md), "Verifying a release").

**First site, no configuration file** (your own domain in place of `example.com`):
```bash
ployrix-gateway --proxy example.com=127.0.0.1:8080 --email ops@example.com   # an application
ployrix-gateway --proxy example.com=/srv/www --email ops@example.com         # a folder of files
```
It serves `https://example.com` from `127.0.0.1:8080`, or the folder's files, with a certificate from Let's Encrypt (obtained and renewed by itself) and redirects port 80 to HTTPS. Repeat `--proxy` for more sites; `http://app.lan=10.0.0.5:80` is plain HTTP, `:8080=3000` answers every name on port 8080 (a first try without a domain), `api.example.com=10.0.0.5:80,10.0.0.6:80` shares the traffic between two backends. `--acme-staging` uses Let's Encrypt's staging CA for trials; `--print-config` writes the configuration the flags make, the starting point for `--config`. Without `--state-dir` the ACME account and certificates go to `$STATE_DIRECTORY`, else `/var/lib/ployrix-gateway` if that folder exists and belongs to the user running the gateway, else `~/.local/share/ployrix-gateway`. On a server where the gateway is installed with its panel or the terminal mode, the service has these ports already: `sudo ployrix-gateway domain add example.com --target 127.0.0.1:8080 --agree-tos` adds the site there. The container image sets its state directory, so the flags work there too (mount a volume at `/var/lib/ployrix-gateway` to keep it):
```bash
docker run -d --name gateway -p 80:80 -p 443:443 --cap-add NET_BIND_SERVICE -v gateway-state:/var/lib/ployrix-gateway \
  ghcr.io/ployrix/gateway:<version> --proxy example.com=<host:port> --email ops@example.com --acme-staging
```

**With a configuration file:**
```bash
ployrix-gateway --config gateway.json --state-dir /var/lib/ployrix-gateway \
  --admin 127.0.0.1:9901 --admin-token-file /etc/ployrix-gateway/token
```
Minimal `gateway.json` (more in `deploy/examples/`):
```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "10.0.0.5:8080"}]}],
  "routes": [{"id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
              "action": {"type": "forward", "upstream": "app"}}]
}
```
An upstream can have `"health_check": {"path": "/health"}`. The gateway then sends requests only while that page answers `2xx` or `3xx`, so use a path your application has; the log says which target fails its check and why.

Admin API: `GET /healthz`, `GET /readyz`, `GET /metrics` (open); `GET /status`, `GET /config`, `PUT /config` (bearer token). `SIGHUP` re-reads `--config`, `SIGTERM` drains. Validate a document without starting: `ployrix-gateway --check-config gateway.json`.

Docker labels (`--docker`, [docs/DOCKER.md](docs/DOCKER.md)) are in the release binaries and image. Kubernetes (`deploy/kubernetes/`, [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md)) has an image of its own: `ghcr.io/ployrix/gateway:<version>-kubernetes`.

## Installer
The installer (started by the install script above, or from a release folder) walks through the setup in the terminal: system and port checks, the installation mode, the panel's address and certificate, the first owner with two-factor sign-in, then one review before anything on the server changes. If a step fails, its changes are undone, and what cannot be is named. The same installation runs unattended from an answers file ([docs/admin/INSTALLER.md](docs/admin/INSTALLER.md)).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/tui-mode-dark.svg">
  <img alt="Installer, step 3 of 17: choose the installation mode. Gateway with the admin panel is selected; terminal management, headless and Ployrix Platform are the other choices." src="docs/images/tui-mode-light.svg" width="720">
</picture>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/tui-review-dark.svg">
  <img alt="Installer, the review before installing: mode Panel, server name edge-1, panel at https://admin.example.com, owner ops@example.com with two-factor on, ports 80, 443 and 9443. Press i to install." src="docs/images/tui-review-light.svg" width="720">
</picture>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/tui-summary-dark.svg">
  <img alt="Installer, the summary: Ployrix Gateway is installed, open https://admin.example.com and sign in as ops@example.com; firewall and CA certificate checks are ok." src="docs/images/tui-summary-light.svg" width="720">
</picture>

The pictures are the installer's own screens with sample answers, drawn by `scripts/render-readme-images.sh`.

## Documentation
| Guide | Where |
|---|---|
| Guide (multilingual site source) | [website/](website/) |
| Quick start | [Quick start](#quick-start) above, [STANDALONE](docs/STANDALONE.md) |
| Installation | [admin/INSTALLER](docs/admin/INSTALLER.md) |
| Docker | [DOCKER](docs/DOCKER.md), `deploy/docker/compose.yaml` |
| Web Admin and terminal (Ratatui) | [admin/MANAGE](docs/admin/MANAGE.md) |
| Configuration reference | [CONFIGURATION](docs/CONFIGURATION.md) |
| Domains and redirects | [admin/MANAGE → Domains](docs/admin/MANAGE.md#domains-from-the-command-line) |
| TLS | [admin/MANAGE → Certificates](docs/admin/MANAGE.md#certificates), [CONFIGURATION](docs/CONFIGURATION.md) (`certificates`, `acme`) |
| Static websites | [admin/MANAGE → Static sites](docs/admin/MANAGE.md#static-sites) |
| Middleware | [admin/MIDDLEWARE_ORDER](docs/admin/MIDDLEWARE_ORDER.md) |
| Security | [SECURITY](docs/SECURITY.md), [THREAT_MODEL](docs/THREAT_MODEL.md), [admin/THREAT_MODEL](docs/admin/THREAT_MODEL.md) |
| Migration from NGINX, Traefik, Caddy | [admin/MANAGE → Import](docs/admin/MANAGE.md#import-from-another-proxy) |
| High availability and remote nodes | [admin/HA](docs/admin/HA.md), [admin/MANAGE → Remote nodes](docs/admin/MANAGE.md#remote-nodes) |
| CLI reference | [admin/CLI](docs/admin/CLI.md) |
| GitOps | [admin/GITOPS](docs/admin/GITOPS.md) |
| Backups | [admin/BACKUP](docs/admin/BACKUP.md) |
| Troubleshooting | [TROUBLESHOOTING](docs/TROUBLESHOOTING.md), [DOCTOR](docs/DOCTOR.md) |
| Benchmark method | [BENCHMARKS](docs/BENCHMARKS.md) |

All in [docs/](docs/): [CONFIGURATION](docs/CONFIGURATION.md) (every field, flag and endpoint), [STANDALONE](docs/STANDALONE.md), [DOCKER](docs/DOCKER.md), [CATALOGS](docs/CATALOGS.md), [COMPATIBILITY](docs/COMPATIBILITY.md), [ARCHITECTURE](docs/ARCHITECTURE.md), [SECURITY](docs/SECURITY.md), [THREAT_MODEL](docs/THREAT_MODEL.md), [BENCHMARKS](docs/BENCHMARKS.md), [IMPLEMENTATION_STATUS](docs/IMPLEMENTATION_STATUS.md), [ROADMAP](docs/ROADMAP.md), [CHANGELOG](docs/CHANGELOG.md) and the decisions in `docs/adr/`.

## Performance
`scripts/bench-matrix.sh` compares the gateway with NGINX, Traefik and Caddy on one Docker host, each proxy pinned to one core. On a 4-vCPU Linux VPS (2026-12-18, five rotated rounds, spread about ±6 %) the gateway served about a third more requests than NGINX at 64 connections with a fifth of the memory; from 512 to 4096 connections it was equal to NGINX within the spread, in requests and in CPU time, and at 4096 used more memory. It served two to six times what Traefik and Caddy did, and both of them had failed requests at 4096 connections (the gateway and NGINX had none). NGINX ran two workers on its core, Traefik and Caddy their default number of idle connections. The method, the raw results and every number are in [docs/BENCHMARKS.md](docs/BENCHMARKS.md); rerun the script on your own hardware before relying on any of it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/bench-rps-dark.svg">
  <img alt="Successful requests per second, minimal scenario. 64 connections: Gateway 28,190, NGINX 20,534, Traefik 11,305, Caddy 7,542. 1,024: 18,172, 16,755, 8,478, 4,299. 4,096: 20,327, 20,887, 3,411 (with failed requests), 3,227 (with failed requests)." src="docs/images/bench-rps-light.svg" width="720">
</picture>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/bench-cpu-dark.svg">
  <img alt="CPU microseconds per request, program and kernel. 64 connections: Gateway 35.5, NGINX 48.7, Traefik 88.8, Caddy 131.4. 1,024: 55.1, 59.7, 123.9, 262.2. 4,096: 53.8, 51.0, 335.3, 444.2." src="docs/images/bench-cpu-light.svg" width="720">
</picture>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/bench-memory-dark.svg">
  <img alt="Peak memory in MiB. 64 connections: Gateway 2.0, NGINX 9.3, Traefik 33.7, Caddy 23.0. 1,024: 13.1, 16.1, 238.3, 144.8. 4,096: 46.3, 38.2, 1,062.7, 520.8." src="docs/images/bench-memory-light.svg" width="720">
</picture>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/bench-p99-dark.svg">
  <img alt="p99 latency in milliseconds, logarithmic axis. 64 connections: Gateway 3.0, NGINX 5.6, Traefik 13.9, Caddy 28.8. 1,024: 69.0, 73.9, 199.9, 852.0. 4,096: 248.2, 300.3, 2,144.3, 2,009.1." src="docs/images/bench-p99-light.svg" width="720">
</picture>

The charts are drawn from the raw rounds in `bench/results/2026-12-18-vps-release/` by `scripts/render-readme-images.sh`, which first checks them against the table in [docs/BENCHMARKS.md](docs/BENCHMARKS.md). The other sections of that file, among them the newest one with HTTPS, files, compression, PHP and HTTP/2 (2026-12-26), were recorded on a development laptop VM and are labelled so.

## Build and test
Building from source is for development and for builds with other features; installing needs none of it (Rust stable, see `rust-version` in `Cargo.toml`):
```bash
git clone https://github.com/ployrix/gateway.git && cd gateway
cargo build --release --locked -p ployrix-gateway
./target/release/ployrix-gateway --version
docker build -f Dockerfile.source -t ployrix-gateway .                                              # the same static binary in a FROM scratch image; needs only Docker
docker build -f Dockerfile.source --build-arg FEATURES=release,kubernetes -t ployrix-gateway .      # with the Kubernetes controller
```
Checks:
```bash
cargo test --workspace --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo deny check
scripts/build-image.sh dev        # static Linux binary + scratch image ployrix-gateway:dev (Docker only)
```
The admin panel is a Svelte 5 app in `apps/gateway-admin` (`pnpm install --frozen-lockfile && pnpm build`). More in [CONTRIBUTING.md](CONTRIBUTING.md).

## Contributing, security, governance
[CONTRIBUTING.md](CONTRIBUTING.md) (DCO sign-off), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [SECURITY.md](SECURITY.md) (report privately), [GOVERNANCE.md](GOVERNANCE.md).

## License
Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). The gateway is free software and stays free: there is no paid tier.

## Part of the Ployrix project
Ployrix Gateway is the ingress of Ployrix, a self-hosted platform for deploying applications, and it is developed as a standalone product: it needs nothing from Ployrix to build or run. Some documents (`docs/MIGRATION.md`, parts of `docs/IMPLEMENTATION_STATUS.md`) describe the Ployrix side of the integration; their file paths refer to the Ployrix repository.
