# Ployrix Gateway without Ployrix

Ployrix Gateway is a reverse proxy, TLS terminator, ACME client and PHP/static host in one static binary. Ployrix drives it through its admin API; it runs just as well on its own from a JSON file. The configuration reference is [CONFIGURATION.md](CONFIGURATION.md); containers can also be routed by their Docker labels ([DOCKER.md](DOCKER.md)).

## What you get
- `ployrix-gateway-linux-x86_64` and `ployrix-gateway-linux-aarch64`: static musl binaries with everything but Kubernetes and the AI gateway preview: the default features (`acme`, `post-quantum`, `hosting`, `compression`, `cache`, `geoip`, `api-gateway`, `mimalloc`) and Docker labels, HTTP/3, Brotli, Zstandard, OpenTelemetry and the DNS check (`scripts/features.sh`; `scripts/release.sh --features` changes the list, BUILDINFO records it). The Kubernetes controller is in the image `ghcr.io/ployrix/gateway:<version>-kubernetes`.
- `ployrix-gateway-admin-linux-<arch>` (the web admin panel, embedded) and `ployrix-gateway-installer-linux-<arch>` (interactive and unattended installer), same build, same signature. The admin SBOM also lists the npm packages in the panel bundle.
- A CycloneDX SBOM per binary, the systemd unit, `BUILDINFO` (commit, toolchain image digest, flags), `manifest.json` signed with Ed25519, and `SHA256SUMS`.
- An image built `FROM scratch`, `ghcr.io/ployrix/gateway:<version>`, and a Kubernetes manifest (`deploy/kubernetes/`). To build the image yourself you need Docker alone; from the gateway's source folder:
  ```bash
  docker build -f Dockerfile.source -t ployrix-gateway .                                  # what a release has
  docker build -f Dockerfile.source --build-arg FEATURES=release,kubernetes -t ployrix-gateway .
  ```
  It uses the same pinned Rust image as the signed releases. `GATEWAY_FEATURES=release,kubernetes scripts/build-image.sh` builds the same image through the same pinned toolchain (Docker only). Tagged releases publish binaries on GitHub Releases and a multi-architecture image on `ghcr.io` (`.github/workflows/release.yml`, see "Checking a release" below).

## Checking a release
Tagged releases (`.github/workflows/release.yml`) publish on GitHub Releases one Ed25519-signed release folder, made by `scripts/release.sh`: the static musl binaries for both architectures, a CycloneDX SBOM per binary (`<file>.cdx.json`: the crates each binary is built from for its target and features, with the checksums `Cargo.lock` pins; the admin SBOM adds the npm packages its panel bundle contains), the systemd unit, `install.sh` (the one-line installer: `scripts/install.sh` with the release public key and the release's version written into it by `scripts/stamp-install.sh`; a signed release whose script still has a placeholder, or names another version, is refused by `scripts/release.sh` and by the workflow), `BUILDINFO` (commit, toolchain image digest, features, platforms), `manifest.json` (`"product": "ployrix-gateway"`, every other file of the folder as an asset with URL and SHA-256: `<part>-linux-<arch>`, `sbom-<part>-linux-<arch>`, `install-script`, `systemd-unit` and `buildinfo`) with its signature `manifest.json.sig`, and `SHA256SUMS`; plus build provenance attestations and a multi-architecture image on `ghcr.io`. The signing key is the repository secret `GATEWAY_RELEASE_SIGNING_KEY` (Ed25519, PEM) and the public key installers pin is the repository variable `GATEWAY_RELEASE_PUBLIC_KEY`; the workflow refuses to release without either, or when they do not match. The release job keeps no dependency cache, and the key exists only as a 0600 file for the one step that signs.

The installer in a release carries the release public key and installs only what that key signed (admin/INSTALLER.md, "What the installer accepts"). The key has one way in: the environment variable `PLOYRIX_GATEWAY_RELEASE_KEY` (the Ed25519 public key, 32 bytes as base64, 44 characters) when the binaries are built. `scripts/build-release-binaries.sh` refuses to build without it, passes it to the compiler, and afterwards asks the new installer for its key (`release-key`) and compares. `PLOYRIX_GATEWAY_RELEASE_URL` (optional, https) is compiled in the same way as the default place the panel looks for updates. Only the public key is ever given to a build.

```bash
PLOYRIX_GATEWAY_RELEASE_KEY=<base64> scripts/build-release-binaries.sh --arch amd64 --out bin   # release binaries
scripts/build-release-binaries.sh --unsigned-dev --arch amd64 --out bin                         # development: no key
```

Binaries built with `--unsigned-dev` (or with a plain `cargo build`) are for development and tests: their installer cannot verify a release, says so, and installs only with `--allow-unsigned`. `scripts/release.sh` does not accept them.

To make the same folder yourself (`--bin-dir` takes binaries already built by `scripts/build-release-binaries.sh`; without it the script builds them, with the public half of `--key` as `PLOYRIX_GATEWAY_RELEASE_KEY`; either way an installer that does not carry that key stops the release):

```bash
(umask 077; openssl genpkey -algorithm ed25519 -out release-key.pem)
scripts/release.sh --version 0.1.0-beta.2 --base-url https://downloads.example/gateway/0.1.0-beta.2 \
  --key release-key.pem --expect-public-key <base64> --out gateway-0.1.0-beta.2
```

`--expect-public-key` is the key installers pin (`openssl pkey -in release-key.pem -pubout -outform DER | tail -c 32 | base64` for a new one): a release with another key could be installed by nobody, so it is refused, and so is one that does not say the key. A tree with uncommitted changes is refused too. A test release (`--allow-dirty`) needs neither. The script ends by checking the folder with `verify-release.sh` and prints the public key to give installers (`--public-key`).

```bash
scripts/verify-release.sh gateway-0.1.0-beta.2 --public-key <base64>   # a POSIX shell, OpenSSL 3 and coreutils only
```

The rules of this check are the `release_verify` function of `scripts/install.sh`; `verify-release.sh` reads that file (next to it) and calls the function, so a person and the one-line installer check a release by the same code (`scripts/test-install.sh` fails if `verify-release.sh` grows a rule of its own).

It checks the Ed25519 signature of `manifest.json`, the product name, every file's SHA-256 against the manifest, and `SHA256SUMS`; any mismatch exits non-zero (`scripts/test-verify-release.sh` tests it). By hand (the public key is 32 raw bytes, wrapped as SPKI with the RFC 8410 prefix):

```bash
cd gateway-0.1.0-beta.2
{ printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00'; printf '%s' "$PUBLIC_KEY" | base64 -d; } > release.pub.der
base64 -d manifest.json.sig > manifest.sig.bin
openssl pkeyutl -verify -pubin -inkey release.pub.der -keyform DER -rawin \
        -in manifest.json -sigfile manifest.sig.bin          # "Signature Verified Successfully"
grep -A1 '"gateway-linux-x86_64"' manifest.json             # compare with:
sha256sum ployrix-gateway-linux-x86_64
sha256sum -c SHA256SUMS
```

## Installing with the installer (admin panel included)
With one command, nothing to build or copy (what the script does, its options, the cautious path and offline installs: [admin/INSTALLER.md](admin/INSTALLER.md#install-with-one-command)):
```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh
```
It downloads the latest release into a private temporary directory, verifies it with the release key in the script by the rules above, and runs the release's installer. `https://get.ployrix.com/gateway` redirects to `https://github.com/ployrix/gateway/releases/latest/download/install.sh`, which can be used directly.

Or from the release folder on the server (the installer verifies the folder itself before it places anything; checking it by hand as above also covers the installer program you are about to run as root):
```bash
chmod +x ployrix-gateway-installer-linux-x86_64
sudo ./ployrix-gateway-installer-linux-x86_64            # interactive
sudo ./ployrix-gateway-installer-linux-x86_64 install --answers answers.json --admin-password-file pw   # unattended
```
The installer finds the release programs next to it by their release names. It installs them only if `manifest.json` is signed with the release key built into the installer and each program has the SHA-256 the manifest lists; without a manifest or signature, or on any mismatch, it stops before changing the system. It creates the service accounts, the units (gateway, panel), the gateway's admin token and socket, and the first owner account; rollback, upgrade, repair, backup and uninstall are in [admin/INSTALLER.md](admin/INSTALLER.md) and [admin/BACKUP.md](admin/BACKUP.md). The panel listens on loopback (`127.0.0.1:9443`) until you give it a public URL with TLS.

## Installing with systemd (gateway only, by hand)
```bash
install -m 0755 ployrix-gateway-linux-x86_64 /usr/local/bin/ployrix-gateway
install -d -m 0755 /etc/ployrix-gateway
cp deploy/examples/reverse-proxy.json /etc/ployrix-gateway/gateway.json   # then edit it
ployrix-gateway --check-config /etc/ployrix-gateway/gateway.json
cp ployrix-gateway.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now ployrix-gateway
```

The unit runs the gateway as a dynamic user with only `CAP_NET_BIND_SERVICE`, a read-only system, a private state directory (`/var/lib/ployrix-gateway`: last known good document, ACME account and certificates), a folder for the log of requests and a system call filter. `scripts/systemd-test.sh` runs it under real systemd: start, user and capabilities, traffic, reload, broken reload, restart with a broken file, drain on stop, and the `systemd-analyze security` score.

- `systemctl reload ployrix-gateway` re-reads the file (SIGHUP). A file that does not validate is logged and the running document stays.
- `systemctl restart` with a broken file still serves the last known good document from the state directory.
- `systemctl stop` stops accepting, lets open requests finish for up to `--drain-seconds` (30 in the unit), then exits. systemd waits 45 seconds for that: with a longer grace period, raise `TimeoutStopSec` too.
- Sites under `/home` (static or PHP) need `ProtectHome=read-only` in a drop-in (`systemctl edit ployrix-gateway`). This is for a gateway without the panel: the panel and the terminal mode refuse folders under `/home`, whatever the unit says. There a site's files go under `/srv` or `/var/www`.
- Admin token: see the comment at the top of the unit (a credential, never on the command line).
- Requests are in `/var/log/ployrix-gateway/access.log` (at most about 600 MiB: a new file every 100 MiB, five full ones kept; `GATEWAY_ACCESS_LOG_MAX_MIB` and `GATEWAY_ACCESS_LOG_KEEP` in a drop-in say otherwise), what the gateway itself says is in the journal. Root and the gateway can read the file.

## Running in a container
```bash
docker run -d --name gateway -p 80:80 -p 443:443 --cap-add NET_BIND_SERVICE \
  -v /etc/ployrix-gateway:/etc/ployrix-gateway:ro -v gateway-state:/var/lib/ployrix-gateway \
  ghcr.io/ployrix/gateway:<version>
```
The image holds only the binary and the public CA bundle (for ACME), and runs as 65532. With `--docker unix:///var/run/docker.sock`, add the socket's group (`--group-add $(stat -c %g /var/run/docker.sock)`, or `group_add` in Compose); a socket proxy (DOCKER.md) needs no group. Its default command reads `/etc/ployrix-gateway/gateway.json`. Send `docker kill -s HUP gateway` to reload. `docker stop -t 45` gives the drain time.

Client addresses: with `-p`, IPv4 clients keep their address, but IPv6 clients of a container without IPv6 (and every client of rootless Docker) arrive from Docker's proxy and share one address, and with it the per-client connection limit (256 by default). Give the container IPv6, use `--network host`, or set `limits.max_connections_per_client` (CONFIGURATION.md).

## Web application firewall (optional)
The `waf` module (ADR G0009) sends chosen routes through OWASP CRS 4.25.2 in Coraza, the engine Ployrix uses, running as its own container beside the gateway. The gateway itself does no inspection: a route with a `waf` policy goes to the WAF, which inspects and forwards to the route's upstream; routes without one are untouched. Nothing here is needed when no route has a policy, and the gateway never needs Docker for it.

```
client -> gateway -> WAF (127.0.0.1:18080) -> application
             \-- health check (127.0.0.1:18081): blocking routes answer 503 while it fails,
                 detecting and fail-open routes go to the application uninspected
```

1. **Image.** `ployrix/waf:4.25.2-r1`, built from the pinned Coraza + OWASP CRS base digest with [`deploy/waf/build-image.sh`](../deploy/waf/build-image.sh).
2. **Container.** [`deploy/waf/compose.yaml`](../deploy/waf/compose.yaml) or the systemd unit [`deploy/waf/ployrix-gateway-waf.service`](../deploy/waf/ployrix-gateway-waf.service). Both run it under an account of its own (`ployrix-gw-waf`), read-only, with no capabilities, `no-new-privileges`, 512 MiB of memory and 256 processes, on the host network listening on 127.0.0.1 only. The panel's account joins the WAF's group: `/run/ployrix-waf` (its Caddy admin socket, mode 0660) and `/var/log/ployrix-waf` (its JSON log, 0640) are the WAF's directories, 2750, so the panel reaches them and nobody else does, and a compromised WAF cannot write the panel's files. The WAF starts with `deploy/waf/boot.json` (the image's boot configuration with those modes). The panel opens the log without following links or blocking, and reads it only when it is a regular file with one link.
3. **Panel.** Add to the panel's command line (`systemctl edit ployrix-gateway-admin`, then the whole `ExecStart=`):
   `--waf-admin-socket /run/ployrix-waf/admin.sock --waf-log /var/log/ployrix-waf/waf.log --waf-trusted-proxy 127.0.0.1`.
   `--waf-trusted-proxy` (the gateway's address as the WAF sees it) is required: the WAF serves protected sites only to connections from it and answers 421 to anyone else, so a local process or another container that names a site in the header cannot skip the gateway's TLS, authentication, filters and rate limits. It is also the only peer whose `X-Real-IP` names the client. `--waf-bind` defaults to 127.0.0.1; give `0.0.0.0` only with a bridge network (and then the bridge gateway's address as the trusted proxy).
   The panel renders the WAF's whole configuration from the document's policies (sites, directives from typed settings only, the 403 page with a reference, the health listener), loads it through the socket around every apply (the WAF knows a route before the gateway sends it, and forgets it after), loads it again within 10 s when the WAF restarts, and keeps the last 1,000 events (rule ids, variable names, method, path without its query; never matched data).
4. **Document.** `"waf": {"address": "127.0.0.1:18080", "health_port": 18081}` and a policy on each route to protect, `"waf": {"mode": "detect"}` first, then `"block"` once the events show no false positives (CONFIGURATION.md, section 11d).

Applying a document the WAF refuses (Caddy answers 4xx or 5xx) fails the apply (nothing changes); when the refusal comes from a site of the running document, the new document's sites alone are tried first, so the change that removes such a site goes through. A WAF whose admin socket does not answer while its health listener does is running an old configuration: the apply is refused with 503 (check the socket and its permissions, or stop the WAF). Only a WAF that is down as a whole does not stop applies: its routes answer 503 (blocking) or go to their applications (detecting, `fail_mode: open`) until it is back and reloaded. Every apply's answer and audit entry carry `waf_sync` (the WAF's state and last error). A large upload passes uninspected beyond Coraza's body limit rather than being buffered without bound (see THREAT_MODEL T29).

The application sees the request as the gateway sent it: the WAF passes `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host` and `X-Real-IP` through unchanged (it does not add itself), and its events name the client from `X-Real-IP`, which the gateway always sets.

**Path-split policies.** A stricter policy on a path of a host (`/admin` blocking, `/` detecting) is only as strong as the gateway's path rules: requests with percent-encoded letters, digits, `-`, `.`, `_` or `~` (`/%61dmin`), dot segments (also as `..;` or `.;x`, which servlet containers resolve) or encoded slashes are refused with 400, and `;params` after a prefix stay on that prefix's route (`/admin;x` goes to `/admin`). Applications that read paths case-insensitively (IIS) or decode other characters into routing decisions are not covered; where in doubt, put the stricter policy on the parent route.

## Upgrading
The document format is versioned (`"version": 1`); a binary refuses fields it does not know, so documents are checked against the binary that will run them:

1. Verify the new release (above).
2. `./ployrix-gateway-linux-<arch> --check-config /etc/ployrix-gateway/gateway.json` with the **new** binary.
3. Keep the old binary (`cp /usr/local/bin/ployrix-gateway /usr/local/bin/ployrix-gateway.previous`), install the new one, `systemctl restart ployrix-gateway`.
4. Check `curl -s 127.0.0.1:9901/readyz` and your sites.

A restart closes the listening sockets for as long as the new process takes to start (milliseconds; open connections are drained first). Where that gap matters, run two or more gateways behind a load balancer or DNS and upgrade one at a time. For ACME across several nodes, see `cluster.challenge_peers` and `GET /acme/certificates/{name}` in CONFIGURATION.md.

**Rolling back:** put the previous binary back and restart. The binary reads `--config` first and falls back to the last known good document only when that file is refused; if you have added fields only the newer version knows, both are refused by the older binary. Check the file with the older binary first (`--check-config`) and remove those fields before restarting it.

## Testing with WordPress

`scripts/wp-cache-e2e.sh` runs the gateway in front of a real WordPress (official `wordpress` and `mariadb` images) on one Docker host and prints `ok`/`FAIL` per check: cache warm-up, purges on edit and trash through the REST API, hidden cache headers, exclusions of the `wordpress` and `woocommerce` presets (wp-admin, wp-login.php, wp-json, previews, searches, the presets' cookies, cart-like paths and parameters), private copies for signed-in users and sign-out, isolation of two tenants and of two users, the administrator's dashboard through the gateway, HTTPS with a self-signed certificate made for the run (HTTP redirects to it), a `www.` redirect to the canonical host, and a route found by the Docker provider from the container's `ployrix.gateway.*` labels. It needs nothing outside this repository: WordPress gets the test must-use plugin `tests/fixtures/wordpress/gateway-cache-fixture.php`, which speaks only the documented cache protocol (CONFIGURATION.md, route `cache`: `X-Ployrix-Cache-Tags`, `X-Ployrix-Cache-Purge`, `X-Ployrix-Cache-Control`) and is a test fixture, not a production cache plugin.

```bash
GATEWAY_IMAGE=ployrix-gateway:dev scripts/wp-cache-e2e.sh
```

The gateway image must be built with the `docker` feature (the release binaries are). Only images already present are used; nothing is pulled: `GATEWAY_IMAGE` (default `ployrix-gateway:dev`), `WP_APACHE_IMAGE` (`wordpress:php8.3-apache`), `WP_CLI_IMAGE` (`wordpress:cli-php8.3`, also the client and `openssl`), `DB_IMAGE` (`mariadb:11.4`). `DOCKER_SOCKET` (default `/var/run/docker.sock`, the path as the Docker daemon sees it) is mounted into the gateway's test container for the Docker provider; the gateway runs as its own user with the socket's group, reads only the containers of the run (`--docker-network`, `--docker-constraint`) and may claim only `dock.wp.test` (`--docker-allow-host`). Every container, volume and network carries the run's label and is removed on exit. `scripts/bench-wordpress.sh` uses the same plugin.

## Benchmarks
BENCHMARKS.md lists every run with its configuration, tools, host and raw results (`bench/results/*.jsonl`); `scripts/bench.sh` and `scripts/bench-php.sh` reproduce them. The PHP comparison was recorded on a shared host and is marked as such; numbers for publication are rerun on a quiet Linux host with the same scripts.
