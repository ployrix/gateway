# Security policy

## Reporting a vulnerability
Please do not open a public issue. Use GitHub's private vulnerability
reporting: the repository's **Security** tab, then **Report a vulnerability**.
Include the version (`ployrix-gateway --version`), the configuration involved
(remove secrets), and steps or a request that reproduces it.

You will get an acknowledgement within 5 working days. We aim to fix
confirmed issues in the supported versions promptly and to publish an advisory
(with credit, if you want it) when the fix is released. Please give us a
reasonable time to fix before you disclose.

## Supported versions
| Version | Supported |
|---|---|
| latest `0.x` release | yes |
| older releases | no: upgrade |

The project is pre-1.0: only the latest release gets fixes.

## Verifying a release
A release is a folder of files and one signed list of them. What proves
what:

- `manifest.json` lists every other file of the release with its SHA-256
  (the programs, their SBOMs, `install.sh`, the systemd unit and
  `BUILDINFO`), the product, the version and the time of signing;
  `manifest.json.sig` is its Ed25519 signature by the release key. This is
  the only root of trust: the signature vouches for the manifest and for
  the files the manifest lists, and for nothing else. An official
  installer prints the public key it was built with
  (`ployrix-gateway-installer release-key`); take the key from a place you
  already trust (an installed release, the project's own pages), never from
  the folder you are checking.
- **Before installing**, with a POSIX shell and OpenSSL 3 (the script reads
  its rules from `scripts/install.sh` next to it):
  ```bash
  scripts/verify-release.sh <folder> --public-key <base64 key> [--min-version X.Y.Z] [--max-age-days N]
  ```
  It refuses a missing or wrong signature, a manifest that is not exactly
  in the layout the release tooling writes (a name given twice, anything
  after the end, another product, a version not written canonically), a
  program whose hash differs, and a version older than `--min-version`.
  A release signed more than a year ago, or dated in the future, gets a
  warning that says so; it is refused only with `--max-age-days`. Age is
  not a refusal by default because the newest release can be old, clocks
  are wrong on new machines and offline installs are normal; what stops an
  old release from replacing a newer one is the version check, here and in
  the installer.
- **The one-line installer** (`curl -fsSL https://get.ployrix.com/gateway | sudo sh`;
  `install.sh`, an asset of every release) carries the release public key
  and applies the same check, by the same code (`release_verify` in
  `scripts/install.sh`, which `verify-release.sh` calls), to what it
  downloads over HTTPS, before it runs anything of it; a script that
  arrived incomplete runs nothing. The script is itself listed in the
  signed manifest (`install-script`). The pipe trusts the server the
  script comes from; to take that out, download `install.sh`, read it or
  compare its SHA-256 with the manifest of a release you verified, and run
  the file (docs/admin/INSTALLER.md, "Install with one command").
- **The installer checks by itself.** `install` and `upgrade` verify the
  manifest's signature against the key compiled into the installer and
  every program's hash before anything is written, and refuse a release
  older than the installed one. No option turns this off in an official
  installer. `--allow-unsigned` exists only in an installer built without
  a key (a developer build), which says so and can verify nothing; an
  installer that has a key refuses the option
  ([docs/admin/INSTALLER.md](docs/admin/INSTALLER.md)).
- `SHA256SUMS` is a convenience for download checks. It is not signed and
  proves nothing by itself: a file that only `SHA256SUMS` lists is not
  covered by the signature, and `scripts/verify-release.sh` names every
  such file in a warning. A release made by `scripts/release.sh` has none.
- **Not older than the script.** The `install.sh` of a release carries
  that release's version beside the key and installs no release older
  than it (`--allow-downgrade` lifts this), so a source cannot hand a new
  server an old signed release. It downloads with `curl` only, which
  keeps every redirect on HTTPS, and ends a download at the file's size
  limit whatever the server sends.
- Each program has a CycloneDX SBOM next to it (`<file>.cdx.json`), listing
  the crates and panel packages built into it.
- Release files and the container image carry a build provenance
  attestation (which workflow run, from which commit, built them):
  ```bash
  gh attestation verify ployrix-gateway-linux-x86_64 --repo <owner>/<repository>
  gh attestation verify oci://ghcr.io/<owner>/<repository>:<version> --repo <owner>/<repository>
  ```
  The attestation says where a file was built; the manifest signature says
  that the maintainers released it. Check both.

The signing key is used by one job of the release workflow, which starts
only after a maintainer approved it, only for a tag on the default branch,
and which runs none of the code the build produced
([CONTRIBUTING.md](CONTRIBUTING.md), "Releases").

## In scope
- The gateway (`crates/gateway`, `crates/config`, `crates/kubernetes`): request
  handling, TLS and ACME, configuration validation, the admin API, caching,
  static and PHP hosting, API and AI gateway modules, label and catalog providers.
- The admin panel, diagnostics engine and installer (`crates/admin`,
  `crates/doctor`, `crates/installer`, `apps/gateway-admin`), including the
  shared security, WAF policy and SMTP foundation crates (`ployrix-security`,
  `ployrix-gateway-waf`, `ployrix-smtp`).
- Release artefacts, scripts, workflows, the container image and the
  deployment examples (`deploy/`).

## Out of scope
- Weaknesses that need an already-authorised administrator (admin token or
  panel owner) to act as designed.
- Denial of service by volumes that any single server of this size cannot
  absorb, unless a small request causes disproportionate cost.
- Findings only in unsupported versions, third-party services, or in a
  deployment that ignores the hardening advice in [docs/SECURITY.md](docs/SECURITY.md).

The rules the code follows, how to run the gateway safely and the threat model
are in [docs/SECURITY.md](docs/SECURITY.md) and
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
