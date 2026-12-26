---
title: Releases and signing
description: How a release is built and signed, and what its files prove.
---

A release is the set of files a user downloads to install or update the gateway. The files are signed, so an installer can prove they came from the project and were not changed on the way. This page explains what is in a release, how it is made and how to check one. It is for maintainers who cut releases, and for anyone who wants to know what the signature proves.

## What a release is

A release is a folder of files and one signed list of them:

- the programs for `linux-x86_64` and `linux-aarch64` (static musl binaries), named `ployrix-gateway-linux-<m>`, `ployrix-gateway-admin-linux-<m>` and `ployrix-gateway-installer-linux-<m>`, where `<m>` is `x86_64` or `aarch64`, as `uname -m` prints it,
- a CycloneDX SBOM next to each program,
- `BUILDINFO`,
- `manifest.json` and its signature `manifest.json.sig` (Ed25519),
- `SHA256SUMS`,
- `install.sh`, the one-line installer with the release public key written into it. The manifest lists it too.

The workflow also publishes two container images made from these sources: `ghcr.io/ployrix/gateway:<version>`, and `<version>-kubernetes` with the Kubernetes controller. `scripts/features.sh` says what each has.

The manifest lists every program with its SHA-256. Its signature is the only root of trust. `SHA256SUMS` is a convenience.

## How a release is made

A release is made by pushing a tag `vX.Y.Z[-pre]` (for example `v0.1.0-beta.1` or `v0.1.0`) on a commit of the default branch. The workflow `.github/workflows/release.yml` builds and assembles the files in jobs that have no secret. One job (`sign`) signs the manifest and runs only the repository's own scripts. Then the workflow publishes.

The same two steps locally:

```bash
scripts/release.sh --assemble-only
scripts/release.sh --sign-only
```

The newest final version (`vX.Y.Z`) is published as the latest GitHub release, and as long as there is none the newest beta (`vX.Y.Z-beta.N`). An older final version, a fix for an older line, does not take its place. Every other tag (a beta once there is a final version, `-rc.N`, `-alpha`, `-dev`, any other suffix) is published as a pre-release with `--latest=false`. `scripts/release-kind.sh` decides this, and which version the image's tags `latest` and `X.Y` name. The one-line installer (`releases/latest/download/install.sh`) and the update check of installed gateways read `releases/latest/`, which GitHub never points at a pre-release. Versions are compared as SemVer orders them, so a gateway on `0.1.0-beta.1` is offered `0.1.0-beta.2` and later `0.1.0`.

Run `scripts/release.sh --help` for options. Set `SOURCE_DATE_EPOCH` to fix the signing time for a reproducible test.

To build the programs for a release you need the release public key. `scripts/build-release-binaries.sh` refuses to build without `PLOYRIX_GATEWAY_RELEASE_KEY`. For development, `--unsigned-dev` builds without a key. Such binaries cannot be released.

## Protect the key

The signing key is an environment secret of the `release` environment only. The environment needs required reviewers and a deployment rule that admits only `v*` tags. A `v*` tag ruleset restricts who can create tags. Without these settings the checks in the workflow guard against mistakes only, not against someone with write access.

The full list of repository settings is in [CONTRIBUTING.md](https://github.com/ployrix/gateway/blob/main/CONTRIBUTING.md#releases). Keep the private key offline apart from that one secret. Never test with it.

## Verify a release

```bash
scripts/verify-release.sh <folder> --public-key <base64 key>
```

Build provenance attestations can be checked with `gh attestation verify`. See [Installation](/install/) and [SECURITY.md](https://github.com/ployrix/gateway/blob/main/SECURITY.md).

## What the signature proves

- The files are the ones the release job produced: each hash in the manifest matches.
- The manifest was signed with the release key, whose public half is written into `install.sh` and the installer.
- It does not prove the source is free of bugs. It proves where the files came from. For that, the SBOM lists the dependencies and the attestations tie the files to the build.

If `verify-release.sh` fails, do not install: the output names the file that does not match.
