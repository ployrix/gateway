---
title: Build, test and lint
description: The commands every contributor runs before opening a pull request.
---

This page is for people who change the gateway's code. It lists the commands to build it, check it and test it, and the rules a pull request must meet. Run the required checks before you open a pull request. At the end you know that your change builds, passes every lint and every test, and fits the project's size and safety rules.

You need a stable Rust toolchain (`rust-version` in `Cargo.toml`, edition 2024). For the admin panel you also need Node.js 24 and pnpm 10.

## Build

```bash
cargo build --workspace --locked
```

## Required checks

Run these before you open a pull request:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
scripts/check-features.sh
cargo test --workspace --locked
cargo deny check
```

- `scripts/check-features.sh` runs clippy with `-D warnings` in every feature configuration of the gateway crate: the workspace as it is, no default features, each feature alone, and all features. Pass `--locked` to it to lock the dependencies.
- `cargo test --workspace --all-features --locked` also tests `http3`, `otel`, `kubernetes` and the other optional features. It is long.
- `cargo deny check` checks advisories, licenses and sources.

## Features

Dependencies are declared without default features in the workspace `Cargo.toml`. Binary size is a goal: say what a new dependency costs (release size before and after) and put heavy ones behind a cargo feature.

## Fuzzing

```bash
scripts/fuzz.sh              # every target of fuzz/Cargo.toml, 60 seconds each
scripts/fuzz.sh 120 path     # one target for 120 seconds
scripts/fuzz.sh --list       # list the targets
```

It needs the nightly toolchain and `cargo-fuzz`. It fails when a target crashed or left an input under `fuzz/artifacts`.

## Tests that need more

Some tests need Docker or a Kubernetes cluster. The scripts in `scripts/` run them: `k8s-e2e.sh`, `swarm-e2e.sh`, `systemd-test.sh`, `wp-cache-e2e.sh` and `installer-e2e.sh`.

The release and CI tooling has its own checks. They need only bash, git and openssl:

```bash
scripts/check-workflows.sh
scripts/test-check-workflows.sh
scripts/test-check-release-ref.sh
scripts/test-release-kind.sh
scripts/test-verify-release.sh
scripts/test-fuzz-script.sh
```

## Pull requests

- Keep a change focused, with tests that fail without it. Security-relevant changes need a test for the hostile case.
- `unsafe` is forbidden. No `unwrap` outside tests. No `todo!`.
- Update the docs and `docs/CHANGELOG.md` (under "Unreleased" at the top; add that section when the top one is a version) for changes users can see. Do not record numbers you did not measure.
- Every commit needs a sign-off (`git commit -s`). It certifies the [Developer Certificate of Origin](https://developercertificate.org/). There is no CLA.

See [CONTRIBUTING.md](https://github.com/ployrix/gateway/blob/main/CONTRIBUTING.md).

## Before you push: a checklist

| Step | Command | Expected |
|---|---|---|
| Format | `cargo fmt --all -- --check` | No output. |
| Lint | `cargo clippy --workspace --all-targets --locked -- -D warnings` | No warnings: they are errors. |
| Every feature set | `scripts/check-features.sh` | Ends without an error. |
| Tests | `cargo test --workspace --locked` | `test result: ok` for every crate. |
| Dependencies | `cargo deny check` | `advisories ok, bans ok, licenses ok, sources ok`. |

## If it does not work

| Symptom | Likely cause |
|---|---|
| Clippy fails only in one feature set | Code that is used only with a feature needs a `cfg`. `scripts/check-features.sh` shows which set. |
| The schema test fails | You changed a config type: regenerate the schema ([Adding a DNS provider or a middleware](/develop/extending/#regenerate-the-json-schema)). |
| A Docker test fails to start | Docker is not running, or a port is already in use. |
