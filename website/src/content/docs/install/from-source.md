---
title: From source
description: "Build the gateway, the admin panel and the installer from source with Cargo, choose features, and run the result."
---

Building from source gives you a binary you made yourself, with exactly the features you choose, and lets you change the code. Cargo is Rust's build tool: it downloads the dependencies pinned in `Cargo.lock` and compiles the program. At the end you have `ployrix-gateway` (and optionally the admin panel program and the installer) on your machine. A release build takes a few minutes, and the first build downloads a lot.

You need a stable Rust toolchain (install it with `rustup`). The required version is `rust-version` in `Cargo.toml` (edition 2024).

## Build

```bash
git clone https://github.com/ployrix/gateway.git && cd gateway
cargo build --release --locked -p ployrix-gateway
./target/release/ployrix-gateway --version
```

## Run

```bash
./target/release/ployrix-gateway --proxy :8080=3000
```

This answers every host name on port 8080 and forwards to `127.0.0.1:3000`. To see the document these flags make, add `--print-config`.

You should see the version printed and the gateway listening. Try it with `curl http://127.0.0.1:8080/` while something serves on port 3000. Press Ctrl+C to stop.

For a real configuration use a file and check it first:

```bash
./target/release/ployrix-gateway --check-config gateway.json
./target/release/ployrix-gateway --config gateway.json --state-dir ./state
```

## Cargo features

The defaults are `acme`, `post-quantum`, `hosting`, `compression`, `cache`, `geoip`, `api-gateway` and `mimalloc`. Other features you can add (the released programs and images have `docker`, `http3`, `brotli`, `zstd`, `otel` and `dns-check` too):

| Feature | Adds |
|---|---|
| `docker` | Routes from Docker labels, Swarm, Consul and Nomad. |
| `ai-gateway` | Preview, not in the beta binaries and images: the [AI gateway](/configure/api-ai/#preview-ai-gateway-not-in-the-beta-builds). For the admin panel's pages, build with `--features ployrix-gateway/ai-gateway,ployrix-gateway-admin/ai-gateway`. |
| `kubernetes` | The Kubernetes controller. Not in the released programs: it has an image of its own, `<version>-kubernetes`. |
| `http3` | HTTP/3 over QUIC. |
| `otel` | OpenTelemetry trace export. |
| `brotli`, `zstd` | More response compression. |
| `dns-check` | DNS propagation check for DNS-01. |

More than one feature: separate them with commas. To drop a default feature use `--no-default-features` and list the ones you want, which gives the smallest binary. A build without a feature refuses a configuration that needs it, with a message that names the feature. `cargo build --release --locked -p ployrix-gateway --features docker,http3` adds two to the defaults.

Example:

```bash
cargo build --release --locked -p ployrix-gateway --features docker,http3
```

Heavy dependencies are behind features on purpose: binary size is a project goal. A build without a feature refuses documents that need it.

## Admin panel and installer

The panel is a Svelte app embedded in the admin binary. Build the panel first if you want it inside:

```bash
cd apps/gateway-admin && pnpm install --frozen-lockfile && pnpm build && cd ../..
cargo build --release --locked -p ployrix-gateway-admin -p ployrix-gateway-installer
```

Without the built panel the admin API works and `/` says so.

A binary built this way has no release key. Its installer installs only with `--allow-unsigned`. See [Installation](/install/).

For the build, test and lint commands see [Build and test](/develop/build-and-test/).

## If it does not work

| Symptom | Likely cause |
|---|---|
| `package requires rustc ...` | The toolchain is older than `rust-version`. Run `rustup update stable`. |
| The panel page says the panel is not built | Build the Svelte app first (`pnpm build`), then build the admin binary again. |
| `--locked` fails | The lock file does not match. Do not remove `--locked` for releases: use a clean checkout. |
| The installer refuses to install | The build has no release key. Add `--allow-unsigned` for your own build, as the page above says. |
