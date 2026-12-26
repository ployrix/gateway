#!/usr/bin/env bash
# Builds the static Linux binaries in the pinned Rust (Alpine, musl) image of
# Dockerfile.source and then the scratch runtime image ployrix-gateway:<tag>
# for the host's arch. Needs only Docker and this directory.
# Usage: scripts/build-image.sh [tag]   (default: dev)
# GATEWAY_FEATURES adds cargo features of the gateway, comma-separated
# (default `release`: those of the released images, scripts/features.sh;
# e.g. release,kubernetes, or docker alone).
# GATEWAY_ARCH=amd64|arm64 builds for another architecture (emulated by the
# Docker VM; slow, for checking the build and running it, not for timings).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tag="${1:-dev}"
features=""
wanted_features="$("$here/scripts/features.sh" "${GATEWAY_FEATURES-release}")"
IFS=',' read -r -a wanted <<<"$wanted_features"
for f in ${wanted[@]+"${wanted[@]}"}; do
  features="${features:+$features,}ployrix-gateway/$f"
done
host_arch="$(uname -m)"
case "${GATEWAY_ARCH:-${host_arch}}" in
  arm64|aarch64) arch=arm64; triple=aarch64-unknown-linux-musl ;;
  x86_64|amd64)  arch=amd64; triple=x86_64-unknown-linux-musl ;;
  *) echo "unsupported architecture ${GATEWAY_ARCH:-${host_arch}}" >&2; exit 1 ;;
esac
default_toolchain="$(sed -n 's/^ARG RUST_IMAGE=//p' "$here/Dockerfile.source" | head -1)"
toolchain="${GATEWAY_TOOLCHAIN_IMAGE:-${default_toolchain}}"
[[ -n "$toolchain" ]] || { echo "no toolchain image: set GATEWAY_TOOLCHAIN_IMAGE" >&2; exit 1; }
# Another architecture keeps its own target directory: build scripts run on
# the toolchain's architecture and must not overwrite the host's.
suffix=""
case "${host_arch}" in arm64|aarch64) h=arm64 ;; *) h=amd64 ;; esac
[[ "${arch}" != "${h}" ]] && suffix="-${arch}"
target_dir="${GATEWAY_LINUX_TARGET:-${here}/target/gateway-linux${suffix}}"
mkdir -p "$target_dir" "$here/dist/$arch"
mount_args=(-v "$here":/src -w /src)
docker run --rm --platform "linux/${arch}" --label dev.ployrix.gateway-build=1 \
  "${mount_args[@]}" -v "$target_dir":/target \
  -v "${CARGO_HOME:-$HOME/.cargo}/registry":/usr/local/cargo/registry \
  -e CARGO_TARGET_DIR=/target -e CARGO_INCREMENTAL=0 \
  "$toolchain" cargo build --release --locked --target "$triple" \
    -p ployrix-gateway -p ployrix-gateway-bench ${features:+--features "$features"}
for bin in ployrix-gateway loadgen bench-backend h1-ceiling; do
  cp "$target_dir/$triple/release/$bin" "$here/dist/$arch/$bin"
done
# The public CAs, so ACME and other outbound TLS work in the scratch image
# without a mount (taken from the same pinned toolchain image).
docker run --rm --platform "linux/${arch}" --label dev.ployrix.gateway-build=1 \
  "$toolchain" cat /etc/ssl/certs/ca-certificates.crt > "$here/dist/$arch/ca-certificates.crt"
[ -s "$here/dist/$arch/ca-certificates.crt" ] || { echo "no CA bundle in $toolchain" >&2; exit 1; }
mkdir -p "$here/dist/$arch/state"
docker build --platform "linux/$arch" -t "ployrix-gateway:$tag" "$here"
docker build --platform "linux/$arch" -t "ployrix-gateway-bench:$tag" -f "$here/bench/Dockerfile" "$here"
ls -l "$here/dist/$arch"
