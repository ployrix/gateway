#!/usr/bin/env bash
# Builds the static Linux binaries of a release (gateway, admin panel,
# installer) for the host's architecture inside the pinned Rust image of
# Dockerfile.source. Needs only Docker. Build the panel first
# (apps/gateway-admin: pnpm install --frozen-lockfile && pnpm build) so the
# admin binary embeds it.
#
#   PLOYRIX_GATEWAY_RELEASE_KEY=<base64> scripts/build-release-binaries.sh \
#       --arch amd64|arm64 --out DIR [--features release,...]
#   scripts/build-release-binaries.sh --unsigned-dev --arch amd64|arm64 --out DIR
#   scripts/build-release-binaries.sh --gateway-only --features release,kubernetes \
#       --arch amd64|arm64 --out DIR
#
# Writes DIR/ployrix-gateway-linux-<x86_64|aarch64>, the same for -admin and
# -installer, and DIR/ca-certificates-<arch>.crt (the public CAs for the image).
# --features (default `release`): see scripts/features.sh. --gateway-only builds
# the gateway alone, for an image: no key is needed, as only the installer has
# one.
#
# PLOYRIX_GATEWAY_RELEASE_KEY (required): the release public key, Ed25519,
#   32 bytes as base64 (what scripts/release.sh prints). It is compiled into
#   the installer, which then installs only releases signed with it. Only
#   the public key: the private key never comes near a build.
# PLOYRIX_GATEWAY_RELEASE_URL (optional, https): compiled in as the default
#   place the panel looks for updates.
# --unsigned-dev (or PLOYRIX_GATEWAY_UNSIGNED_DEV_BUILD=1): build without a
#   key, for development and tests. Such an installer cannot verify a release
#   and installs only with --allow-unsigned; never publish these binaries.
set -Eeuo pipefail

die() { printf 'build-release-binaries: %s\n' "$*" >&2; exit 1; }

ARCH="" OUT="" FEATURES="release" GATEWAY_ONLY=0 UNSIGNED="${PLOYRIX_GATEWAY_UNSIGNED_DEV_BUILD:-0}"
RELEASE_KEY="${PLOYRIX_GATEWAY_RELEASE_KEY:-}" RELEASE_URL="${PLOYRIX_GATEWAY_RELEASE_URL:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --arch) ARCH="${2:?--arch needs a value}"; shift 2 ;;
    --out) OUT="${2:?--out needs a value}"; shift 2 ;;
    --features) FEATURES="${2?--features needs a value}"; shift 2 ;;
    --unsigned-dev) UNSIGNED=1; shift ;;
    --gateway-only) GATEWAY_ONLY=1; shift ;;
    -h|--help) sed -n '2,29p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done
case "$ARCH" in
  amd64) triple=x86_64-unknown-linux-musl; m=x86_64 ;;
  arm64) triple=aarch64-unknown-linux-musl; m=aarch64 ;;
  *) die "--arch must be amd64 or arm64" ;;
esac
[[ -n "$OUT" ]] || die "--out DIR is required"
FEATURES="$("$(dirname "${BASH_SOURCE[0]}")/features.sh" "$FEATURES")" || die "--features: comma-separated feature names"
# The key the installer will trust, decided before anything is built.
if [[ "$GATEWAY_ONLY" == 1 ]]; then
  RELEASE_KEY="" RELEASE_URL=""
elif [[ "$UNSIGNED" == 1 ]]; then
  [[ -z "$RELEASE_KEY" ]] || die "--unsigned-dev and PLOYRIX_GATEWAY_RELEASE_KEY exclude each other"
  [[ -z "$RELEASE_URL" ]] || die "--unsigned-dev and PLOYRIX_GATEWAY_RELEASE_URL exclude each other"
  printf 'warning: UNSIGNED DEVELOPMENT BUILD: the installer has no release key and cannot verify a release; do not publish these binaries\n' >&2
else
  [[ -n "$RELEASE_KEY" ]] || die "PLOYRIX_GATEWAY_RELEASE_KEY is not set: a release build needs the release public key (base64 Ed25519) so that its installer can verify what it installs. For development binaries pass --unsigned-dev"
  # 32 bytes as standard base64: 43 characters and one "=".
  [[ "$RELEASE_KEY" =~ ^[A-Za-z0-9+/]{43}=$ ]] || die "PLOYRIX_GATEWAY_RELEASE_KEY must be an Ed25519 public key, 32 bytes as base64 (44 characters)"
  # In its one spelling: the 43rd character carries two unused bits, so 44
  # characters of the right alphabet can still be a text the installer's
  # strict decoder refuses (it would then verify nothing). Decoded and
  # encoded again, a canonical key comes back unchanged.
  command -v openssl >/dev/null || die "openssl is required (to check the release key's encoding)"
  again="$(printf '%s' "$RELEASE_KEY" | openssl base64 -d -A 2>/dev/null | openssl base64 -A 2>/dev/null)" || again=""
  [[ "$again" == "$RELEASE_KEY" ]] || die "PLOYRIX_GATEWAY_RELEASE_KEY is not canonical base64 (decoded and encoded again it reads ${again:-nothing}); use the key exactly as scripts/release.sh prints it"
  [[ -z "$RELEASE_URL" || "$RELEASE_URL" =~ ^https://[^[:space:]]+$ ]] || die "PLOYRIX_GATEWAY_RELEASE_URL must be an https URL"
fi
command -v docker >/dev/null || die "docker is required"

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
image="$(sed -n 's/^ARG RUST_IMAGE=//p' "$here/Dockerfile.source" | head -1)"
[[ -n "$image" ]] || die "no RUST_IMAGE pin in Dockerfile.source"
cargo_features=""
IFS=',' read -r -a wanted <<<"$FEATURES"
for f in ${wanted[@]+"${wanted[@]}"}; do
  cargo_features="${cargo_features:+$cargo_features,}ployrix-gateway/$f"
  # The AI Gateway preview has its part of the panel API in the admin program.
  [[ "$f" != ai-gateway || "$GATEWAY_ONLY" == 1 ]] || cargo_features="$cargo_features,ployrix-gateway-admin/ai-gateway"
done

programs="ployrix-gateway"
[[ "$GATEWAY_ONLY" == 1 ]] || programs="ployrix-gateway ployrix-gateway-admin ployrix-gateway-installer"

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
target="${GATEWAY_RELEASE_TARGET:-$here/target/release-$ARCH}"
mkdir -p "$target"
[[ "$GATEWAY_ONLY" == 1 || -f "$here/apps/gateway-admin/dist/index.html" ]] \
  || printf 'warning: no apps/gateway-admin/dist: the admin binary will not embed the panel\n' >&2

mount_args=(-v "$here":/src:ro -w /src)
remap_prefix=/src

docker run --rm --platform "linux/$ARCH" --label dev.ployrix.gateway-build=1 \
  "${mount_args[@]}" -v "$target":/target -v "$OUT":/out \
  -e CARGO_TARGET_DIR=/target -e CARGO_INCREMENTAL=0 -e "TRIPLE=$triple" -e "M=$m" \
  -e "FEATURES=$cargo_features" -e "PROGRAMS=$programs" \
  -e "PLOYRIX_GATEWAY_RELEASE_KEY=$RELEASE_KEY" -e "PLOYRIX_GATEWAY_RELEASE_URL=$RELEASE_URL" \
  -e "RUSTFLAGS=--remap-path-prefix=${remap_prefix}=/ployrix-gateway -C target-feature=+crt-static" \
  "$image" sh -euc '
    set --
    for p in $PROGRAMS; do set -- "$@" -p "$p"; done
    cargo build --release --locked --target "$TRIPLE" "$@" ${FEATURES:+--features "$FEATURES"}
    for p in $PROGRAMS; do
      cp "/target/$TRIPLE/release/$p" "/out/$p-linux-$M"
      chmod 0755 "/out/$p-linux-$M"
      if readelf -d "/out/$p-linux-$M" 2>/dev/null | grep -q NEEDED; then echo "$p: not static" >&2; exit 1; fi
    done
    cp /etc/ssl/certs/ca-certificates.crt "/out/ca-certificates-'"$ARCH"'.crt"
    case " $PROGRAMS " in *" ployrix-gateway-installer "*) ;; *) exit 0 ;; esac
    # The installer that was just built must report the key it was given
    # (or none, for a development build): a stale or miswired build fails
    # here. `release-key` fails for a key the installer itself would not
    # verify with (not 32 bytes, not canonical base64, or a point of small
    # order, for which anyone can sign), and so does this build.
    pinned=$("/out/ployrix-gateway-installer-linux-$M" release-key) || {
      echo "the installer that was built refuses its own release key; nothing it installs could be verified" >&2; exit 1
    }
    if [ "$pinned" != "${PLOYRIX_GATEWAY_RELEASE_KEY:-none}" ]; then
      echo "the installer reports release key \"$pinned\", not the one this build was given" >&2; exit 1
    fi
  '
ls -l "$OUT"
