#!/usr/bin/env bash
# Builds a signed Ployrix Gateway release folder (docs/STANDALONE.md →
# Checking a release):
#
#   scripts/release.sh --version X.Y.Z --base-url URL --key FILE --out DIR
#                      [--expect-public-key B64] [--arch amd64,arm64]
#                      [--bin-dir DIR] [--features LIST] [--allow-dirty]
#
# or in two steps, so that the private key is only ever near a step that
# runs nothing but this script, openssl and python3's standard library:
#
#   scripts/release.sh --assemble-only --public-key B64 --version X.Y.Z \
#                      --out DIR [--arch ..] [--bin-dir DIR] [--features LIST]
#   scripts/release.sh --sign-only --key FILE --version X.Y.Z --base-url URL \
#                      --out DIR [--expect-public-key B64] [--arch ..]
#
# --assemble-only  binaries, SBOMs, unit, install.sh and BUILDINFO; no
#             private key, no manifest. Third-party tools (cargo, pnpm) and
#             the built installer run here
# --sign-only writes and signs the manifest of a folder made by
#             --assemble-only, then SHA256SUMS, and checks the result. Runs
#             no program from the folder and no cargo or pnpm
# --version   must equal the workspace version (Cargo.toml)
# --base-url  where the files will be downloaded from (manifest URLs)
# --key       Ed25519 private key, PEM (openssl genpkey -algorithm ed25519);
#             read by openssl only, never copied or printed. Its public half
#             is compiled into the installers this run builds
#             (PLOYRIX_GATEWAY_RELEASE_KEY of build-release-binaries.sh), and
#             every installer in the release must carry it: one built for
#             another key, or without one (--unsigned-dev), is refused
# --public-key  (--assemble-only) the base64 Ed25519 public key the
#             installers must carry
# --out       new or empty folder for the release (--sign-only: the
#             assembled folder)
# --expect-public-key  the base64 Ed25519 public key installers pin: the
#             key must match it (a wrong or rotated key is refused before
#             anything is signed)
# --arch      default amd64,arm64
# --bin-dir   take already built binaries from DIR (as build-release-
#             binaries.sh writes them) instead of building; one folder may
#             hold both architectures; give the --features they were built
#             with, so the SBOMs describe them
# --features  extra gateway features for the build (default `release`: the
#             list in scripts/features.sh)
# --allow-dirty  release from a tree with uncommitted changes (refused
#             otherwise; BUILDINFO records it)
#
# Writes, per architecture: ployrix-gateway-linux-<m>, ployrix-gateway-
# admin-linux-<m>, ployrix-gateway-installer-linux-<m> and a CycloneDX SBOM
# for each (<file>.cdx.json); then the systemd unit, install.sh (the
# one-line installer, scripts/install.sh with the release public key and
# this release's version written into it by scripts/stamp-install.sh),
# BUILDINFO, manifest.json (product ployrix-gateway, the time of signing
# as "released", and every other file of the folder as an asset with URL
# and SHA-256: <part>-linux-<m>, sbom-<part>-linux-<m>, install-script,
# systemd-unit and buildinfo, so the signature vouches for all of them),
# manifest.json.sig (Ed25519, base64) and SHA256SUMS, and checks the folder
# with scripts/verify-release.sh. SOURCE_DATE_EPOCH, if set, is the time
# written as "released". Needs bash, Docker (when building), cargo (for
# `cargo tree`, nothing is compiled on the host), python3, openssl 3 and
# pnpm (the panel's node_modules, for its SBOM); --sign-only needs bash,
# python3 and openssl only.
set -Eeuo pipefail
die() { printf 'release: %s\n' "$*" >&2; exit 1; }
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

VERSION="" BASE_URL="" KEY="" OUT="" ARCHES="amd64,arm64" BIN="" FEATURES="release" EXPECT="" ALLOW_DIRTY=0
MODE=all PUBLIC=""
while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="${2:?}"; shift 2 ;;
    --base-url) BASE_URL="${2:?}"; shift 2 ;;
    --key) KEY="${2:?}"; shift 2 ;;
    --out) OUT="${2:?}"; shift 2 ;;
    --arch) ARCHES="${2:?}"; shift 2 ;;
    --bin-dir) BIN="${2:?}"; shift 2 ;;
    --features) FEATURES="${2?}"; shift 2 ;;
    --expect-public-key) EXPECT="${2:?}"; shift 2 ;;
    --allow-dirty) ALLOW_DIRTY=1; shift ;;
    --assemble-only) [ "$MODE" = all ] || die "--assemble-only and --sign-only exclude each other"; MODE=assemble; shift ;;
    --sign-only) [ "$MODE" = all ] || die "--assemble-only and --sign-only exclude each other"; MODE=sign; shift ;;
    --public-key) PUBLIC="${2:?}"; shift 2 ;;
    -h|--help) sed -n '2,60p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done
case "$MODE" in
  all) [ -n "$VERSION" ] && [ -n "$BASE_URL" ] && [ -n "$KEY" ] && [ -n "$OUT" ] || die "--version, --base-url, --key and --out are required (--help)"
       [ -z "$PUBLIC" ] || die "--public-key goes with --assemble-only (here the key file says it; see --expect-public-key)" ;;
  assemble) [ -n "$VERSION" ] && [ -n "$PUBLIC" ] && [ -n "$OUT" ] || die "--assemble-only needs --version, --public-key and --out (--help)"
       [ -z "$KEY" ] || die "--assemble-only takes no --key: the private key stays away from the build's tools" ;;
  sign) [ -n "$VERSION" ] && [ -n "$BASE_URL" ] && [ -n "$KEY" ] && [ -n "$OUT" ] || die "--sign-only needs --version, --base-url, --key and --out (--help)"
       [ -z "$BIN$PUBLIC" ] || die "--sign-only signs an assembled folder: no --bin-dir, no --public-key" ;;
esac
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || die "version $VERSION is not X.Y.Z[-pre]"
ws=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' "$here/Cargo.toml" | head -1)
# Exactly, pre-release tag included: the programs report the workspace
# version, and an installation compares it with the next release's.
[ "$VERSION" = "$ws" ] || die "version $VERSION does not match the workspace version $ws"
if [ "$MODE" != assemble ]; then
  [[ "$BASE_URL" =~ ^https://[A-Za-z0-9._~:/%+-]+$ ]] || die "--base-url must be an https URL of plain characters"
  BASE_URL="${BASE_URL%/}"
  [ -f "$KEY" ] && [ ! -L "$KEY" ] || die "--key must be a regular file"
  case "$(stat -c %a "$KEY" 2>/dev/null || stat -f %Lp "$KEY")" in 600|400) ;; *) die "--key must be readable by its owner only (chmod 600)";; esac
  openssl pkey -in "$KEY" -noout 2>/dev/null || die "--key is not a private key openssl can read"
  PUB=$(openssl pkey -in "$KEY" -pubout -outform DER | tail -c 32 | base64 | tr -d '\n')
  # The key installers pin, said by whoever releases: a wrong or rotated
  # key would make a release nobody can install.
  [ -n "$EXPECT" ] || [ "$ALLOW_DIRTY" = 1 ] || die "--expect-public-key is required (the key installers pin; only a test release, --allow-dirty, goes without)"
  [ -z "$EXPECT" ] || [ "$PUB" = "$EXPECT" ] || die "--key does not match --expect-public-key (wrong or rotated signing key)"
else
  PUB="$PUBLIC"
fi
[[ "$PUB" =~ ^[A-Za-z0-9+/]{43}=$ ]] || die "the public key must be 32 bytes as base64 (44 characters)"
FEATURES="$("$here/scripts/features.sh" "$FEATURES")" || die "--features: comma-separated feature names"
IFS=',' read -r -a arches <<<"$ARCHES"
for arch in "${arches[@]}"; do
  case "$arch" in amd64|arm64) ;; *) die "--arch: amd64 or arm64, not $arch" ;; esac
done
machine() { case "$1" in amd64) echo x86_64 ;; arm64) echo aarch64 ;; esac; }
sha() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
if [ "$MODE" = sign ]; then
  [ -d "$OUT" ] || die "--sign-only: $OUT is not a folder (make it with --assemble-only)"
  OUT="$(cd "$OUT" && pwd)"
  # Never a manifest, signature or sums somebody else wrote: they are made here.
  for f in manifest.json manifest.json.sig SHA256SUMS; do
    [ ! -e "$OUT/$f" ] && [ ! -L "$OUT/$f" ] || die "--sign-only: $OUT already has $f; sign a folder as --assemble-only left it"
  done
  for t in python3 openssl; do command -v "$t" >/dev/null || die "$t is required"; done
else
  mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
  [ -z "$(ls -A "$OUT")" ] || die "$OUT is not empty"
  for t in python3 openssl cargo pnpm; do command -v "$t" >/dev/null || die "$t is required"; done
fi

COMMIT=$(git -C "$here" rev-parse HEAD 2>/dev/null || echo unknown)
DIRTY=$( [ -n "$(git -C "$here" status --porcelain --untracked-files=no 2>/dev/null)" ] && echo true || echo false)
[ "$DIRTY" = false ] || [ "$ALLOW_DIRTY" = 1 ] || die "the source tree has uncommitted changes (commit them, or --allow-dirty for a test release)"

if [ "$MODE" != sign ]; then
# 1. Binaries -----------------------------------------------------------------
for arch in "${arches[@]}"; do
  m="$(machine "$arch")"
  src="$BIN"
  if [ -z "$src" ]; then
    src="$OUT/.build-$arch"
    # The installers pin the key this release is signed with.
    PLOYRIX_GATEWAY_RELEASE_KEY="$PUB" PLOYRIX_GATEWAY_UNSIGNED_DEV_BUILD=0 \
      "$here/scripts/build-release-binaries.sh" --arch "$arch" --out "$src" --features "$FEATURES" >&2
  fi
  for part in gateway gateway-admin gateway-installer; do
    f="ployrix-$part-linux-$m"
    [ -f "$src/$f" ] || die "no $f in $src"
    install -m 0755 "$src/$f" "$OUT/$f"
  done
  # Built here or taken from --bin-dir: an installer that does not carry
  # this key could not install the release it ships in. An installer this
  # machine can run is asked for its key (`release-key`); one of another
  # architecture cannot be run, so for it, and only for it, the key is
  # searched as a string in the file (scripts/check-installer-key.sh).
  "$here/scripts/check-installer-key.sh" "$OUT/ployrix-gateway-installer-linux-$m" "$PUB" >&2 \
    || die "ployrix-gateway-installer-linux-$m in $src does not carry the release public key $PUB (build it with PLOYRIX_GATEWAY_RELEASE_KEY=$PUB scripts/build-release-binaries.sh)"
  if [ -z "$BIN" ]; then rm -rf "$src"; fi
done

# 2. SBOMs (what each binary is built from) ------------------------------------
[ -d "$here/apps/gateway-admin/node_modules" ] || (cd "$here/apps/gateway-admin" && pnpm install --frozen-lockfile --ignore-scripts >&2)
for arch in "${arches[@]}"; do
  m="$(machine "$arch")"
  triple="$m-unknown-linux-musl"
  python3 -I "$here/scripts/sbom.py" --package ployrix-gateway --target "$triple" --features "$FEATURES" \
    --version "$VERSION" --name "ployrix-gateway-linux-$m" --out "$OUT/ployrix-gateway-linux-$m.cdx.json"
  python3 -I "$here/scripts/sbom.py" --package ployrix-gateway-admin --target "$triple" --npm apps/gateway-admin \
    --version "$VERSION" --name "ployrix-gateway-admin-linux-$m" --out "$OUT/ployrix-gateway-admin-linux-$m.cdx.json"
  python3 -I "$here/scripts/sbom.py" --package ployrix-gateway-installer --target "$triple" \
    --version "$VERSION" --name "ployrix-gateway-installer-linux-$m" --out "$OUT/ployrix-gateway-installer-linux-$m.cdx.json"
done

# 3. Unit, install.sh and BUILDINFO --------------------------------------------
install -m 0644 "$here/deploy/systemd/ployrix-gateway.service" "$OUT/ployrix-gateway.service"
# The one-line installer verifies what it downloads with the key this
# release is signed with, and installs nothing older than this release:
# the key and the version (the workspace's, which is $VERSION, checked
# above) are written into its copy here.
"$here/scripts/stamp-install.sh" "$PUB" "$OUT/install.sh" >&2 || die "install.sh could not be made for the release"
image="$(sed -n 's/^ARG RUST_IMAGE=//p' "$here/Dockerfile.source" | head -1)"
{
  echo "product ployrix-gateway"
  echo "version $VERSION"
  echo "commit $COMMIT"
  echo "dirty $DIRTY"
  echo "toolchain_image $image"
  echo "features default,$FEATURES"
  echo "profile release (see Cargo.toml [profile.release]); static musl, +crt-static"
  if [ -n "$BIN" ]; then
    echo "build prebuilt binaries taken from --bin-dir (not built by this run; commit above is the source tree's)"
  else
    echo "build scripts/build-release-binaries.sh (cargo build --release --locked inside the toolchain image)"
  fi
  echo "panel pnpm install --frozen-lockfile && pnpm build (apps/gateway-admin, embedded in the admin binary)"
  for arch in "${arches[@]}"; do echo "platform linux/$arch"; done
} > "$OUT/BUILDINFO"
fi
if [ "$MODE" = assemble ]; then
  printf 'release: assembled, not signed: %s (installers carry %s)\n' "$OUT" "$PUB" >&2
  exit 0
fi

# 4. Manifest, signature, sums -------------------------------------------------
# What is signed is what is in the folder now: every program must be there,
# and every installer must carry the key that signs (a string search when
# the folder was assembled elsewhere: nothing from it is run next to the
# private key).
for arch in "${arches[@]}"; do
  m="$(machine "$arch")"
  for part in gateway gateway-admin gateway-installer; do
    f="$OUT/ployrix-$part-linux-$m"
    [ -f "$f" ] && [ ! -L "$f" ] || die "no ployrix-$part-linux-$m in $OUT"
  done
  if [ "$MODE" = sign ]; then
    "$here/scripts/check-installer-key.sh" "$OUT/ployrix-gateway-installer-linux-$m" "$PUB" --no-exec >&2 \
      || die "ployrix-gateway-installer-linux-$m does not carry the public half of --key; nothing was signed"
  fi
done
# install.sh as this checkout's scripts/install.sh with the public half of
# the key and this release's version in it: one that still has a
# placeholder would verify nothing on the servers it runs on, or take any
# older release from its source, and one with another key, another version
# or another line is not what this repository ships. The file is compared,
# never run.
[ -f "$OUT/install.sh" ] && [ ! -L "$OUT/install.sh" ] || die "no install.sh in $OUT; nothing was signed"
[ "$(grep -cxF -- "RELEASE_VERSION=\"$VERSION\"" "$OUT/install.sh")" = 1 ] \
  || die "install.sh in $OUT is not stamped with release $VERSION (its line RELEASE_VERSION=\"...\" is missing, still the placeholder, or names another release); nothing was signed"
"$here/scripts/stamp-install.sh" --check "$PUB" "$OUT/install.sh" >&2 \
  || die "install.sh in $OUT is not scripts/install.sh with the release key and version in it (a placeholder is still there, or the file was changed); nothing was signed"
# What the manifest lists besides the programs: the signature covers a file
# only through its hash there.
for arch in "${arches[@]}"; do
  m="$(machine "$arch")"
  for part in gateway gateway-admin gateway-installer; do
    f="$OUT/ployrix-$part-linux-$m.cdx.json"
    [ -f "$f" ] && [ ! -L "$f" ] || die "no ployrix-$part-linux-$m.cdx.json in $OUT; nothing was signed"
  done
done
for f in ployrix-gateway.service BUILDINFO; do
  [ -f "$OUT/$f" ] && [ ! -L "$OUT/$f" ] || die "no $f in $OUT; nothing was signed"
done
RELEASED="$(python3 -I -c 'import os, time; print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(os.environ.get("SOURCE_DATE_EPOCH") or time.time()))))')"
python3 -I - "$OUT" "$VERSION" "$BASE_URL" "$RELEASED" "${arches[@]}" <<'PY'
import hashlib, json, sys
out, version, base, released, *arches = sys.argv[1:]
assets = {}
def asset(name, f):
    h = hashlib.sha256(open(f"{out}/{f}", "rb").read()).hexdigest()
    assets[name] = {"url": f"{base}/{f}", "sha256": h}
for arch in arches:
    m = {"amd64": "x86_64", "arm64": "aarch64"}[arch]
    for part in ("gateway", "gateway-admin", "gateway-installer"):
        asset(f"{part}-linux-{m}", f"ployrix-{part}-linux-{m}")
        # What the program is built from.
        asset(f"sbom-{part}-linux-{m}", f"ployrix-{part}-linux-{m}.cdx.json")
# The one-line installer: users fetch it first, so it is signed like the programs.
asset("install-script", "install.sh")
# The unit and the build record: every file of the release is in the
# manifest, so nothing in SHA256SUMS stands without the signature.
asset("systemd-unit", "ployrix-gateway.service")
asset("buildinfo", "BUILDINFO")
# The layout scripts/verify-release.sh reads: sorted names, one a line.
doc = {"product": "ployrix-gateway", "released": released, "version": version, "assets": assets}
open(f"{out}/manifest.json", "w").write(json.dumps(doc, indent=1, sort_keys=True) + "\n")
PY
openssl pkeyutl -sign -inkey "$KEY" -rawin -in "$OUT/manifest.json" | base64 | tr -d '\n' > "$OUT/manifest.json.sig"
sums=$(cd "$OUT" && for f in *; do printf '%s  %s\n' "$(sha "$f")" "$f"; done)
printf '%s\n' "$sums" > "$OUT/SHA256SUMS"

# 5. Check it as a user would --------------------------------------------------
"$here/scripts/verify-release.sh" "$OUT" --public-key "${EXPECT:-$PUB}" >&2
printf 'release: %s (public key %s)\n' "$OUT" "$PUB" >&2
