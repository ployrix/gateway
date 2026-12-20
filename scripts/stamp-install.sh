#!/bin/sh
# Writes the release public key and the release's version into a copy of
# scripts/install.sh, or checks that a copy carries them:
#
#   scripts/stamp-install.sh [--version X.Y.Z[-pre]] <base64 Ed25519 public key> <new file>
#   scripts/stamp-install.sh --check [--version X.Y.Z[-pre]] <base64 Ed25519 public key> <file>
#
# scripts/install.sh has two lines that hold a placeholder:
# RELEASE_KEY="..." (without a key the script verifies nothing and refuses
# to install) and RELEASE_VERSION="..." (the release the script belongs
# to: it installs no release older than that). A release ships the script
# with both lines filled in (scripts/release.sh calls this), so
# `curl ... | sudo sh` verifies what it downloads with the key the release
# was signed with, and takes no older release from its source.
#
# The version is the workspace version (Cargo.toml), which is what a
# release is made of; --version names another (the tests of install.sh).
#
# --check: the file is exactly this checkout's scripts/install.sh with the
# key and the version in those two lines: no placeholder left, no other
# key, no other version, no other difference. Nothing from the file is run
# (the signing step of a release uses this).
#
# Only the public key is ever given to this script.
set -eu
die() { printf 'stamp-install: %s\n' "$*" >&2; exit 1; }
here="$(cd "$(dirname "$0")" && pwd)"
src="$here/install.sh"
key_line='RELEASE_KEY="@RELEASE_KEY@"'
version_line='RELEASE_VERSION="@RELEASE_VERSION@"'

check=0 version=""
while [ $# -gt 0 ]; do
  case "$1" in
    --check) check=1; shift ;;
    --version)
      [ $# -ge 2 ] || die "--version needs a value"
      version="$2"
      shift 2 ;;
    *) break ;;
  esac
done
[ $# -eq 2 ] || die "usage: $0 [--check] [--version X.Y.Z] <base64 public key> <file>"
key="$1" out="$2"
# 32 bytes as standard base64: 43 characters of the alphabet and one "=".
[ "${#key}" = 44 ] || die "the public key must be 32 bytes as base64 (44 characters)"
case "$key" in
  *[!A-Za-z0-9+/=]* | *=?*) die "the public key must be 32 bytes as base64 (44 characters)" ;;
  *=) ;;
  *) die "the public key must be 32 bytes as base64 (44 characters)" ;;
esac
# In its one spelling (the installer's decoder refuses the others).
if command -v openssl >/dev/null 2>&1; then
  again="$(printf '%s' "$key" | openssl base64 -d -A 2>/dev/null | openssl base64 -A 2>/dev/null)" || again=""
  [ "$again" = "$key" ] || die "the public key is not canonical base64"
fi
if [ -z "$version" ]; then
  version="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' "$here/../Cargo.toml" 2>/dev/null | head -n 1)"
  [ -n "$version" ] || die "no workspace version in $here/../Cargo.toml (give --version)"
fi
# As install.sh reads a version: numbers without leading zeros, a plain
# pre-release.
num='(0|[1-9][0-9]{0,8})'
printf '%s\n' "$version" | grep -Eqx -- "$num\\.$num\\.$num(-[0-9A-Za-z.-]{1,32})?" \
  || die "version \"$version\" is not MAJOR.MINOR.PATCH[-pre] in its canonical spelling"
[ -f "$src" ] || die "no $src"
[ "$(grep -cxF -- "$key_line" "$src")" = 1 ] || die "$src does not have the one line $key_line"
[ "$(grep -cF -- '@RELEASE_KEY@' "$src")" = 1 ] || die "$src names the key's placeholder more than once"
[ "$(grep -cxF -- "$version_line" "$src")" = 1 ] || die "$src does not have the one line $version_line"
[ "$(grep -cF -- '@RELEASE_VERSION@' "$src")" = 1 ] || die "$src names the version's placeholder more than once"

tmp="$(mktemp)"
trap 'rm -f -- "$tmp"' EXIT
# Neither alphabet has a "|" or anything sed reads specially in a replacement.
sed -e "s|^RELEASE_KEY=\"@RELEASE_KEY@\"\$|RELEASE_KEY=\"$key\"|" \
  -e "s|^RELEASE_VERSION=\"@RELEASE_VERSION@\"\$|RELEASE_VERSION=\"$version\"|" "$src" > "$tmp"
[ "$(grep -cxF -- "RELEASE_KEY=\"$key\"" "$tmp")" = 1 ] || die "the key line was not written"
[ "$(grep -cxF -- "RELEASE_VERSION=\"$version\"" "$tmp")" = 1 ] || die "the version line was not written"
if grep -qF -e '@RELEASE_KEY@' -e '@RELEASE_VERSION@' "$tmp"; then die "a placeholder is still there"; fi
[ "$(wc -l < "$src" | tr -d ' ')" = "$(wc -l < "$tmp" | tr -d ' ')" ] || die "the stamped script has another number of lines"
sh -n "$tmp" || die "the stamped script does not parse"

if [ "$check" = 1 ]; then
  if ! { [ -f "$out" ] && [ ! -L "$out" ]; }; then die "$out is not a regular file"; fi
  if grep -qF -- '@RELEASE_KEY@' "$out"; then
    die "$out still has the placeholder: it carries no release key and would verify nothing"
  fi
  if grep -qF -- '@RELEASE_VERSION@' "$out"; then
    die "$out still has the placeholder of its version: it would take any older release from its source"
  fi
  [ "$(grep -cxF -- "RELEASE_VERSION=\"$version\"" "$out")" = 1 ] \
    || die "$out is not stamped with release $version (its line RELEASE_VERSION=\"...\" names another release, or is missing)"
  cmp -s "$tmp" "$out" || die "$out is not scripts/install.sh with the release key $key and the version $version written into it"
  echo "stamp-install: $out carries the key and the version $version and is otherwise scripts/install.sh"
  exit 0
fi
if ! { [ ! -e "$out" ] && [ ! -L "$out" ]; }; then die "$out exists"; fi
cat "$tmp" > "$out"
chmod 0755 "$out"
echo "stamp-install: $out (release key $key, release $version)"
