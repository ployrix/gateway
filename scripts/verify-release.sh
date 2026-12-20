#!/bin/sh
# Verifies a Ployrix Gateway release folder with OpenSSL 3+ and coreutils
# (or busybox) only:
#
#   verify-release.sh <release folder> --public-key <base64 Ed25519 public key>
#                     [--min-version X.Y.Z] [--max-age-days N]
#
# 1. manifest.json is signed by the key (manifest.json.sig, base64);
# 2. the manifest is written exactly as release tooling writes it (one
#    layout, read line by line; it is described in install.sh, "The
#    manifest's layout") and names product ployrix-gateway;
# 3. every file the manifest lists is in the folder with that SHA-256;
# 4. SHA256SUMS is present and matches the folder; files nobody lists are
#    named;
# 5. with --min-version, the release is not older (an old signed release
#    still verifies otherwise; a pre-release of X.Y.Z is older than X.Y.Z);
# 6. the manifest's date ("released", if it has one): a release signed more
#    than a year ago, or dated after this machine's clock, gets a warning;
#    with --max-age-days N, one older than N days (or without a date) is
#    refused. Age is not refused by default: the newest release can be old,
#    and a folder must verify on a machine without network or a good clock.
# Exit 0 only if all hold. Nothing is changed. The manifest is copied before
# it is checked; the folder itself should not be writable by others while
# this runs and until the files are installed.
#
# The rules live in one place: the release_verify function of install.sh,
# which the one-line installer runs on what it downloads. This script reads
# that file and calls the function; it holds no rule of its own
# (scripts/test-install.sh fails if it grows one). install.sh must be next
# to this script, as in the repository's scripts/ folder: the copy you
# trust, not one taken from the folder that is being checked.
set -eu
vr_die() { printf 'verify-release: %s\n' "$*" >&2; exit 1; }

vr_dir="" vr_key="" vr_min="" vr_max_age=""
while [ $# -gt 0 ]; do
  case "$1" in
    --public-key)
      [ $# -ge 2 ] || vr_die "--public-key needs a value"
      vr_key="$2"
      shift 2 ;;
    --min-version)
      [ $# -ge 2 ] || vr_die "--min-version needs a value"
      vr_min="$2"
      shift 2 ;;
    --max-age-days)
      [ $# -ge 2 ] || vr_die "--max-age-days needs a value"
      vr_max_age="$2"
      shift 2 ;;
    -h | --help) sed -n '2,32p' "$0"; exit 0 ;;
    -*) vr_die "unknown option $1" ;;
    *)
      [ -z "$vr_dir" ] || vr_die "one folder only"
      vr_dir="$1"
      shift ;;
  esac
done
if ! { [ -n "$vr_dir" ] && [ -n "$vr_key" ]; }; then vr_die "usage: $0 <release folder> --public-key <base64>"; fi

vr_here="$(cd "$(dirname "$0")" && pwd)"
[ -f "$vr_here/install.sh" ] || vr_die "install.sh must be next to this script (in $vr_here): it holds the checks"
# Tells install.sh that only its functions are wanted.
ployrix_gateway_release_check_only() { :; }
# shellcheck source-path=SCRIPTDIR source=install.sh
. "$vr_here/install.sh"
PROG=verify-release

vr_work="$(mktemp -d)"
trap 'rm -rf -- "$vr_work"' EXIT
release_verify "$vr_dir" "$vr_key" "$vr_min" "$vr_max_age" "" "$vr_work"
