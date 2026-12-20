#!/usr/bin/env bash
# Checks that an installer program carries a given release public key: the
# installer then installs only releases signed with that key.
#
#   scripts/check-installer-key.sh <installer file> <base64 key> [--no-exec]
#
# When this machine can run the program (Linux, same architecture), it is
# asked: `<installer> release-key` prints the key it will verify with, or
# `none`. That is the proof used wherever possible.
#
# Otherwise, and with --no-exec (the signing step of a release runs nothing
# that a build produced), the key is looked for as a string in the file.
# This is the weaker check, kept only as the fallback for a program of
# another architecture: it shows that the key's text is in the file, not
# that the installer verifies with it. A release build is also checked the
# strong way where it is built (scripts/build-release-binaries.sh asks the
# installer it has just built).
#
# Exit 0: the installer carries the key. 1: it does not. 2: usage.
set -Eeuo pipefail
[ $# -ge 2 ] || { echo "usage: $0 <installer file> <base64 key> [--no-exec]" >&2; exit 2; }
FILE="$1" KEY="$2" EXEC=1
[ "${3:-}" != --no-exec ] || EXEC=0
[ -f "$FILE" ] && [ ! -L "$FILE" ] || { echo "check-installer-key: $FILE is not a regular file" >&2; exit 2; }
[[ "$KEY" =~ ^[A-Za-z0-9+/]{43}=$ ]] || { echo "check-installer-key: the key must be 32 bytes as base64 (44 characters)" >&2; exit 2; }

# The architecture of a Linux program, from its ELF header (e_machine).
machine_of() {
  local head; head="$(LC_ALL=C od -An -tx1 -N20 "$1" | tr -d ' \n')"
  [ "${head:0:8}" = 7f454c46 ] || { echo other; return; }
  case "${head:36:4}" in 3e00) echo x86_64 ;; b700) echo aarch64 ;; *) echo other ;; esac
}
here=other
if [ "$(uname -s)" = Linux ]; then
  case "$(uname -m)" in x86_64|amd64) here=x86_64 ;; aarch64|arm64) here=aarch64 ;; esac
fi
if [ "$EXEC" = 1 ] && [ "$here" != other ] && [ "$(machine_of "$FILE")" = "$here" ]; then
  run="$FILE"
  [ -x "$run" ] || { run="$(mktemp)"; trap 'rm -f -- "$run"' EXIT; cat "$FILE" > "$run"; chmod 0700 "$run"; }
  case "$run" in /*) ;; *) run="./$run" ;; esac
  pinned="$("$run" release-key 2>/dev/null)" || { echo "check-installer-key: $FILE release-key failed" >&2; exit 1; }
  if [ "$pinned" != "$KEY" ]; then
    echo "check-installer-key: $FILE verifies with \"$pinned\", not with $KEY" >&2
    exit 1
  fi
  echo "check-installer-key: $FILE reports the key (asked the program)"
  exit 0
fi
if LC_ALL=C grep -aqF -- "$KEY" "$FILE"; then
  echo "check-installer-key: $FILE contains the key (string search: the program was not run)"
  exit 0
fi
echo "check-installer-key: $FILE does not carry the release public key $KEY" >&2
exit 1
