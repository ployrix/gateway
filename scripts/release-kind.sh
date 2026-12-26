#!/usr/bin/env bash
# What a release tag is among the releases published so far, whose tags are
# read from standard input, one a line:
#
#   scripts/release-kind.sh v0.1.0-beta.2 < tags
#
#   latest      the newest final version (vX.Y.Z), or the newest beta
#               (vX.Y.Z-beta.N) as long as no final version is published.
#               The one-line installer and the update check download it.
#   older       a final version while a newer one is published: a fix for an
#               older line.
#   prerelease  everything else: a beta once there is a final version or a
#               newer beta, -rc.N, -alpha, -dev, any other suffix.
#
# With --image before the tag it says which of the container image's moving
# tags are this version's: `latest=true|false`, and `minor=true|false` for
# X.Y, which belongs to the newest final version of its line. A job that is
# run again later so never moves them back.
set -Eeuo pipefail
LC_ALL=C; export LC_ALL
usage='usage: release-kind.sh [--image] <tag> < published tags'
image=0
[ "${1:-}" != --image ] || { image=1; shift; }
[ "$#" = 1 ] && [ -n "$1" ] || { echo "$usage" >&2; exit 2; }
tag="$1"
number='(0|[1-9][0-9]*)'
version="^v$number\\.$number\\.$number(-beta\\.$number)?\$"

# Whether version $1 is newer than $2: major, minor, patch and the beta's
# number, in this order. (Numbers of any length; none has leading zeros.)
newer() {
  local -a a b
  local i
  read -ra a <<<"$1"; read -ra b <<<"$2"
  for i in 0 1 2 3; do
    [ "${a[i]}" = "${b[i]}" ] && continue
    [ "${#a[i]}" = "${#b[i]}" ] || { [ "${#a[i]}" -gt "${#b[i]}" ]; return; }
    [[ "${a[i]}" > "${b[i]}" ]]; return
  done
  return 1
}

latest=false minor=false kind=prerelease
if [[ "$tag" =~ $version ]]; then
  own="${BASH_REMATCH[1]} ${BASH_REMATCH[2]} ${BASH_REMATCH[3]} ${BASH_REMATCH[5]:-0}"
  line="${BASH_REMATCH[1]} ${BASH_REMATCH[2]} "
  beta="${BASH_REMATCH[4]}"
  latest=true
  [ -n "$beta" ] || { minor=true; kind=older; }
  while IFS= read -r other || [ -n "$other" ]; do
    [ "$other" != "$tag" ] && [[ "$other" =~ $version ]] || continue
    theirs="${BASH_REMATCH[1]} ${BASH_REMATCH[2]} ${BASH_REMATCH[3]} ${BASH_REMATCH[5]:-0}"
    if [ -n "${BASH_REMATCH[4]}" ]; then
      # A beta is never in the way of a final version.
      [ -n "$beta" ] && newer "$theirs" "$own" && latest=false
    elif [ -n "$beta" ]; then
      latest=false
    elif newer "$theirs" "$own"; then
      latest=false
      [[ "$theirs" != "$line"* ]] || minor=false
    fi
  done
  [ "$latest" = false ] || kind=latest
else
  cat >/dev/null
fi
if [ "$image" = 1 ]; then
  printf 'latest=%s\nminor=%s\n' "$latest" "$minor"
else
  echo "$kind"
fi
