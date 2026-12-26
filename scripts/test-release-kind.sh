#!/usr/bin/env bash
# Checks scripts/release-kind.sh: which release is the latest one, and which
# of the image's moving tags a version gets.
set -Eeuo pipefail
S="$(cd "$(dirname "$0")" && pwd)/release-kind.sh"
fail() { echo "test-release-kind: $*" >&2; exit 1; }
n=0
# is <kind> <latest> <minor> <tag> [published tag...]
is() {
  local kind="$1" latest="$2" minor="$3" tag="$4" got
  shift 4
  got="$(printf '%s\n' "$@" | "$S" "$tag")"
  [ "$got" = "$kind" ] || fail "$tag beside '$*' is '$got', not '$kind'"
  got="$(printf '%s\n' "$@" | "$S" --image "$tag")"
  [ "$got" = "latest=$latest"$'\n'"minor=$minor" ] || fail "$tag beside '$*' as an image: $got"
  n=$((n + 1))
}

# The first ones; a release does not stand in its own way.
is latest true false v0.1.0-beta.1
is latest true false v0.1.0-beta.1 v0.1.0-beta.1
is latest true true v0.1.0
is latest true true v0.1.0 v0.1.0
is latest true false v2.3.4-beta.12
is latest true true v10.0.20
# Betas are the latest as long as there is nothing else, in their order.
is latest true false v0.1.0-beta.2 v0.1.0-beta.1
is latest true false v0.1.0-beta.10 v0.1.0-beta.9 v0.1.0-beta.2
is prerelease false false v0.1.0-beta.9 v0.1.0-beta.10
is latest true false v0.2.0-beta.1 v0.1.0-beta.10 v0.2.0-rc.1
# A final version takes over, whatever betas there are, and keeps the place.
is latest true true v0.1.0 v0.1.0-beta.1 v0.1.0-beta.10
is latest true true v0.1.0 v0.2.0-beta.1
is prerelease false false v0.2.0-beta.1 v0.1.0
is prerelease false false v0.1.0-beta.3 v0.1.0
# Final versions in their order, as numbers.
is latest true true v0.10.0 v0.9.0 v0.9.12
is latest true true v1.0.0 v0.99.99
is older false false v0.9.0 v0.10.0 v0.9.1
is older false true v0.9.2 v0.10.0 v0.9.1
is older false true v0.9.2 v0.10.0 v0.9.1 v0.9.2 v0.9.3-beta.1
is older false false v1.0.9 v1.0.10
is latest true true v1.0.99999999999999999999 v1.0.9999999999999999999
is older false false v1.0.9999999999999999999 v1.0.99999999999999999999
# Everything else is never the latest, and nothing else counts.
for t in v0.1.0-rc.1 v0.1.0-alpha v0.1.0-alpha.1 v0.1.0-dev v0.1.0-beta v0.1.0-beta.1.1 \
  v0.1.0-beta.1-dev v0.1.0-beta.01 v0.1.0-betax.1 v0.1.0-nightly v0.1.0+build v01.1.0 v0.1 \
  x0.1.0 '*' '-n'; do
  is prerelease false false "$t"
  is latest true true v0.0.1 "$t"
done
is prerelease false false $'v0.1.0\nv0.2.0'
# The last line may lack its end.
got="$(printf 'v0.1.0\nv0.3.0' | "$S" v0.2.0)"
[ "$got" = older ] || fail "a last line without an end was not read: $got"
for bad in "" "v1.0.0 v2.0.0"; do
  read -ra words <<<"$bad"
  if "$S" ${words[@]+"${words[@]}"} </dev/null >/dev/null 2>&1; then fail "'$bad' was taken for a tag"; fi
done
echo "test-release-kind: all $n checks passed"
