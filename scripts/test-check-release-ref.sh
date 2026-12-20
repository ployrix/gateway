#!/usr/bin/env bash
# Checks scripts/check-release-ref.sh in scratch repositories: a commit of
# the default branch passes; a commit of a side branch, a shallow clone and
# a clone without the branch are refused.
set -Eeuo pipefail
S="$(cd "$(dirname "$0")" && pwd)/check-release-ref.sh"
w="$(mktemp -d)"; trap 'rm -rf -- "$w"' EXIT
fail() { echo "test-check-release-ref: $*" >&2; exit 1; }
g() { git -c user.name=test -c user.email=test@example.test -c commit.gpgsign=false -c init.defaultBranch=main "$@"; }

g init -q --bare "$w/origin.git"
g clone -q "$w/origin.git" "$w/work" 2>/dev/null
cd "$w/work"
g checkout -q -b main
echo one > f; g add f; g commit -q -m one
echo two > f; g commit -q -am two
g push -q origin main
g tag v1.0.0
"$S" origin/main >/dev/null || fail "a commit of the default branch was refused"
"$S" origin/main v1.0.0 >/dev/null || fail "a tag on the default branch was refused"
"$S" origin/main HEAD~1 >/dev/null || fail "an older commit of the default branch was refused"

g checkout -q -b side
echo side > f; g commit -q -am side
g tag v9.9.9
if "$S" origin/main >"$w/out" 2>&1; then fail "a commit of a side branch passed"; fi
grep -q "not in the history of origin/main" "$w/out" || fail "side branch: $(cat "$w/out")"
if "$S" origin/main v9.9.9 >/dev/null 2>&1; then fail "a tag on a side branch passed"; fi
# The side branch pushed under another name does not help.
g push -q origin side
if "$S" origin/main >/dev/null 2>&1; then fail "a pushed side branch passed"; fi
"$S" origin/side >/dev/null || fail "the commit is in its own branch"

if "$S" origin/nosuch >"$w/out" 2>&1; then fail "a missing branch passed"; fi
grep -q "there is no origin/nosuch" "$w/out" || fail "missing branch: $(cat "$w/out")"
if "$S" 'origin/main;id' >/dev/null 2>&1; then fail "a ref with shell characters was taken"; fi
if "$S" main >/dev/null 2>&1; then fail "a local branch name was taken for the remote one"; fi

g clone -q --depth 1 "file://$w/origin.git" "$w/shallow" 2>/dev/null
cd "$w/shallow"
if "$S" origin/main >"$w/out" 2>&1; then fail "a shallow clone passed"; fi
grep -q "shallow" "$w/out" || fail "shallow clone: $(cat "$w/out")"
echo "test-check-release-ref: all checks passed"
