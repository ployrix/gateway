#!/usr/bin/env bash
# Refuses to go on with a release whose commit is not part of the default
# branch's history: a tag pushed on a side branch or a fork's commit never
# gets as far as the signing key.
#
#   scripts/check-release-ref.sh <default branch's remote ref> [commit]
#   scripts/check-release-ref.sh origin/main          (commit: HEAD)
#
# Needs a full clone (in a workflow: checkout with fetch-depth 0); a
# shallow one cannot answer and is refused.
set -Eeuo pipefail
die() { printf 'check-release-ref: %s\n' "$*" >&2; exit 1; }
REF="${1:?usage: check-release-ref.sh <remote ref, e.g. origin/main> [commit]}"
COMMIT="${2:-HEAD}"
[[ "$REF" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9._/-]+$ ]] || die "'$REF' is not a remote branch like origin/main"
[[ "$COMMIT" =~ ^[A-Za-z0-9][A-Za-z0-9._/~^-]*$ ]] || die "'$COMMIT' is not a commit name"
[ "$(git rev-parse --is-shallow-repository)" = false ] \
  || die "this clone is shallow, so the default branch's history cannot be checked (fetch-depth: 0)"
branch="$(git rev-parse --verify --quiet "refs/remotes/$REF^{commit}")" \
  || die "there is no $REF in this clone"
commit="$(git rev-parse --verify --quiet "$COMMIT^{commit}")" || die "there is no commit $COMMIT"
git merge-base --is-ancestor "$commit" "$branch" \
  || die "commit $commit is not in the history of $REF: releases are tagged on the default branch only"
echo "check-release-ref: $commit is in the history of $REF"
