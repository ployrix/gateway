#!/usr/bin/env bash
# Rules the workflows under .github/workflows must keep, checked without a
# YAML parser (the files keep to one plain layout: jobs two spaces in,
# their keys four):
#
# - every action is named by a full commit id, with its version in a comment;
# - every container image a workflow names is named by digest;
# - every checkout drops its credentials (persist-credentials: false);
# - the workflow's own token starts with no permission (permissions: {});
# - the Rust version is the one the release binaries are built with (the
#   image pinned in Dockerfile.source), or a dated nightly; no moving
#   `stable`, `beta` or `nightly`;
# - release.yml: the signing key is read in the `sign` job only; that job
#   is bound to the `release` environment, checks that the tag is on the
#   default branch before the step that reads the key, uses no action but
#   checkout and the artifact download and upload, and runs none of the
#   tools that execute code from the build (cargo, pnpm, npm, node, docker)
#   and none of the built programs; nothing is published by a job that does
#   not come after `sign`; the `publish` job checks that install.sh carries
#   the release key (scripts/stamp-install.sh --check) before the release is
#   created, and lets scripts/release-kind.sh say whether it becomes the
#   latest one, which releases/latest/download/ resolves to; the `image` job
#   comes after `publish` and gives the image's moving tags (`latest`, X.Y)
#   only where the same script says so. (What the script answers is checked
#   by scripts/test-release-kind.sh.)
#
#   scripts/check-workflows.sh [repository root]
set -Eeuo pipefail
LC_ALL=C; export LC_ALL
root="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
dir="$root/.github/workflows"
[ -d "$dir" ] || { echo "check-workflows: no $dir" >&2; exit 2; }
bad=0
no() { printf 'check-workflows: %s\n' "$*" >&2; bad=1; }

rust="$(sed -n 's/^ARG RUST_IMAGE=rust:\([0-9][0-9.]*\)-.*/\1/p' "$root/Dockerfile.source" | head -1)"
[[ "$rust" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "check-workflows: no Rust version in Dockerfile.source's RUST_IMAGE" >&2; exit 2; }

# The lines of one job of a workflow (from its name to the next job).
job() { awk -v want="  $2:" '
  /^jobs:/ { jobs = 1; next }
  jobs && /^  [A-Za-z0-9_-]+:[ \t]*$/ { on = ($0 == want) }
  on' "$1"; }
jobs_of() { awk '/^jobs:/ { jobs = 1; next } jobs && /^  [A-Za-z0-9_-]+:[ \t]*$/ { sub(/^  /, ""); sub(/:.*/, ""); print }' "$1"; }

found=0
for f in "$dir"/*.yml "$dir"/*.yaml; do
  [ -f "$f" ] || continue
  found=1
  n="${f##*/}"
  grep -qE '^permissions: \{\}[ \t]*$' "$f" || no "$n: the workflow does not start from 'permissions: {}'"
  while IFS= read -r line; do
    [[ "$line" =~ uses:\ +\./ ]] && continue
    [[ "$line" =~ uses:\ +[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+@[0-9a-f]{40}\ +#\ +[A-Za-z0-9._-]+[[:space:]]*$ ]] \
      || no "$n: not a full commit id with its version in a comment: ${line#"${line%%[![:space:]]*}"}"
  done < <(grep -E '^[[:space:]]*(-[[:space:]]+)?uses:' "$f" || true)
  while IFS= read -r line; do
    v="${line#*toolchain:}"; v="${v//[\"\' ]/}"
    [[ "$v" == "$rust" || "$v" =~ ^nightly-[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] \
      || no "$n: toolchain $v is neither $rust (Dockerfile.source) nor a dated nightly"
  done < <(grep -E '^[[:space:]]+toolchain:' "$f" || true)
  # Images: `image:` keys, `container:` values and NAME_IMAGE variables.
  while IFS= read -r line; do
    v="${line#*:}"; v="${v//[\"\' ]/}"
    [[ "$v" =~ @sha256:[0-9a-f]{64}$ ]] || no "$n: image not named by digest: ${line#"${line%%[![:space:]]*}"}"
  done < <(grep -E '^[[:space:]]+(image|container|[A-Z0-9_]*_IMAGE):[[:space:]]*[^[:space:]$]' "$f" || true)
  checkouts="$(grep -cE 'uses:[[:space:]]+actions/checkout@' "$f" || true)"
  dropped="$(grep -cE '^[[:space:]]+persist-credentials:[[:space:]]+false[[:space:]]*$' "$f" || true)"
  [ "$checkouts" = "$dropped" ] || no "$n: $checkouts checkouts but $dropped 'persist-credentials: false'"
  grep -nE 'pull_request_target' "$f" >/dev/null && no "$n: pull_request_target runs with secrets on code from a fork"
done
[ "$found" = 1 ] || { echo "check-workflows: no workflow in $dir" >&2; exit 2; }

r="$dir/release.yml"
if [ -f "$r" ]; then
  for j in $(jobs_of "$r"); do
    [ "$j" = sign ] && continue
    body="$(job "$r" "$j" | grep -vE '^[[:space:]]*#' || true)"
    grep -qE 'secrets\.' <<<"$body" && no "release.yml: job '$j' reads a secret; only 'sign' may"
    grep -qE '^    environment:' <<<"$body" && no "release.yml: job '$j' is bound to an environment; only 'sign' is"
  done
  sign="$(job "$r" sign | grep -vE '^[[:space:]]*#' || true)"
  if [ -z "$sign" ]; then
    no "release.yml: there is no 'sign' job"
  else
    grep -qE '^    environment: release[[:space:]]*$' <<<"$sign" || no "release.yml: 'sign' is not bound to the 'release' environment"
    grep -qE 'secrets\.GATEWAY_RELEASE_SIGNING_KEY' <<<"$sign" || no "release.yml: 'sign' does not read the signing key"
    key_at="$(grep -nE 'secrets\.' <<<"$sign" | head -1 | cut -d: -f1 || true)"
    ref_at="$(grep -nE 'scripts/check-release-ref\.sh' <<<"$sign" | head -1 | cut -d: -f1 || true)"
    [ -n "$ref_at" ] && [ -n "$key_at" ] && [ "$ref_at" -lt "$key_at" ] \
      || no "release.yml: 'sign' does not check the tag's commit (scripts/check-release-ref.sh) before the step that reads the key"
    grep -qE '^      fetch-depth: 0|^          fetch-depth: 0' <<<"$sign" || no "release.yml: 'sign' checks out without the history the ancestry check needs (fetch-depth: 0)"
    while IFS= read -r line; do
      [[ "$line" =~ uses:\ +actions/(checkout|download-artifact|upload-artifact)@ ]] \
        || no "release.yml: 'sign' uses an action other than checkout and artifact transfer: ${line#"${line%%[![:space:]]*}"}"
    done < <(grep -E 'uses:' <<<"$sign" || true)
    grep -nE '(^|[^A-Za-z0-9_./-])(cargo|pnpm|npm|npx|node|docker|curl|wget|pip|pipx|go|make)([[:space:]]|$)' <<<"$sign" >/dev/null \
      && no "release.yml: 'sign' runs a build tool or a download; it may run the repository's scripts only"
    grep -nE '(RUNNER_TEMP|runner\.temp)[^[:space:]]*/release/ployrix-' <<<"$sign" >/dev/null \
      && no "release.yml: 'sign' names a built program; it must not run one"
    grep -qE 'release\.sh --sign-only' <<<"$sign" || no "release.yml: 'sign' does not use scripts/release.sh --sign-only"
    grep -qE 'if:[[:space:]]*(always|\$\{\{[[:space:]]*always)' <<<"$sign" && no "release.yml: 'sign' must not run when an earlier job failed"
  fi
  # The one-line installer is published with the key in it, never the placeholder.
  publish="$(job "$r" publish | grep -vE '^[[:space:]]*#' || true)"
  check_at="$(grep -nE 'scripts/stamp-install\.sh --check "\$PUBLIC_KEY" release/install\.sh' <<<"$publish" | head -1 | cut -d: -f1 || true)"
  create_at="$(grep -nE 'gh release create' <<<"$publish" | head -1 | cut -d: -f1 || true)"
  [ -n "$check_at" ] && [ -n "$create_at" ] && [ "$check_at" -lt "$create_at" ] \
    || no "release.yml: 'publish' does not check that install.sh carries the release key (scripts/stamp-install.sh --check) before the release is created"
  # releases/latest/download/ (install.sh, the update check) serves the
  # latest release, and `docker run` without a version the tag `latest`:
  # scripts/release-kind.sh alone says what may become either.
  published='published="$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases?per_page=100" --jq '"'.[] | select(.draft | not) | .tag_name'"')"'
  shape="$(grep -nE '^[[:space:]]+published=' <<<"$publish" | head -1 | cut -d: -f1 || true)"
  shape="$([ -z "$shape" ] || sed -n "${shape},$((shape + 6))p" <<<"$publish" | sed -E 's/^[[:space:]]+//')"
  [ "$shape" = "$published"$'\n''kind="$(scripts/release-kind.sh "$TAG" <<<"$published")"
case "$kind" in
latest) flags=(--latest) ;;
older) flags=(--latest=false) ;;
*) flags=(--prerelease --latest=false) ;;
esac' ] || no "release.yml: 'publish' must let scripts/release-kind.sh choose between --latest and --latest=false"
  [ "$(grep -cE -- '--latest([^=]|$)' <<<"$publish")" = 1 ] && [ "$(grep -cE '(flags|published|kind|TAG)\+?=' <<<"$publish")" = 5 ] \
    && grep -qE '^[[:space:]]+--title "\$TAG" "\$\{flags\[@\]\}" release/\*$' <<<"$publish" \
    || no "release.yml: 'publish' may make a release the latest in one place only, where the script says so"
  image="$(job "$r" image | grep -vE '^[[:space:]]*#' || true)"
  grep -qF "$published" <<<"$image" \
    && grep -qE '^[[:space:]]+scripts/release-kind\.sh --image "\$TAG" <<<"\$published" >> "\$GITHUB_OUTPUT"$' <<<"$image" \
    && [ "$(grep -cE 'GITHUB_OUTPUT' <<<"$image")" = 1 ] \
    || no "release.yml: 'image' must let scripts/release-kind.sh --image choose the tags 'latest' and X.Y"
  [ "$(grep -cE 'value=latest' <<<"$image")" = 1 ] \
    && grep -qF 'type=raw,value=latest,enable=${{ steps.kind.outputs.latest }}' <<<"$image" \
    && [ "$(grep -cE '^[[:space:]]+(flavor: )?latest=false$' <<<"$image")" = 2 ] \
    && [ "$(grep -cE 'latest=' <<<"$image")" = 2 ] \
    || no "release.yml: 'image' may give the tag 'latest' in one place only, when the script says so"
  [ "$(grep -cF 'pattern={{major}}' <<<"$image")" \
    = "$(grep -cF 'type=semver,pattern={{major}}.{{minor}},enable=${{ steps.kind.outputs.minor }}' <<<"$image")" ] \
    || no "release.yml: 'image' may give the tag X.Y only when the script says so"
  grep -qE '^    needs: \[build, publish\]$' <<<"$image" \
    || no "release.yml: 'image' does not wait for 'publish', so it cannot know the latest release"
  # Publishing jobs (a release, a package) come after `sign`, or after
  # `publish`, for which this is checked too.
  for j in $(jobs_of "$r"); do
    body="$(job "$r" "$j" | grep -vE '^[[:space:]]*#' || true)"
    if grep -qE '^      (contents|packages): write' <<<"$body"; then
      needs="$(grep -E '^    needs:' <<<"$body" | head -1 || true)"
      [[ "$needs" =~ (\[|,|:)[[:space:]]*sign([[:space:]]*(\]|,)|[[:space:]]*$) ]] \
        || { [ "$j" != publish ] && [[ "$needs" =~ (\[|,|:)[[:space:]]*publish([[:space:]]*(\]|,)|[[:space:]]*$) ]]; } \
        || no "release.yml: job '$j' can publish but does not wait for 'sign'"
    fi
  done
fi

[ "$bad" = 0 ] || exit 1
echo "check-workflows: workflows keep the rules (Rust $rust)"
