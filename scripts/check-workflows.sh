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
#   created, and publishes as the latest release only final versions
#   (vX.Y.Z) and betas (vX.Y.Z-beta.N), which releases/latest/download/
#   resolves to; every other tag (-rc., -alpha, -dev, anything) is a
#   pre-release with --latest=false. The tag test is run here on sample
#   tags, so a looser pattern fails the check.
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
    job "$r" "$j" | grep -vE '^[[:space:]]*#' | grep -qE 'secrets\.' && no "release.yml: job '$j' reads a secret; only 'sign' may"
    job "$r" "$j" | grep -qE '^    environment:' && no "release.yml: job '$j' is bound to an environment; only 'sign' is"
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
  # latest release: only vX.Y.Z and vX.Y.Z-beta.N may become it. The
  # publish step has one shape: `if [[ "$TAG" =~ <pattern> ]]; then
  # kind=(--latest) else kind=(--prerelease --latest=false) fi`, and the
  # pattern is tried on sample tags.
  latest_if="$(grep -nE '^[[:space:]]+if \[\[ "\$TAG" =~ \^.*\$ \]\]; then[[:space:]]*$' <<<"$publish" || true)"
  if [ "$(grep -c . <<<"$latest_if")" != 1 ]; then
    no "release.yml: 'publish' must choose the release kind with one test: if [[ \"\$TAG\" =~ ^...\$ ]]; then"
  else
    at="${latest_if%%:*}"
    shape="$(sed -n "$((at + 1)),$((at + 4))p" <<<"$publish" | sed -E 's/^[[:space:]]+//')"
    [ "$shape" = $'kind=(--latest)\nelse\nkind=(--prerelease --latest=false)\nfi' ] \
      || no "release.yml: 'publish' must pass kind=(--latest) when the tag matches and kind=(--prerelease --latest=false) otherwise"
    [ "$(grep -cE 'kind=\(--latest\)' <<<"$publish")" = 1 ] \
      || no "release.yml: 'publish' sets kind=(--latest) in more than one place"
    pattern="${latest_if#*=~ }"; pattern="${pattern%% ]]*}"
    for t in v0.1.0 v1.2.3 v10.0.20 v0.1.0-beta.1 v2.3.4-beta.12; do
      [[ "$t" =~ $pattern ]] || no "release.yml: 'publish' does not publish $t as the latest release"
    done
    for t in v0.1.0-rc.1 v0.1.0-alpha v0.1.0-alpha.1 v0.1.0-dev v0.1.0-beta v0.1.0-beta.1.1 \
      v0.1.0-beta.1-dev v0.1.0-beta.01 v0.1.0-betax.1 v0.1.0-nightly v0.1.0+build v01.1.0 v0.1 x0.1.0; do
      [[ "$t" =~ $pattern ]] && no "release.yml: 'publish' would publish $t as the latest release; only vX.Y.Z and vX.Y.Z-beta.N may be"
    done
  fi
  # Publishing jobs (a release, a package) come after `sign`.
  for j in $(jobs_of "$r"); do
    body="$(job "$r" "$j" | grep -vE '^[[:space:]]*#' || true)"
    if grep -qE '^      (contents|packages): write' <<<"$body"; then
      needs="$(grep -E '^    needs:' <<<"$body" | head -1 || true)"
      [[ "$needs" =~ (\[|,|:)[[:space:]]*sign([[:space:]]*(\]|,)|[[:space:]]*$) ]] \
        || no "release.yml: job '$j' can publish but does not wait for 'sign'"
    fi
  done
fi

[ "$bad" = 0 ] || exit 1
echo "check-workflows: workflows keep the rules (Rust $rust)"
