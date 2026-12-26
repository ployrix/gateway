#!/usr/bin/env bash
# Checks scripts/check-workflows.sh: the repository's workflows pass, and a
# copy with one rule broken is refused with a message that names the rule.
set -Eeuo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
S="$here/scripts/check-workflows.sh"
w="$(mktemp -d)"; trap 'rm -rf -- "$w"' EXIT
fail() { echo "test-check-workflows: $*" >&2; exit 1; }
n=0

fresh() {
  rm -rf -- "$w/r"; mkdir -p "$w/r/.github"
  cp -R "$here/.github/workflows" "$w/r/.github/workflows"
  cp "$here/Dockerfile.source" "$w/r/Dockerfile.source"
}
# refused <what is expected in the message> <file> <sed expression>
refused() {
  fresh
  sed -e "$3" "$w/r/.github/workflows/$2" > "$w/changed"
  cmp -s "$w/changed" "$w/r/.github/workflows/$2" && fail "the change '$3' changed nothing in $2"
  cp "$w/changed" "$w/r/.github/workflows/$2"
  if "$S" "$w/r" >"$w/out" 2>&1; then fail "passed although: $1 ($3)"; fi
  grep -qF -- "$1" "$w/out" || fail "expected '$1', got: $(cat "$w/out")"
  n=$((n + 1))
}

fresh
"$S" "$w/r" >/dev/null || fail "the repository's own workflows are refused"
n=$((n + 1))

refused "not a full commit id" ci.yml 's|actions/checkout@[0-9a-f]\{40\} # v[0-9.]*|actions/checkout@v7|'
refused "not a full commit id" ci.yml 's|\(actions/checkout@[0-9a-f]\{40\}\) # v[0-9.]*|\1|'
refused "not a full commit id" security.yml 's|Swatinem/rust-cache@[0-9a-f]\{40\}|Swatinem/rust-cache@d1527c8|'
refused "neither" ci.yml 's|toolchain: "[0-9.]*"|toolchain: stable|'
refused "neither" security.yml 's|toolchain: nightly-[0-9-]*|toolchain: nightly|'
refused "neither" release.yml 's|toolchain: "[0-9.]*"|toolchain: "1.0.0"|'
refused "image not named by digest" security.yml 's|\(GITLEAKS_IMAGE: [a-z./]*\)@sha256:[0-9a-f]*|\1:v8.30.1|'
refused "persist-credentials" ci.yml '1,/persist-credentials: false/s|persist-credentials: false|persist-credentials: true|'
refused "permissions: {}" ci.yml 's|^permissions: {}|permissions: write-all|'
refused "pull_request_target" ci.yml 's|^  pull_request:|  pull_request_target:|'
refused "job 'assemble' reads a secret" release.yml 's|PUBLIC_KEY: \${{ vars.GATEWAY_RELEASE_PUBLIC_KEY }}|PUBLIC_KEY: ${{ secrets.GATEWAY_RELEASE_SIGNING_KEY }}|'
refused "not bound to the 'release' environment" release.yml 's|^    environment: release|    environment: staging|'
refused "not bound to the 'release' environment" release.yml '/^    environment: release/d'
refused "before the step that reads the key" release.yml '/^  sign:/,/^  publish:/s|scripts/check-release-ref.sh|scripts/other.sh|'
refused "fetch-depth: 0" release.yml '/^  sign:/,/^  publish:/s|fetch-depth: 0|fetch-depth: 1|'
refused "uses an action other than" release.yml '/^  sign:/,/^  publish:/s|actions/download-artifact@|someone/download-artifact@|'
refused "runs a build tool" release.yml '/^  sign:/,/^  publish:/s|          cat "\$RUNNER_TEMP/release/SHA256SUMS"|          cargo run -p x|'
refused "names a built program" release.yml '/^  sign:/,/^  publish:/s|          cat "\$RUNNER_TEMP/release/SHA256SUMS"|          "$RUNNER_TEMP/release/ployrix-gateway-installer-linux-x86_64" release-key|'
refused "does not use scripts/release.sh --sign-only" release.yml 's|release.sh --sign-only|release.sh|'
refused "can publish but does not wait for 'sign'" release.yml 's|^    needs: sign$|    needs: assemble|'
refused "can publish but does not wait for 'sign'" release.yml 's|^    needs: \[build, publish\]|    needs: build|'
refused "'image' does not wait for 'publish'" release.yml 's|^    needs: \[build, publish\]|    needs: [build, sign]|'
refused "there is no 'sign' job" release.yml 's|^  sign:|  signing:|'
refused "does not check that install.sh carries the release key" release.yml 's|scripts/stamp-install.sh --check|scripts/stamp-install.sh|'
refused "does not check that install.sh carries the release key" release.yml '/The installer script carries the release key/,/stamp-install.sh --check/d'
refused "must let scripts/release-kind.sh choose" release.yml 's/^            older) flags=(--latest=false)/            older) flags=(--latest)/'
refused "must let scripts/release-kind.sh choose" release.yml 's/^            \*) flags=(--prerelease --latest=false)/            *) flags=(--latest)/'
refused "must let scripts/release-kind.sh choose" release.yml '/^  publish:/,/^  image:/s/select(.draft | not)/select(.prerelease | not)/'
refused "must let scripts/release-kind.sh choose" release.yml 's|kind="$(scripts/release-kind.sh "$TAG" <<<"$published")"|kind=latest|'
refused "in one place only, where the script says so" release.yml 's|^          esac$|          esac; flags=(--latest)|'
refused "in one place only, where the script says so" release.yml 's|--title "$TAG" "${flags\[@\]}"|--title "$TAG" --latest|'
refused "choose the tags 'latest' and X.Y" release.yml 's|scripts/release-kind.sh --image "$TAG" <<<"$published"|echo latest=true|'
refused "choose the tags 'latest' and X.Y" release.yml '/^  image:/,$s/select(.draft | not)/select(.prerelease | not)/'
refused "in one place only, when the script says so" release.yml 's/enable=${{ steps.kind.outputs.latest }}/enable=true/'
refused "in one place only, when the script says so" release.yml '/^  image:/,$s/flavor: latest=false/flavor: latest=auto/'
refused "in one place only, when the script says so" release.yml '/^  image:/,$s/            latest=false$/            latest=true/'
refused "the tag X.Y only when" release.yml '/^      - id: meta-kubernetes/,$s/enable=${{ steps.kind.outputs.minor }}/enable=true/'

echo "test-check-workflows: all $n checks passed"
