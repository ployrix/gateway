#!/usr/bin/env bash
# Clippy (-D warnings) in every feature configuration of the gateway crate:
# the workspace as it is, with the features of the released programs and of
# the Kubernetes image (scripts/features.sh), the same with the AI
# Gateway preview, no default features, each feature alone, all features.
#   scripts/check-features.sh [--locked]
set -Eeuo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
locked=()
case "${1:-}" in
  "") ;;
  --locked) locked=(--locked) ;;
  *) printf 'usage: %s [--locked]\n' "$0" >&2; exit 2 ;;
esac
features=(acme post-quantum docker mimalloc hosting compression cache geoip api-gateway ai-gateway brotli zstd http3 kubernetes dns-check otel)
run() { printf '==> cargo clippy %s\n' "$*" >&2; cargo clippy ${locked[@]+"${locked[@]}"} "$@" -- -D warnings; }
run --workspace --all-targets
for list in release release,kubernetes; do
  run -p ployrix-gateway --all-targets --features "$(scripts/features.sh "$list")"
done
run --workspace --all-targets --features ployrix-gateway/ai-gateway,ployrix-gateway-admin/ai-gateway
run --workspace --all-targets --all-features
run -p ployrix-gateway --all-targets --no-default-features
for f in "${features[@]}"; do
  run -p ployrix-gateway --all-targets --no-default-features --features "$f"
done
