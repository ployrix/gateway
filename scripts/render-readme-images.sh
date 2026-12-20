#!/usr/bin/env bash
# Regenerates every image the README shows, in docs/images/:
#   tui-*.svg    the installer's real screens, drawn by its own code into a
#                120x30 test terminal (crates/installer/src/tui/screenshots.rs),
#                dark and light;
#   bench-*.svg  the benchmark charts, from the raw rounds of the published
#                VPS run after checking they equal the table in
#                docs/BENCHMARKS.md (scripts/bench_charts.py), light and dark.
#
# Deterministic: fixed sample answers (example.com names), no times, no host
# names, so two runs write the same bytes. Needs cargo and python3 (standard
# library only); the charts use no network.
#
# Usage: scripts/render-readme-images.sh
set -Eeuo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

command -v cargo >/dev/null || { echo "render-readme-images: cargo is required" >&2; exit 2; }
command -v python3 >/dev/null || { echo "render-readme-images: python3 is required" >&2; exit 2; }

# The screens are drawn in the dark theme and the light ones derived from
# it: a theme or NO_COLOR from the caller's shell would change the pictures.
env -u NO_COLOR -u PLOYRIX_GATEWAY_THEME \
  cargo test -p ployrix-gateway-installer --locked --lib --quiet -- \
  --ignored --exact tui::screenshots::render_readme_images

python3 -I scripts/bench_charts.py \
  bench/results/2026-12-18-vps-release/release-comparison.jsonl \
  docs/BENCHMARKS.md \
  docs/images

ls docs/images/tui-*.svg docs/images/bench-*.svg
