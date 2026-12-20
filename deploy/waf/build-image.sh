#!/usr/bin/env bash
# Builds the optional Coraza + OWASP CRS container image (`ployrix/waf:<crs>-r<rev>`)
# used by Ployrix Gateway's `waf` module (docs/STANDALONE.md, "Web application firewall").
set -Eeuo pipefail

die() { printf 'waf build-image: %s\n' "$*" >&2; exit 1; }

command -v docker >/dev/null || die "docker is required"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
gw="$(cd "$here/../.." && pwd)"
ctx="$here/image"
pin_src="$gw/crates/waf/src/image.rs"

[[ -f "$ctx/Dockerfile" ]] || die "WAF image build context missing at $ctx"
[[ -f "$pin_src" ]] || die "WAF pin source missing at $pin_src"

base="$(sed -n 's/^pub const BASE: &str = "\(.*\)";$/\1/p' "$pin_src" | head -1)"
crs="$(sed -n 's/^pub const CRS_VERSION: &str = "\(.*\)";$/\1/p' "$pin_src" | head -1)"
rev="$(sed -n 's/^pub const REV: u32 = \([0-9][0-9]*\);$/\1/p' "$pin_src" | head -1)"
[[ -n "$base" && -n "$crs" && -n "$rev" ]] || die "failed to read BASE/CRS_VERSION/REV from $pin_src"

tag="${1:-ployrix/waf:${crs}-r${rev}}"
printf '==> building %s from %s\n' "$tag" "$base" >&2
docker build --build-arg "BASE=$base" -t "$tag" "$ctx"
