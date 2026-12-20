#!/usr/bin/env bash
# Checks scripts/verify-release.sh against release folders made here with
# OpenSSL in the signed release folder layout (manifest.json as release.sh
# writes it, base64 Ed25519 signature, SHA256SUMS).
#
# A good folder passes. A changed file, a changed manifest, another key and
# a missing file fail. So does every manifest that is signed with the right
# key but not written as a release writes it: a name given twice, data after
# the end, another product, an unknown name, odd spellings of the version or
# a hash, compact JSON, stray bytes. The same manifests are refused by the
# installer (crates/installer, `manifest_tests` and
# `a_signed_manifest_that_names_an_asset_twice_is_refused`), except compact
# JSON and unknown names, which only this script refuses. Dates: an old
# release warns, and is refused only with --max-age-days.
#
# The key is made here, in a temporary folder, and removed at the end.
set -Eeuo pipefail
V="$(cd "$(dirname "$0")" && pwd)/verify-release.sh"
# VERIFY_SH: the shell that runs verify-release.sh (dash, "busybox sh");
# default: the one its first line names.
# shellcheck disable=SC2086
verify() { if [ -n "${VERIFY_SH:-}" ]; then $VERIFY_SH "$V" "$@"; else "$V" "$@"; fi; }
w="$(mktemp -d)"; trap 'rm -rf -- "$w"' EXIT
sha() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
fail() { echo "test-verify-release: $*" >&2; exit 1; }
N=0
pass() { N=$((N + 1)); }

openssl genpkey -algorithm ed25519 -out "$w/key.pem" 2>/dev/null
key="$(openssl pkey -in "$w/key.pem" -pubout -outform DER | tail -c 32 | openssl base64 -A)"
other="$(openssl genpkey -algorithm ed25519 2>/dev/null | openssl pkey -pubout -outform DER | tail -c 32 | openssl base64 -A)"

# The files of a release (one architecture and the unit).
files="$w/files"; mkdir "$files"
for part in gateway gateway-admin gateway-installer; do printf 'program %s' "$part" > "$files/ployrix-$part-linux-x86_64"; done
printf 'unit' > "$files/ployrix-gateway.service"
h_gw="$(sha "$files/ployrix-gateway-linux-x86_64")"
h_admin="$(sha "$files/ployrix-gateway-admin-linux-x86_64")"
h_inst="$(sha "$files/ployrix-gateway-installer-linux-x86_64")"
h_unit="$(sha "$files/ployrix-gateway.service")"

# The manifest as release.sh writes it (sorted names, one space a level);
# $1: the version, $2: a "released" line or nothing.
manifest() {
  cat <<EOF
{
 "assets": {
  "gateway-admin-linux-x86_64": {
   "sha256": "$h_admin",
   "url": "https://example.test/gw/ployrix-gateway-admin-linux-x86_64"
  },
  "gateway-installer-linux-x86_64": {
   "sha256": "$h_inst",
   "url": "https://example.test/gw/ployrix-gateway-installer-linux-x86_64"
  },
  "gateway-linux-x86_64": {
   "sha256": "$h_gw",
   "url": "https://example.test/gw/ployrix-gateway-linux-x86_64"
  },
  "gateway-systemd-unit": {
   "sha256": "$h_unit",
   "url": "https://example.test/gw/ployrix-gateway.service"
  }
 },
 "product": "ployrix-gateway",${2:+
 $2}
 "version": "$1"
}
EOF
}
# A release folder $1 around the manifest on standard input, signed with
# the key ($2: another key file) and listed in SHA256SUMS.
release() {
  local d="$1" k="${2:-$w/key.pem}" f
  mkdir "$d"; cp "$files"/* "$d/"
  cat > "$d/manifest.json"
  openssl pkeyutl -sign -inkey "$k" -rawin -in "$d/manifest.json" | openssl base64 -A > "$d/manifest.json.sig"
  for f in manifest.json manifest.json.sig ployrix-gateway-linux-x86_64 ployrix-gateway-admin-linux-x86_64 \
    ployrix-gateway-installer-linux-x86_64 ployrix-gateway.service; do
    printf '%s  %s\n' "$(sha "$d/$f")" "$f"
  done > "$d/SHA256SUMS"
}
accepted() { # what folder [options...]
  local what="$1" d="$2"; shift 2
  verify "$d" --public-key "$key" "$@" >"$w/out" 2>"$w/err" || fail "$what was refused: $(cat "$w/err")"
  pass
}
refused() { # what, the words the refusal must contain, folder [options...]
  local what="$1" why="$2" d="$3"; shift 3
  if verify "$d" --public-key "$key" "$@" >"$w/out" 2>"$w/err"; then fail "$what was accepted"; fi
  grep -qF -- "$why" "$w/err" || fail "$what was refused for another reason than \"$why\": $(cat "$w/err")"
  pass
}
i=0
# A signed folder whose manifest is the good one changed by the sed
# expression $3; refused with the words $2.
refused_manifest() {
  i=$((i + 1))
  manifest 1.0.0 | sed "$3" | release "$w/m$i"
  ! cmp -s "$w/m$i/manifest.json" "$r/manifest.json" || fail "$1: the fixture did not change the manifest"
  refused "$1" "$2" "$w/m$i"
}
refused_version() { i=$((i + 1)); manifest "$1" | release "$w/m$i"; refused "version $1" "$2" "$w/m$i"; }

# -- a good release, and the folder changed after signing ----------------------
r="$w/rel"; manifest 1.0.0 | release "$r"
accepted "a good release" "$r"
grep -q '^release verified: 1.0.0$' "$w/out" || fail "the version is not reported"
cp -R "$r" "$w/a"; printf 'x' >> "$w/a/ployrix-gateway-linux-x86_64"; refused "a changed binary" "SHA-256" "$w/a"
cp -R "$r" "$w/b"; sed 's/1\.0\.0"/1.0.1"/' "$r/manifest.json" > "$w/b/manifest.json"; refused "a changed manifest" "does not verify" "$w/b"
if verify "$r" --public-key "$other" >/dev/null 2>&1; then fail "another key was accepted"; fi; pass
cp -R "$r" "$w/c"; rm "$w/c/ployrix-gateway.service"; refused "a missing file" "missing" "$w/c"
cp -R "$r" "$w/d"; printf 'x' >> "$w/d/SHA256SUMS"; refused "a broken SHA256SUMS" "SHA256SUMS" "$w/d"
cp -R "$r" "$w/e"; rm "$w/e/SHA256SUMS"; refused "a missing SHA256SUMS" "SHA256SUMS" "$w/e"
cp -R "$r" "$w/f"; printf 'extra' > "$w/f/evil.sh"
accepted "a folder with an extra file" "$w/f"
grep -q "evil.sh is in the folder but not in the release" "$w/err" || fail "an unlisted file was not named"
cp -R "$r" "$w/g"; rm "$w/g/ployrix-gateway.service"; ln -s /etc/hosts "$w/g/ployrix-gateway.service"
refused "a listed file replaced by a link" "link" "$w/g"

# -- the key in another spelling -------------------------------------------------
# The last character before "=" carries two unused bits: another character
# there decodes to the same 32 bytes.
alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
last="${key:42:1}"; rest="${alphabet%%"$last"*}"; twin="${alphabet:$(( ${#rest} + 1 )):1}"
if verify "$r" --public-key "${key:0:42}$twin=" >/dev/null 2>"$w/err"; then fail "a key in a non-canonical spelling was accepted"; fi
grep -q "canonical" "$w/err" || fail "non-canonical key: $(cat "$w/err")"; pass

# -- signed, but not written as a release writes it ----------------------------------
refused_manifest "a version given twice" "the last without a comma" 's/^ "version": "1.0.0"$/ "version": "9.9.9",\
 "version": "1.0.0"/'
refused_manifest "a product given twice" "given twice" 's/^ "product": "ployrix-gateway",$/ "product": "other",\
 "product": "ployrix-gateway",/'
refused_manifest "an asset given twice" "given twice" 's/^  "gateway-systemd-unit": {$/  "gateway-linux-x86_64": {/'
refused_manifest "a hash given twice in one asset" 'expected "url"' "s/^   \"sha256\": \"$h_unit\",\$/   \"sha256\": \"$h_gw\",\\
   \"sha256\": \"$h_unit\",/"
refused_manifest "a second document after the first" "data after the end" '$a\
{}'
refused_manifest "an empty line at the end" "data after the end" '$a\
\
'
refused_manifest "another product" 'not a ployrix-gateway release' 's/"product": "ployrix-gateway"/"product": "ployrix"/'
refused_manifest "a name no release writes" 'expected "notes", "product", "released" or "version"' 's/^ "product"/ "extra": "x",\
 "product"/'
refused_manifest "an upper-case hash" '64 lower-case hex' "s/$h_gw/$(printf '%s' "$h_gw" | tr a-f A-F)/"
refused_manifest "an http URL" 'expected "url"' 's#"https://example.test/gw/ployrix-gateway.service"#"http://example.test/gw/ployrix-gateway.service"#'
refused_manifest "a program under another file name" "not ployrix-gateway-linux-x86_64" 's#gw/ployrix-gateway-linux-x86_64"#gw/ployrix-gateway.bin"#'
refused_manifest "a program without the installer of its architecture" "but not gateway-installer-linux-x86_64" '/"gateway-installer-linux-x86_64": {/,/^  },$/d'
refused_manifest "carriage returns" "not written as a release writes it" "s/\$/$(printf '\r')/"
i=$((i + 1)); manifest 1.0.0 | tr -d '\n' | release "$w/m$i"; refused "a manifest on one line" "not written as a release writes it" "$w/m$i"
i=$((i + 1)); { manifest 1.0.0 | sed '$d'; printf '}'; } | release "$w/m$i"; refused "no line feed at the end" "not written as a release writes it" "$w/m$i"
i=$((i + 1)); { manifest 1.0.0 | sed '$d'; printf '}\0\n'; } | release "$w/m$i"; refused "a NUL byte" "not written as a release writes it" "$w/m$i"
for v in 01.0.0 1.00.0 1.0.007 1.0 1.0.0.0 v1.0.0 1.0.0- 1.0.0-rc.01 1.0.0-rc..1 1.0.0-rc_1 1234567890.0.0; do
  refused_version "$v" "version \"$v\""
done
for v in 0.1.0 10.20.30 1.0.0-rc.1 1.0.0-0 1.0.0-beta-2.10; do
  i=$((i + 1)); manifest "$v" | release "$w/m$i"; accepted "version $v" "$w/m$i"
done

# -- not older than asked ---------------------------------------------------------------
refused "an older release with --min-version" "older than --min-version" "$r" --min-version 1.0.1
accepted "--min-version equal" "$r" --min-version 1.0.0
manifest 1.2.0-rc.1 | release "$w/pre"
refused "a pre-release against its release as --min-version" "pre-release of 1.2.0" "$w/pre" --min-version 1.2.0
accepted "a pre-release against an older --min-version" "$w/pre" --min-version 1.1.9
refused "a --min-version with a leading zero" "--min-version" "$r" --min-version 1.00.0

# -- dates --------------------------------------------------------------------------------
today="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
manifest 1.0.0 "\"released\": \"$today\"," | release "$w/new"
accepted "a release signed today" "$w/new"
grep -q "^released: $today (0 days ago)$" "$w/out" || fail "the date is not reported: $(cat "$w/out")"
[ ! -s "$w/err" ] || fail "a release signed today got a warning: $(cat "$w/err")"
accepted "a release signed today with --max-age-days" "$w/new" --max-age-days 30
manifest 1.0.0 '"released": "2020-02-29T23:59:60Z",' | release "$w/old"
accepted "an old release (age warns, it does not refuse)" "$w/old"
grep -q "warning: this release was signed [0-9]* days ago" "$w/err" || fail "an old release got no warning: $(cat "$w/err")"
refused "an old release with --max-age-days" "more than --max-age-days 90" "$w/old" --max-age-days 90
refused "a release without a date with --max-age-days" "has no date" "$r" --max-age-days 90
manifest 1.0.0 '"released": "2999-01-01T00:00:00Z",' | release "$w/ahead"
accepted "a release dated ahead of the clock" "$w/ahead"
grep -q "dated after this machine's clock" "$w/err" || fail "a date ahead of the clock got no warning"
for d in 2026-12-11 2026-13-01T00:00:00Z 2026-12-11T00:00:00+01:00 yesterday; do
  i=$((i + 1)); manifest 1.0.0 "\"released\": \"$d\"," | release "$w/m$i"; refused "the date $d" "date" "$w/m$i"
done
# 2000-03-01 is day 11017 since 1970: the day count does not depend on `date`.
manifest 1.0.0 '"released": "2000-03-01T00:00:00Z",' | release "$w/y2k"
accepted "a release of 2000" "$w/y2k"
want=$(( $(date -u +%s) / 86400 - 11017 ))
grep -q "^released: 2000-03-01T00:00:00Z ($want days ago)$" "$w/out" || fail "day arithmetic: $(cat "$w/out"), expected $want days"

echo "verify-release: all $N checks passed"
