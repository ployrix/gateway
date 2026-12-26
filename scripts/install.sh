#!/bin/sh
# Installs Ployrix Gateway from a signed release, without building anything:
#
#   curl -fsSL https://get.ployrix.com/gateway | sudo sh
#   curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- [options] [installer arguments]
#
# or, to read it first:
#
#   curl -fsSLo install.sh https://github.com/ployrix/gateway/releases/latest/download/install.sh
#   less install.sh
#   sudo sh install.sh
#
# What it does: checks this machine (Linux, amd64 or arm64, systemd, root),
# downloads the release's manifest, signature and the three programs of this
# architecture into a private temporary directory, verifies them (the
# Ed25519 signature of manifest.json with the release key written into this
# script, then every program's SHA-256 against that manifest), and only then
# runs the release's own installer from that directory. The directory is
# removed when the script ends. Nothing that was downloaded is run before it
# is verified.
#
# Options of this script:
#   --version X.Y.Z[-pre]  install that release instead of the latest
#   --from <https URL|dir> take the release from a mirror (the URL of the
#                          folder that holds manifest.json) or from a local
#                          folder (offline). Also: PLOYRIX_GATEWAY_RELEASE_URL
#   --dry-run              download and verify only; print what would be run
#   --allow-downgrade      accept a release older than the installed one, or
#                          older than this script's own release
#   --allow-unsigned       only for a copy of this script that carries no
#                          release key (a development checkout): install
#                          WITHOUT verifying anything
#   -h, --help             this text
#
# Everything else is given to the installer (docs/admin/INSTALLER.md):
#   (nothing)              the interactive installer; on a server that has
#                          Ployrix Gateway already: upgrade
#   install --answers <file.json> [--admin-password-file <file>]
#                          [--smtp-password-file <file>] [--fresh]
#                          unattended install (after a plain uninstall it
#                          reuses the kept data; --fresh moves it aside)
#   upgrade                replace the installed programs with this release
#   repair                 write the services again, restart them and check
#   uninstall [--purge]    stop and remove (--purge: accounts and data too)
#   status                 what is installed and running
#   check                  system checks only
#
# repair, uninstall and status are done by the installer of the release that
# is installed. They need no copy of it on the server: headless mode keeps
# none, and an uninstall removes the one that was kept.
#
# Needs: sh, coreutils or busybox, grep, sed, OpenSSL 3 or newer, and for a
# download curl (no other downloader is used: curl keeps every redirect on
# HTTPS). HTTPS only, TLS 1.2 or newer.
#
# This file also holds the one implementation of the release check
# (release_verify and what it calls): scripts/verify-release.sh reads it
# from here, so a release folder is checked by the same rules whether a
# person or this script asks.
#
# The whole script is function definitions; the last line calls the main
# function and ends with a marker, so a download that was cut off runs
# nothing.
set -eu

# The Ed25519 release public key (32 bytes as base64). Release tooling
# (scripts/stamp-install.sh) writes it into the next line; a copy without a
# key verifies nothing and refuses to install unless --allow-unsigned.
RELEASE_KEY="@RELEASE_KEY@"
# The version of the release this copy of the script belongs to, written
# into the next line by the same tooling. A release older than it is not
# installed (--allow-downgrade): a source that hands out an old signed
# release in place of the current one is refused on a new server too.
RELEASE_VERSION="@RELEASE_VERSION@"

PROG=install
END_MARK=--end-of-ployrix-gateway-install-script
RELEASES=https://github.com/ployrix/gateway/releases
RECORD=/etc/ployrix-gateway/install.json
# The installer an installation keeps (headless mode keeps none).
KEPT=/usr/local/bin/ployrix-gateway-installer
MAX_SMALL=262144     # manifest.json, SHA256SUMS: 256 KiB
MAX_SIG=4096
MAX_PROGRAM=67108864 # a program: 64 MiB, the installer's own limit

die() { printf '%s: %s\n' "$PROG" "$*" >&2; exit 1; }
warn() { printf '%s: warning: %s\n' "$PROG" "$*" >&2; }
say() { printf '%s\n' "$*"; }

# ---------------------------------------------------------------------------
# The release check. One implementation, used by this script and by
# scripts/verify-release.sh.
#
# The manifest's layout. There is no JSON parser here, so one spelling only
# is accepted, line by line, and everything else is refused, signed or not:
#
#   {
#    "assets": {
#     "<name>": {
#      "sha256": "<64 lower-case hex digits>",
#      "url": "https://.../<file>"
#     },                              (one or more, each name once)
#     ...
#    },
#    "notes": "...",                  (optional)
#    "product": "ployrix-gateway",
#    "released": "2026-01-31T12:00:00Z",   (optional, UTC)
#    "version": "X.Y.Z[-pre]"
#   }
#
# Names in this order (sorted), each at most once, any indentation, one
# line feed after every line and nothing after the last brace. So a name
# given twice, a second document after the first, another product, an
# unknown name, and a version with leading zeros or other odd spellings
# are all refused here, as they are by the installer.
# ---------------------------------------------------------------------------

# Whole-line match of $1 against the extended regular expression $2.
rv_is() { printf '%s\n' "$1" | grep -Eqx -- "$2"; }

rv_sha() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum < "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 < "$1" | cut -d' ' -f1
  else openssl dgst -sha256 -r < "$1" | cut -d' ' -f1
  fi
}

rv_size() { wc -c < "$1" | tr -d ' '; }

# Text that nothing vouches for (a name in a folder, a line of an unsigned
# file) as it may be shown: letters, digits and ._- as they are, a "?" for
# every other byte, so nothing in it reaches the terminal as a control
# sequence.
rv_plain() { printf '%s' "$1" | LC_ALL=C tr -c 'A-Za-z0-9._-' '?'; }

# A decimal number without its leading zeros (the shell reads 08 as octal).
rv_dec() {
  rv_d="${1#"${1%%[!0]*}"}"
  printf '%s\n' "${rv_d:-0}"
}

# MAJOR.MINOR.PATCH[-pre] in its one spelling: at most nine digits a number,
# no leading zeros; a pre-release of at most 32 characters, its dot-separated
# parts not empty and its numbers without leading zeros. Prints why not.
rv_version_problem() {
  rv_num='(0|[1-9][0-9]{0,8})'
  rv_is "$1" "$rv_num\\.$rv_num\\.$rv_num(-([0-9A-Za-z.-]{1,32}))?" \
    || { printf '%s\n' "version \"$1\" is not MAJOR.MINOR.PATCH[-pre] in its canonical spelling"; return 0; }
  case "$1" in
    *-*)
      rv_p="${1#*-}"
      case "$rv_p" in
        .* | *..* | *.) printf '%s\n' "version \"$1\": an empty pre-release part"; return 0 ;;
      esac
      if printf '%s\n' "$rv_p" | grep -Eq '(^|\.)0[0-9]+(\.|$)'; then
        printf '%s\n' "version \"$1\": a pre-release number with a leading zero"
      fi ;;
  esac
  return 0
}

# Is version $1 older than version $2? Both in the canonical spelling.
# Numbers by value; a pre-release of X.Y.Z is older than X.Y.Z; pre-release
# parts compare one by one: numbers by value and before words, words by
# byte order, and fewer parts before more.
rv_older() {
  rv_ca="${1%%-*}" rv_cb="${2%%-*}" rv_pa="" rv_pb=""
  [ "$rv_ca" = "$1" ] || rv_pa="${1#*-}"
  [ "$rv_cb" = "$2" ] || rv_pb="${2#*-}"
  rv_i=0
  while [ "$rv_i" -lt 3 ]; do
    rv_x="${rv_ca%%.*}" rv_y="${rv_cb%%.*}"
    rv_ca="${rv_ca#*.}" rv_cb="${rv_cb#*.}"
    [ "$rv_x" -ge "$rv_y" ] || return 0
    [ "$rv_x" -le "$rv_y" ] || return 1
    rv_i=$((rv_i + 1))
  done
  [ -n "$rv_pa" ] || return 1 # a release is never older than its own pre-release
  [ -n "$rv_pb" ] || return 0
  while :; do
    rv_x="${rv_pa%%.*}" rv_y="${rv_pb%%.*}"
    if [ "$rv_x" != "$rv_y" ]; then
      case "$rv_x" in *[!0-9]*) rv_nx=0 ;; *) rv_nx=1 ;; esac
      case "$rv_y" in *[!0-9]*) rv_ny=0 ;; *) rv_ny=1 ;; esac
      if [ "$rv_nx" = 1 ] && [ "$rv_ny" = 1 ]; then
        # Longer is larger (no leading zeros); the same length compares as text.
        [ "${#rv_x}" -ge "${#rv_y}" ] || return 0
        [ "${#rv_x}" -le "${#rv_y}" ] || return 1
      elif [ "$rv_nx" = 1 ]; then return 0
      elif [ "$rv_ny" = 1 ]; then return 1
      fi
      rv_first="$(printf '%s\n%s\n' "$rv_x" "$rv_y" | LC_ALL=C sort | head -n 1)"
      [ "$rv_first" = "$rv_x" ] && return 0
      return 1
    fi
    case "$rv_pa" in *.*) rv_pa="${rv_pa#*.}" ;; *) rv_pa="" ;; esac
    case "$rv_pb" in *.*) rv_pb="${rv_pb#*.}" ;; *) rv_pb="" ;; esac
    [ -n "$rv_pa" ] || { [ -n "$rv_pb" ] && return 0; return 1; }
    [ -n "$rv_pb" ] || return 1
  done
}

# Days since 1970-01-01 of a civil date: year month day, as decimal numbers
# (no `date -d`: it differs by system).
rv_days_of() {
  rv_y=$1 rv_m=$2
  if [ "$rv_m" -le 2 ]; then rv_y=$((rv_y - 1)); fi
  rv_era=$((rv_y / 400))
  rv_yoe=$((rv_y - rv_era * 400))
  rv_doy=$(((153 * (rv_m > 2 ? rv_m - 3 : rv_m + 9) + 2) / 5 + $3 - 1))
  printf '%s\n' $((rv_era * 146097 + rv_yoe * 365 + rv_yoe / 4 - rv_yoe / 100 + rv_doy - 719468))
}

rv_layout() {
  die "manifest.json is not written as a release writes it (line $rv_n: $1). This check reads one layout only; it is described in scripts/install.sh (\"The manifest's layout\")"
}

# release_verify <folder> <base64 public key> <min version or ""> \
#                <max age in days or ""> <architecture or ""> <work directory>
#
# 1. manifest.json is signed by the key (manifest.json.sig, base64);
# 2. the manifest is written exactly as release tooling writes it and names
#    product ployrix-gateway;
# 3. every file the manifest lists is in the folder with that SHA-256;
# 4. SHA256SUMS is present and matches the folder; files nobody lists are
#    named, and so are files only SHA256SUMS lists (the signature covers
#    the manifest and what the manifest lists, nothing else);
# 5. with a min version, the release is not older;
# 6. the manifest's date: a release signed more than a year ago, or dated
#    after this machine's clock, gets a warning; with a max age, one older
#    (or without a date) is refused.
#
# With an architecture (x86_64, aarch64), the folder holds that
# architecture's three programs only, as this script downloads them: the
# manifest must list them, they are the files checked in 3 and they must
# be in SHA256SUMS; files of SHA256SUMS that are not in the folder are not
# asked for. Everything else is the same.
#
# The work directory is an empty private directory of the caller's.
# Returns only if all hold (it exits otherwise) and leaves the release's
# version in rv_version. Nothing in the folder is changed or run.
release_verify() {
  rv_dir="$1" rv_key="$2" rv_min="$3" rv_max_age="$4" rv_arch="$5" rv_work="$6"
  LC_ALL=C
  export LC_ALL
  command -v openssl >/dev/null 2>&1 || die "openssl is required"
  openssl pkeyutl -help 2>&1 | grep -q -e '-rawin' \
    || die "OpenSSL 3.0 or newer is required (this openssl cannot verify an Ed25519 signature of a file)"
  [ -d "$rv_dir" ] || die "$rv_dir is not a folder"
  case "$rv_max_age" in
    "" | [0-9] | [0-9][0-9] | [0-9][0-9][0-9] | [0-9][0-9][0-9][0-9] | [0-9][0-9][0-9][0-9][0-9]) ;;
    *) die "--max-age-days: a number of days" ;;
  esac

  # The raw 32-byte key, wrapped as SubjectPublicKeyInfo (RFC 8410 prefix).
  printf '%s' "$rv_key" | openssl base64 -d -A > "$rv_work/raw" 2>/dev/null || die "the public key is not base64"
  [ "$(rv_size "$rv_work/raw")" = 32 ] || die "the public key must be 32 bytes (Ed25519)"
  # One spelling of the key only (the installer's decoder refuses the others).
  [ "$(openssl base64 -A < "$rv_work/raw")" = "$rv_key" ] \
    || die "the public key is not canonical base64 (44 characters, standard alphabet, one =)"
  { printf '\060\052\060\005\006\003\053\145\160\003\041\000'; cat "$rv_work/raw"; } > "$rv_work/pub.der"
  if ! { [ -f "$rv_dir/manifest.json" ] && [ -f "$rv_dir/manifest.json.sig" ]; }; then
    die "manifest.json and manifest.json.sig are required"
  fi
  if ! { [ ! -L "$rv_dir/manifest.json" ] && [ ! -L "$rv_dir/manifest.json.sig" ]; }; then
    die "manifest.json and manifest.json.sig must be files, not links"
  fi
  # Everything below reads this copy, never the folder's manifest again.
  cp "$rv_dir/manifest.json" "$rv_work/manifest.json"
  rv_m="$rv_work/manifest.json"
  [ "$(rv_size "$rv_m")" -le 262144 ] || die "manifest.json is larger than 256 KiB"
  openssl base64 -d -A < "$rv_dir/manifest.json.sig" > "$rv_work/sig" 2>/dev/null \
    || die "manifest.json.sig is not base64"
  openssl pkeyutl -verify -pubin -inkey "$rv_work/pub.der" -keyform DER -rawin \
    -in "$rv_m" -sigfile "$rv_work/sig" >/dev/null 2>&1 \
    || die "the signature of manifest.json does not verify with this key"
  say "signature: ok"

  # -- the manifest, line by line (the layout described above) ----------------
  rv_state=open rv_n=0 rv_product="" rv_version="" rv_released="" rv_name="" rv_hash=""
  rv_last_asset=0 rv_notes_seen=0
  : > "$rv_work/assets"
  : > "$rv_work/names"
  : > "$rv_work/seen"
  while IFS= read -r rv_line || [ -n "$rv_line" ]; do
    rv_n=$((rv_n + 1))
    printf '%s\n' "$rv_line" >> "$rv_work/seen"
    case "$rv_state" in
      open)
        rv_is "$rv_line" '\{' || rv_layout "expected {"
        rv_state=assets ;;
      assets)
        rv_is "$rv_line" ' *"assets": \{' || rv_layout 'expected "assets": {'
        rv_state=asset ;;
      asset)
        if rv_is "$rv_line" ' *"([a-z0-9][a-z0-9._-]{0,63})": \{'; then
          [ "$rv_last_asset" = 0 ] || rv_layout "an asset after the last one"
          rv_name="${rv_line#*\"}"
          rv_name="${rv_name%%\"*}"
          ! grep -qxF -- "$rv_name" "$rv_work/names" || rv_layout "asset $rv_name is given twice"
          printf '%s\n' "$rv_name" >> "$rv_work/names"
          rv_state=sha
        elif rv_is "$rv_line" ' *\},'; then
          [ "$rv_last_asset" = 1 ] || rv_layout "the assets end after a comma, or there are none"
          rv_state=top
        else
          rv_layout "expected an asset or the end of the assets"
        fi ;;
      sha)
        rv_is "$rv_line" ' *"sha256": "([0-9a-f]{64})",' \
          || rv_layout 'expected "sha256": "<64 lower-case hex digits>",'
        rv_hash="${rv_line#*: \"}"
        rv_hash="${rv_hash%%\"*}"
        rv_state=url ;;
      url)
        rv_is "$rv_line" ' *"url": "(https://[A-Za-z0-9._~:/%+-]+)"' || rv_layout 'expected "url": "https://..."'
        rv_file="${rv_line#*: \"}"
        rv_file="${rv_file%\"}"
        rv_file="${rv_file##*/}"
        rv_is "$rv_file" '[A-Za-z0-9][A-Za-z0-9._-]*' \
          || rv_layout "the URL of $rv_name does not end in a plain file name"
        printf '%s %s %s\n' "$rv_hash" "$rv_file" "$rv_name" >> "$rv_work/assets"
        rv_state=asset_end ;;
      asset_end)
        rv_is "$rv_line" ' *\}(,?)' || rv_layout "expected } after an asset"
        case "$rv_line" in *,) ;; *) rv_last_asset=1 ;; esac
        rv_state=asset ;;
      top)
        if rv_is "$rv_line" ' *"notes": "[^"\\]*",'; then
          if ! { [ -z "$rv_product$rv_released$rv_version" ] && [ "$rv_notes_seen" = 0 ]; }; then
            rv_layout '"notes" out of place or given twice'
          fi
          rv_notes_seen=1
        elif rv_is "$rv_line" ' *"product": "([^"\\]*)",'; then
          [ -z "$rv_product$rv_released$rv_version" ] || rv_layout '"product" out of place or given twice'
          rv_product="${rv_line#*: \"}"
          rv_product="${rv_product%\",}"
          [ -n "$rv_product" ] || rv_layout "an empty product"
        elif rv_is "$rv_line" ' *"released": "([^"\\]*)",'; then
          if ! { [ -n "$rv_product" ] && [ -z "$rv_released$rv_version" ]; }; then
            rv_layout '"released" out of place or given twice'
          fi
          rv_released="${rv_line#*: \"}"
          rv_released="${rv_released%\",}"
          [ -n "$rv_released" ] || rv_layout "an empty date"
        elif rv_is "$rv_line" ' *"version": "([^"\\]*)"'; then
          [ -n "$rv_product" ] || rv_layout '"version" before "product"'
          rv_version="${rv_line#*: \"}"
          rv_version="${rv_version%\"}"
          rv_state=close
        else
          rv_layout 'expected "notes", "product", "released" or "version" (in that order; the last without a comma)'
        fi ;;
      close)
        rv_is "$rv_line" '\}' || rv_layout "expected the closing }"
        rv_state='done' ;;
      done) rv_layout "data after the end of the manifest" ;;
    esac
  done < "$rv_m"
  [ "$rv_state" = 'done' ] || { rv_n=$((rv_n + 1)); rv_layout "the manifest ends early"; }
  # Byte for byte what was read: no NUL bytes (the shell drops them), no
  # carriage returns, one line feed at the end.
  cmp -s "$rv_work/seen" "$rv_m" \
    || die "manifest.json is not written as a release writes it (bytes outside the lines: NUL, or no line feed at the end)"

  [ "$rv_product" = ployrix-gateway ] || die "manifest.json is for \"$rv_product\", not a ployrix-gateway release"
  rv_why="$(rv_version_problem "$rv_version")"
  [ -z "$rv_why" ] || die "$rv_why"
  rv_core="${rv_version%%-*}" rv_pre=""
  [ "$rv_core" = "$rv_version" ] || rv_pre="${rv_version#*-}"

  # -- the files ---------------------------------------------------------------
  # A program of one architecture comes with the other two: the installer
  # refuses a release that lacks one, so this does too.
  while read -r rv_x rv_file rv_name; do
    if rv_is "$rv_name" '(gateway|gateway-admin|gateway-installer)-linux-([a-z0-9_]+)'; then
      rv_a="${rv_name##*-linux-}"
      [ "$rv_file" = "ployrix-$rv_name" ] || die "asset $rv_name: its URL names $rv_file, not ployrix-$rv_name"
      for rv_part in gateway gateway-admin gateway-installer; do
        grep -qxF -- "$rv_part-linux-$rv_a" "$rv_work/names" \
          || die "the manifest lists $rv_name but not $rv_part-linux-$rv_a"
      done
    fi
  done < "$rv_work/assets"
  [ -z "$(cut -d' ' -f2 "$rv_work/assets" | sort | uniq -d | head -n 1)" ] || die "two assets name the same file"
  if [ -n "$rv_arch" ]; then
    grep -qxF -- "gateway-linux-$rv_arch" "$rv_work/names" \
      || die "release $rv_version has no programs for $rv_arch"
  fi
  while read -r rv_want rv_file rv_name; do
    if [ -n "$rv_arch" ]; then
      case "$rv_name" in
        "gateway-linux-$rv_arch" | "gateway-admin-linux-$rv_arch" | "gateway-installer-linux-$rv_arch") ;;
        *) continue ;;
      esac
    fi
    if ! { [ -f "$rv_dir/$rv_file" ] && [ ! -L "$rv_dir/$rv_file" ]; }; then
      die "$rv_file is missing (or a link)"
    fi
    rv_got="$(rv_sha "$rv_dir/$rv_file")"
    [ "$rv_got" = "$rv_want" ] || die "$rv_file: SHA-256 $rv_got, the manifest says $rv_want"
    say "$rv_file: ok"
  done < "$rv_work/assets"

  [ -s "$rv_dir/SHA256SUMS" ] || die "SHA256SUMS is missing or empty"
  : > "$rv_work/listed"
  cut -d' ' -f2 "$rv_work/assets" > "$rv_work/signed"
  rv_n=0
  # SHA256SUMS is signed by nobody: what a line of it holds is not shown,
  # only where the line is.
  while read -r rv_want rv_file || [ -n "${rv_want:-}" ]; do
    rv_n=$((rv_n + 1))
    rv_is "$rv_want" '[0-9a-f]{64}' || die "SHA256SUMS, line $rv_n: no SHA-256 (64 lower-case hex digits) at its start"
    rv_is "$rv_file" '[A-Za-z0-9._-]+' || die "SHA256SUMS, line $rv_n: not a plain file name (letters, digits and ._-)"
    if [ -f "$rv_dir/$rv_file" ]; then
      [ "$(rv_sha "$rv_dir/$rv_file")" = "$rv_want" ] || die "SHA256SUMS: $rv_file differs"
    else
      [ -n "$rv_arch" ] || die "SHA256SUMS: $rv_file is missing"
    fi
    printf '%s\n' "$rv_file" >> "$rv_work/listed"
    if [ -z "$rv_arch" ]; then
      case "$rv_file" in
        manifest.json | manifest.json.sig) ;;
        *)
          grep -qxF -- "$rv_file" "$rv_work/signed" \
            || warn "$rv_file is listed in SHA256SUMS only, not in the signed manifest: the signature does not vouch for it"
          ;;
      esac
    fi
  done < "$rv_dir/SHA256SUMS"
  grep -qx 'manifest.json' "$rv_work/listed" || die "SHA256SUMS does not list manifest.json"
  if [ -n "$rv_arch" ]; then
    for rv_part in gateway gateway-admin gateway-installer; do
      grep -qxF -- "ployrix-$rv_part-linux-$rv_arch" "$rv_work/listed" \
        || die "SHA256SUMS does not list ployrix-$rv_part-linux-$rv_arch"
    done
  fi
  say "SHA256SUMS: ok"
  if [ -z "$rv_arch" ]; then
    for rv_f in "$rv_dir"/* "$rv_dir"/.[!.]*; do
      [ -e "$rv_f" ] || [ -L "$rv_f" ] || continue
      rv_b="${rv_f##*/}"
      [ "$rv_b" = SHA256SUMS ] || grep -qxF -- "$rv_b" "$rv_work/listed" \
        || warn "$(rv_plain "$rv_b") is in the folder but not in the release"
    done
  fi

  # -- not older than asked ------------------------------------------------------
  if [ -n "$rv_min" ]; then
    rv_num='(0|[1-9][0-9]{0,8})'
    rv_is "$rv_min" "$rv_num\\.$rv_num\\.$rv_num" || die "--min-version: MAJOR.MINOR.PATCH"
    rv_a="${rv_core%%.*}" rv_r="${rv_core#*.}"
    rv_b="${rv_r%%.*}" rv_c="${rv_r#*.}"
    rv_x="${rv_min%%.*}" rv_r="${rv_min#*.}"
    rv_y="${rv_r%%.*}" rv_z="${rv_r#*.}"
    if [ "$rv_a" -lt "$rv_x" ] || { [ "$rv_a" -eq "$rv_x" ] && { [ "$rv_b" -lt "$rv_y" ] \
      || { [ "$rv_b" -eq "$rv_y" ] && [ "$rv_c" -lt "$rv_z" ]; }; }; }; then
      die "version $rv_version is older than --min-version $rv_min"
    fi
    # 1.2.0-rc.1 comes before 1.2.0.
    if [ -n "$rv_pre" ] && [ "$rv_a" -eq "$rv_x" ] && [ "$rv_b" -eq "$rv_y" ] && [ "$rv_c" -eq "$rv_z" ]; then
      die "version $rv_version is a pre-release of $rv_min, so older than --min-version $rv_min"
    fi
  fi

  # -- its date --------------------------------------------------------------------
  if [ -n "$rv_released" ]; then
    rv_is "$rv_released" '[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z' \
      || die "the manifest's date \"$rv_released\" is not a UTC time like 2026-01-31T12:00:00Z"
    rv_r="$rv_released"
    rv_ry="$(rv_dec "${rv_r%%-*}")"; rv_r="${rv_r#*-}"
    rv_rm="$(rv_dec "${rv_r%%-*}")"; rv_r="${rv_r#*-}"
    rv_rd="$(rv_dec "${rv_r%%T*}")"; rv_r="${rv_r#*T}"
    rv_rh="$(rv_dec "${rv_r%%:*}")"; rv_r="${rv_r#*:}"
    rv_rmin="$(rv_dec "${rv_r%%:*}")"; rv_r="${rv_r#*:}"
    rv_rs="$(rv_dec "${rv_r%Z}")"
    if ! { [ "$rv_ry" -ge 1970 ] && [ "$rv_rm" -ge 1 ] && [ "$rv_rm" -le 12 ] && [ "$rv_rd" -ge 1 ] && [ "$rv_rd" -le 31 ] \
      && [ "$rv_rh" -le 23 ] && [ "$rv_rmin" -le 59 ] && [ "$rv_rs" -le 60 ]; }; then
      die "the manifest's date \"$rv_released\" is not a date"
    fi
    rv_today=$(($(date -u +%s) / 86400))
    rv_age=$((rv_today - $(rv_days_of "$rv_ry" "$rv_rm" "$rv_rd")))
    say "released: $rv_released ($rv_age days ago)"
    if [ -n "$rv_max_age" ]; then
      [ "$rv_age" -le "$(rv_dec "$rv_max_age")" ] \
        || die "the release was signed $rv_age days ago, more than --max-age-days $rv_max_age"
    elif [ "$rv_age" -gt 365 ]; then
      warn "this release was signed $rv_age days ago; check that no newer one exists"
    fi
    [ "$rv_age" -ge -1 ] || warn "the release is dated after this machine's clock ($rv_released); check the clock"
  elif [ -n "$rv_max_age" ]; then
    die "the manifest has no date, so --max-age-days cannot be checked"
  fi
  say "release verified: $rv_version"
}

# ---------------------------------------------------------------------------
# The installation.
# ---------------------------------------------------------------------------

usage() {
  cat <<'EOF'
Installs Ployrix Gateway from a signed release.

  curl -fsSL https://get.ployrix.com/gateway | sudo sh
  curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- [options] [installer arguments]
  sudo sh install.sh [options] [installer arguments]

Options:
  --version X.Y.Z[-pre]   install that release instead of the latest
  --from <https URL|dir>  a mirror (the URL of the folder that holds
                          manifest.json) or a local release folder (offline);
                          also the environment variable PLOYRIX_GATEWAY_RELEASE_URL
  --dry-run               download and verify only; print what would be run
  --allow-downgrade       accept a release older than the installed one, or
                          older than this script's own release
  --allow-unsigned        only for a copy of this script without a release key
                          (a development checkout): install WITHOUT verifying
  -h, --help              this text

Installer arguments (given to the release's installer as they are):
  (none)                  the interactive installer; where Ployrix Gateway is
                          installed already: upgrade
  install --answers <file.json> [--admin-password-file <file>] [--smtp-password-file <file>]
                          unattended install; answers.json holds the mode
                          (panel, terminal or headless) and its settings.
                          After a plain uninstall it reuses the kept data;
                          --fresh moves that data aside and starts anew
  upgrade                 replace the installed programs with this release
  repair                  write the services again, restart them and check
  uninstall [--purge]     stop and remove (--purge: accounts and data too)
  status                  what is installed and running
  check                   system checks only
repair, uninstall and status take the release that is installed, not the
latest; the server needs no copy of the installer for them.

The release is verified before anything from it runs: the Ed25519 signature
of manifest.json with the key in this script, then every program's SHA-256.
Documentation: docs/admin/INSTALLER.md in https://github.com/ployrix/gateway
EOF
}

WORK=""
cleanup() {
  if [ -n "$WORK" ]; then rm -rf -- "$WORK"; fi
}

# fetch <https URL> <file> <most bytes>: HTTPS only, for the request and
# for every redirect (curl refuses any other scheme, also one a redirect
# names), TLS 1.2 or newer, bounded in time and size.
fetch() {
  case "$1" in https://*) ;; *) die "refusing to download $1: only https:// sources are used" ;; esac
  f_try=0
  while :; do
    f_try=$((f_try + 1))
    rm -f -- "$WORK/failed"
    # What curl receives goes through a pipe that is read up to one byte
    # past the limit and no further, so the download is bounded whatever
    # the server says about its length and whatever limits this shell can
    # or cannot set (curl's own --max-filesize holds for a length that was
    # announced; older versions do not count an unannounced one).
    {
      curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --max-redirs 5 \
        --connect-timeout 20 --max-time 900 --max-filesize "$3" -- "$1" || printf '%s\n' "$?" > "$WORK/failed"
    } | head -c "$(($3 + 1))" > "$2" || die "could not write $2"
    [ "$(rv_size "$2")" -le "$3" ] || die "$1 is larger than $3 bytes"
    [ -e "$WORK/failed" ] || return 0
    # Another try for what a moment later may work (no answer to a name
    # or a connection, a timeout, a transfer cut off), never for a refusal.
    case "$(cat "$WORK/failed")" in
      5 | 6 | 7 | 18 | 28 | 35 | 52 | 55 | 56) [ "$f_try" -lt 3 ] || die "could not download $1" ;;
      *) die "could not download $1" ;;
    esac
    sleep 1
  done
}

# dir_facts <directory>: its owner in df_uid, its group in df_gid (numbers)
# and its permissions as ls writes them (drwxr-xr-x) in df_mode. The
# directory itself, also when the path is a link to one. Fails for anything
# that is not a directory.
dir_facts() {
  df_line="$(ls -ldn -- "$1/." 2>/dev/null)" || return 1
  read -r df_mode _ df_uid df_gid _ <<FACTS
$df_line
FACTS
  case "$df_mode" in d?????????*) ;; *) return 1 ;; esac
  case "$df_uid$df_gid" in "" | *[!0-9]*) return 1 ;; esac
}

# acl_shown: whether the directory dir_facts last looked at has an access
# control list, which can let accounts write it that its owner, group and
# permissions do not name. ls tells of one with a + after the permissions
# (drwxr-xr-x+). The ls of busybox cannot show access control lists: it
# never writes the +, so on a system whose ls is busybox's this cannot see
# them.
acl_shown() {
  case "$df_mode" in *+) return 0 ;; esac
  return 1
}

# physical <directory>: its path with every link resolved, on standard
# output. Fails for what is not a directory or cannot be entered.
physical() {
  case "$1" in /*) ph_d="$1" ;; *) ph_d="./$1" ;; esac
  (CDPATH="" cd -P -- "$ph_d" 2>/dev/null && pwd -P)
}

# above_safe <physical directory> <its name in messages> <advice> <uid> <uid>:
# every directory above it, up to /, must be root's or one of the two
# accounts', without an access control list (acl_shown), and writable by
# nobody else unless it has the sticky bit (as /tmp has). Whoever can write a directory above can rename what is below
# and put another directory in its place, so the rule for the directory
# itself is worth nothing without this one.
above_safe() {
  as_p="$1"
  while [ "$as_p" != / ]; do
    as_p="${as_p%/*}"
    [ -n "$as_p" ] || as_p=/
    dir_facts "$as_p" || die "$2: $as_p, which it is in, cannot be examined (ls -ldn). $3"
    case "$df_uid" in
      0 | "$4" | "$5") ;;
      *) die "$2: $as_p, which it is in, belongs to another account (uid $df_uid), which could put another directory in its place. $3" ;;
    esac
    ! acl_shown \
      || die "$2: $as_p, which it is in, has an access control list (ls -ld shows a + after its permissions), which can let further accounts put another directory in its place. Remove it (setfacl -b $as_p). $3"
    case "$df_mode" in
      ?????????[tT]*) ;;
      ?????w* | ????????w*) die "$2: $as_p, which it is in, can be written by other accounts and has no sticky bit, so they could put another directory in its place. $3" ;;
    esac
  done
}

# roots_alone <file> <its name in messages> <advice>: a program of this
# server that is run as root must be root's, without an access control list,
# and written by nobody else; the directories above it follow above_safe.
# What was looked at, and is to be run, is in ra_file: the path with every
# link on the way resolved.
roots_alone() {
  ra_file="$(physical "${1%/*}")" || die "$2: ${1%/*}, which it is in, cannot be entered. $3"
  ra_file="${ra_file%/}/${1##*/}"
  ra_line="$(ls -ldn -- "$ra_file" 2>/dev/null)" || die "$2 cannot be examined (ls -ldn). $3"
  read -r df_mode _ df_uid _ <<FACTS
$ra_line
FACTS
  [ "$df_uid" = 0 ] || die "$2 belongs to another account (uid $df_uid). $3"
  ! acl_shown \
    || die "$2 has an access control list (ls -l shows a + after its permissions), which can let further accounts write it. $3"
  case "$df_mode" in
    ?????w* | ????????w*) die "$2 can be written by other accounts. $3" ;;
  esac
  above_safe "$ra_file" "$2" "$3" 0 0
}

# take <folder> <name> <file> <most bytes>: a file of a local release
# folder. The file is opened once and read up to one byte past the limit;
# what is judged afterwards (its size here, its signature and hashes
# later) is the copy, never the folder's file again. Only a regular file
# is opened (a FIFO in its place would keep this script waiting); that it
# stays one until it is open is what the rules for the folder
# (ployrix_gateway_install, "the source") are for.
take() {
  if ! { [ -f "$1/$2" ] && [ ! -L "$1/$2" ]; }; then
    die "$1 has no $2 (or it is a link or not a regular file); a release folder holds manifest.json, manifest.json.sig, SHA256SUMS and the programs"
  fi
  head -c "$(($4 + 1))" < "$1/$2" > "$3" || die "$1/$2 could not be read"
  [ "$(rv_size "$3")" -le "$4" ] || die "$1/$2 is larger than $4 bytes"
}

ployrix_gateway_install() {
  # scripts/verify-release.sh reads the functions above and stops here.
  if command -v ployrix_gateway_release_check_only >/dev/null 2>&1; then return 0; fi

  # The last argument is the marker at the end of this file: without it the
  # script did not arrive whole, and nothing is done.
  i_last=""
  for i_a in "$@"; do i_last="$i_a"; done
  [ "$i_last" = "$END_MARK" ] || die "this script is incomplete (the download was cut off); nothing was done. Download it again"
  i_n=$(($# - 1))
  i_i=0
  for i_a in "$@"; do
    shift
    if [ "$i_i" -lt "$i_n" ]; then set -- "$@" "$i_a"; fi
    i_i=$((i_i + 1))
  done

  umask 077
  LC_ALL=C
  export LC_ALL

  # -- options ---------------------------------------------------------------
  PIN="" FROM="${PLOYRIX_GATEWAY_RELEASE_URL:-}" DRY=0 UNSIGNED=0 DOWNGRADE=0
  i_n=$#
  while [ "$i_n" -gt 0 ]; do
    i_a="$1"
    shift
    i_n=$((i_n - 1))
    case "$i_a" in
      -h | --help) usage; return 0 ;;
      --version)
        [ "$i_n" -gt 0 ] || die "--version needs a value (X.Y.Z)"
        PIN="${1#v}"
        shift
        i_n=$((i_n - 1)) ;;
      --from)
        [ "$i_n" -gt 0 ] || die "--from needs an https URL or a folder"
        FROM="$1"
        shift
        i_n=$((i_n - 1)) ;;
      --dry-run) DRY=1 ;;
      --allow-unsigned) UNSIGNED=1 ;;
      --allow-downgrade) DOWNGRADE=1 ;;
      --bundle) die "--bundle is set by this script (the verified download); to install from a folder use --from <folder>" ;;
      *) set -- "$@" "$i_a" ;;
    esac
  done
  COMMAND="${1:-}"
  case "$COMMAND" in
    "" | install | upgrade | repair | uninstall | status | check) ;;
    -*) die "unknown option $COMMAND (--help)" ;;
    *) die "'$COMMAND' is not done by this script: it does install, upgrade, repair, uninstall, status and check. For the rest run the installed program: sudo ployrix-gateway-installer $COMMAND" ;;
  esac
  if [ -n "$PIN" ]; then
    i_why="$(rv_version_problem "$PIN")"
    [ -z "$i_why" ] || die "--version: $i_why"
  fi

  # -- this machine ------------------------------------------------------------
  [ "$(uname -s)" = Linux ] || die "Ployrix Gateway is installed on Linux; this is $(uname -s). On other systems use the container image (docs/DOCKER.md)"
  i_m="$(uname -m)"
  case "$i_m" in
    x86_64 | amd64) ARCH=x86_64 ;;
    aarch64 | arm64) ARCH=aarch64 ;;
    *) die "no release for the architecture $i_m: releases are built for x86_64 (amd64) and aarch64 (arm64)" ;;
  esac
  for i_t in grep sed cut tr wc cmp cp rm mktemp chmod sort uniq head cat date id ls sleep; do
    command -v "$i_t" >/dev/null 2>&1 || die "$i_t is required and was not found"
  done

  # -- the key -------------------------------------------------------------------
  case "$RELEASE_KEY" in
    @*)
      [ "$UNSIGNED" = 1 ] || die "this copy of the script carries no release key, so it cannot verify a release and installs nothing. Use the install.sh of a release (https://github.com/ployrix/gateway/releases); in a development checkout, --allow-unsigned installs without verifying"
      SIGNED=0 ;;
    *)
      [ "$UNSIGNED" = 0 ] || die "--allow-unsigned is refused: this script carries a release key and always verifies what it installs"
      SIGNED=1
      # A release's script names its release; one with a key and without
      # that is not what release tooling writes.
      case "$RELEASE_VERSION" in
        @*) die "this copy of the script carries a release key but not the version of its release, so it is not the install.sh of a release and installs nothing. Use the install.sh of a release ($RELEASES)" ;;
      esac
      i_why="$(rv_version_problem "$RELEASE_VERSION")"
      [ -z "$i_why" ] || die "this copy of the script is damaged (its own release: $i_why); nothing was done. Use the install.sh of a release ($RELEASES)"
      command -v openssl >/dev/null 2>&1 || die "openssl is required (to verify the release's signature) and was not found; install it (apt-get install openssl, dnf install openssl, apk add openssl)" ;;
  esac

  # -- the source ----------------------------------------------------------------
  LOCAL="" BASE=""
  case "$FROM" in
    "")
      if [ -n "$PIN" ]; then BASE="$RELEASES/download/v$PIN"; else BASE="$RELEASES/latest/download"; fi ;;
    https://*)
      case "$FROM" in *[!A-Za-z0-9._~:/%+-]*) die "--from: the URL has characters other than letters, digits and ._~:/%+-" ;; esac
      BASE="${FROM%/}" ;;
    file:///*) LOCAL="${FROM#file://}" ;;
    *://* | *:*) die "--from $FROM is refused: a release comes from an https:// URL or from a local folder, nothing else" ;;
    *) LOCAL="$FROM" ;;
  esac
  i_uid="$(id -u)"
  if [ -n "$LOCAL" ]; then
    [ -d "$LOCAL" ] || die "--from: $LOCAL is not a folder"
    # The folder is read by this account (root, for an install), file by
    # file. An account that can write the folder could put a link, a FIFO
    # or another file in a file's place between the look at it and its
    # reading, so the folder must be root's, this account's, or (under
    # sudo) the account's that called sudo, and writable by nobody else.
    # Its group may never write it, also not a group whose number is the
    # owner's (a number says nothing about who the group's members are);
    # an access control list, which can name further accounts, is refused
    # (acl_shown). The folder is the one the path
    # leads to with every link resolved, and the folders above it are held
    # to the rule of above_safe.
    i_local="$(physical "$LOCAL")" || die "--from: $LOCAL cannot be entered"
    LOCAL="$i_local"
    dir_facts "$LOCAL" || die "--from: $LOCAL cannot be examined (ls -ldn)"
    i_sudo_uid="$i_uid"
    if [ "$i_uid" = 0 ]; then
      case "${SUDO_UID:-}" in "" | *[!0-9]*) ;; *) i_sudo_uid="$SUDO_UID" ;; esac
    fi
    case "$df_uid" in
      0 | "$i_uid" | "$i_sudo_uid") ;;
      *) die "--from: $LOCAL belongs to another account (uid $df_uid), which could change its files while they are read. A release folder is taken from root's or your own account: copy it there (cp -R) or chown it" ;;
    esac
    case "$df_mode" in
      ????????w*) die "--from: $LOCAL can be written by every account of this machine, which could change its files while they are read. Take that away (chmod o-w) or copy the release to a folder of your own" ;;
    esac
    ! acl_shown \
      || die "--from: $LOCAL has an access control list (ls -ld shows a + after its permissions), which can let further accounts change its files while they are read. Remove it (setfacl -b) or copy the release to a folder of your own (cp -R)"
    case "$df_mode" in
      ?????w*) die "--from: $LOCAL can be written by its group (gid $df_gid), whose members could change its files while they are read. Take that away (chmod g-w $LOCAL) or copy the release to a folder that its group cannot write (cp -R)" ;;
    esac
    above_safe "$LOCAL" "--from: $LOCAL" "Copy the release to a folder of root's or your own (cp -R) under folders that only root or you can write" "$i_uid" "$i_sudo_uid"
  else
    command -v curl >/dev/null 2>&1 \
      || die "curl is required to download the release and was not found; install it (apt-get install curl, dnf install curl, apk add curl), or download a release folder and use --from <folder>. No other downloader is used: curl keeps every redirect on HTTPS"
  fi

  # -- what will be run ------------------------------------------------------------
  INSTALLED=""
  if [ -f "$RECORD" ]; then
    INSTALLED="$(sed -n 's/^ *"release_version": "\([^"\\]*\)",\{0,1\}$/\1/p' "$RECORD" 2>/dev/null | head -n 1)"
    [ -z "$INSTALLED" ] || [ -z "$(rv_version_problem "$INSTALLED")" ] || INSTALLED=""
    if [ -z "$COMMAND" ]; then
      COMMAND=upgrade
      set -- upgrade
      say "Ployrix Gateway is installed on this server${INSTALLED:+ (release $INSTALLED)}: upgrading."
    fi
  fi
  # What is installed is repaired, shown and removed by its own release:
  # the latest one writes services for its own programs, and those are not
  # the ones on this server.
  case "$COMMAND" in
    repair | uninstall | status)
      if [ -n "$INSTALLED" ] && [ -z "$PIN$FROM" ]; then
        PIN="$INSTALLED"
        BASE="$RELEASES/download/v$PIN"
        say "Release $INSTALLED is installed on this server; its own installer does this."
      fi ;;
  esac
  TTY=0
  if [ "$DRY" = 0 ]; then
    [ "$(id -u)" = 0 ] || die "run this as root: curl -fsSL https://get.ployrix.com/gateway | sudo sh   (or: sudo sh install.sh)"
    case "$COMMAND" in
      check | status) ;; # they change nothing
      *) [ -d /run/systemd/system ] || die "systemd is not running on this machine; the installer manages systemd services. In a container use the image (docs/DOCKER.md)" ;;
    esac
    if [ -z "$COMMAND" ] && [ ! -t 0 ]; then
      # The interactive installer needs the terminal; standard input is the
      # pipe this script came through.
      if (: < /dev/tty) 2>/dev/null; then
        TTY=1
      else
        die "there is no terminal for the interactive installer. Install unattended: write the answers to a file (docs/admin/INSTALLER.md, \"Unattended install\") and run: curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- install --answers answers.json --admin-password-file pw.txt"
      fi
    fi
  fi

  # -- download ----------------------------------------------------------------------
  trap cleanup EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  # Programs are run from the temporary directory, as root: it is made in
  # a directory that root owns (or, without root, this account) and where
  # no other account can replace what was made (not writable by group or
  # others, or with the sticky bit, as /tmp has; without an access control
  # list, acl_shown). The directory is the
  # one the path leads to with every link resolved, and the directories
  # above it are held to the same rule (above_safe).
  i_tmp="${TMPDIR:-/tmp}"
  i_use="Leave TMPDIR unset (then /tmp is used), or name a directory that root owns and nobody else can write, for example after: mkdir -m 700 /root/ployrix-gateway-tmp"
  i_named="$i_tmp"
  i_tmp="$(physical "$i_named")" || die "the temporary directory $i_named (TMPDIR) is not a directory (or cannot be entered). $i_use"
  dir_facts "$i_tmp" || die "the temporary directory $i_tmp (TMPDIR) is not a directory. $i_use"
  case "$df_uid" in
    0 | "$i_uid") ;;
    *) die "the temporary directory $i_tmp (TMPDIR) belongs to another account (uid $df_uid), which could change what is downloaded there before it is run. $i_use" ;;
  esac
  ! acl_shown \
    || die "the temporary directory $i_tmp (TMPDIR) has an access control list (ls -ld shows a + after its permissions), which can let further accounts change what is downloaded there before it is run. $i_use"
  case "$df_mode" in
    ?????????[tT]*) ;;
    ?????w* | ????????w*) die "the temporary directory $i_tmp (TMPDIR) can be written by other accounts and has no sticky bit, so they could change what is downloaded there before it is run. $i_use" ;;
  esac
  above_safe "$i_tmp" "the temporary directory $i_tmp (TMPDIR)" "$i_use" "$i_uid" "$i_uid"
  WORK="$(mktemp -d "$i_tmp/ployrix-gateway-install.XXXXXXXXXX")" || die "no temporary directory"
  chmod 700 "$WORK"
  mkdir "$WORK/release" "$WORK/check"
  i_programs="ployrix-gateway-linux-$ARCH ployrix-gateway-admin-linux-$ARCH ployrix-gateway-installer-linux-$ARCH"
  if [ -n "$LOCAL" ]; then
    say "Release folder: $LOCAL"
  else
    say "Downloading the release from $BASE"
  fi
  for i_f in manifest.json manifest.json.sig SHA256SUMS $i_programs; do
    case "$i_f" in
      manifest.json.sig) i_max=$MAX_SIG ;;
      manifest.json | SHA256SUMS) i_max=$MAX_SMALL ;;
      *) i_max=$MAX_PROGRAM ;;
    esac
    if [ "$SIGNED" = 0 ]; then
      # Without a key the manifest proves nothing; only the programs are needed.
      case "$i_f" in
        manifest.json | manifest.json.sig | SHA256SUMS)
          if [ -n "$LOCAL" ]; then
            if ! { [ -f "$LOCAL/$i_f" ] && [ ! -L "$LOCAL/$i_f" ]; }; then continue; fi
          fi ;;
      esac
    fi
    if [ -n "$LOCAL" ]; then
      take "$LOCAL" "$i_f" "$WORK/release/$i_f" "$i_max"
    else
      fetch "$BASE/$i_f" "$WORK/release/$i_f" "$i_max"
    fi
  done

  # -- verify --------------------------------------------------------------------------
  if [ "$SIGNED" = 1 ]; then
    release_verify "$WORK/release" "$RELEASE_KEY" "" "" "$ARCH" "$WORK/check"
    VERSION="$rv_version"
    [ -z "$PIN" ] || [ "$VERSION" = "$PIN" ] || die "asked for release $PIN, but the source holds release $VERSION; nothing was run"
    # The installed release may repair, show and remove itself however old
    # it is: it runs here already.
    i_itself=0
    case "$COMMAND" in
      repair | uninstall | status) [ "$VERSION" != "$INSTALLED" ] || i_itself=1 ;;
    esac
    if [ "$COMMAND" = repair ] && [ -f "$RECORD" ] && [ "$i_itself" = 0 ]; then
      die "repair is done by the release that is installed (${INSTALLED:-the record does not say which}), and the source holds $VERSION, which writes the services of its own programs. Take the installed release (--version X.Y.Z, or its folder with --from), or change to $VERSION with upgrade; nothing was run"
    fi
    # Not older than the release this script came with: on a server without
    # an installation nothing else says what "old" is, and a source could
    # hand out any release that was ever signed.
    if [ "$DOWNGRADE" = 0 ] && [ "$i_itself" = 0 ] && rv_older "$VERSION" "$RELEASE_VERSION"; then
      if [ -n "$PIN" ]; then
        die "release $VERSION is older than this script, the install.sh of release $RELEASE_VERSION, which installs that release or a newer one. To install $VERSION use that release's own script ($RELEASES/download/v$VERSION/install.sh), or pass --allow-downgrade; nothing was run"
      fi
      die "the source holds release $VERSION, which is older than this script's own release $RELEASE_VERSION: the source is out of date, or an old release is handed out in place of the current one. Nothing was run (pass --allow-downgrade to install $VERSION anyway)"
    fi
    if [ -n "$INSTALLED" ] && [ "$DOWNGRADE" = 0 ] && rv_older "$VERSION" "$INSTALLED"; then
      die "release $VERSION is older than the installed $INSTALLED; downgrades are refused (pass --allow-downgrade to use it anyway)"
    fi
  else
    VERSION="unverified"
    printf '%s\n' \
      "" \
      "  ##############################################################" \
      "  #  WARNING: NOTHING WAS VERIFIED.                            #" \
      "  #  This script carries no release key and --allow-unsigned   #" \
      "  #  was given: the programs are installed as they were found. #" \
      "  #  Never do this with files from the network on a server     #" \
      "  #  that matters.                                             #" \
      "  ##############################################################" \
      "" >&2
  fi
  rm -rf -- "$WORK/check"

  # -- run the verified installer -------------------------------------------------------
  i_name="ployrix-gateway-installer-linux-$ARCH"
  INSTALLER="$WORK/release/$i_name"
  i_whose="release $VERSION"
  i_kept=0
  # Back to an older release: its panel does not open the database of a newer
  # one. The installer that is installed kept the database of before and puts
  # it back; the older release's own may know nothing of that. It checks the
  # folder's signature again.
  if [ "$SIGNED" = 1 ] && [ "$COMMAND" = upgrade ] && [ -n "$INSTALLED" ] && rv_older "$VERSION" "$INSTALLED" \
    && [ -f "$KEPT" ] && [ ! -L "$KEPT" ] && [ -x "$KEPT" ]; then
    roots_alone "$KEPT" "the installed installer $KEPT, which puts the panel's database of before back," \
      "It would run as root: take those rights away first (for example: chmod go-w /usr/local /usr/local/bin; where a server began as an older Debian, the group staff has them), or, if you trust whoever has them, run it yourself with a folder of release $VERSION that you have verified: $KEPT upgrade --bundle <folder> --allow-downgrade"
    i_name="$KEPT"
    INSTALLER="$ra_file"
    i_kept=1
    i_whose="the installed release $INSTALLED"
  fi
  set -- "$@" --bundle "$WORK/release"
  [ "$SIGNED" = 1 ] || set -- "$@" --allow-unsigned
  [ "$DOWNGRADE" = 0 ] || set -- "$@" --allow-downgrade
  if [ "$DRY" = 1 ]; then
    if [ "$SIGNED" = 1 ]; then
      say "Dry run: release $VERSION for $ARCH was fetched and verified; nothing was run or installed."
    else
      say "Dry run: the programs for $ARCH were fetched and NOT verified; nothing was run or installed."
    fi
    printf 'Would run: %s' "$i_name"
    for i_a in "$@"; do printf ' %s' "$i_a"; done
    printf '\n'
    return 0
  fi
  [ "$i_kept" = 1 ] || chmod 700 "$INSTALLER"
  "$INSTALLER" --version >/dev/null 2>&1 || [ "$i_kept" = 1 ] \
    || die "the installer cannot be run from $WORK (is that file system mounted noexec? Set TMPDIR to a directory where programs may run, that root owns and nobody else can write, for example: mkdir -m 700 /root/ployrix-gateway-tmp; sudo env TMPDIR=/root/ployrix-gateway-tmp sh install.sh)"
  say "Running the installer of $i_whose"
  # The download was private (umask 077 above); what the installer creates
  # must be readable by the services' accounts where it says so.
  umask 022
  i_status=0
  if [ "$TTY" = 1 ]; then
    "$INSTALLER" "$@" < /dev/tty || i_status=$?
  else
    "$INSTALLER" "$@" || i_status=$?
  fi
  return "$i_status"
}

ployrix_gateway_install "$@" "--end-of-ployrix-gateway-install-script"
