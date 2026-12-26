#!/bin/sh
# Checks scripts/install.sh (the one-line installer) and that the release
# check has one implementation.
#
#   scripts/test-install.sh         the suite, in two containers: under dash
#                                   (Debian) and under busybox ash (Alpine)
#   scripts/test-install.sh --e2e   a real install on systemd in a container
#                                   (see "End to end" below)
#
# The suite makes release folders with a throwaway Ed25519 key (made in a
# temporary directory, removed at the end) whose "programs" are small shell
# scripts: the installer stand-in writes a line to a file when it runs, so
# "nothing was run" can be checked. install.sh is fed to the shell through a
# pipe, as `curl ... | sh` does. Checked: a dry run from a folder, from a
# file:// URL and over HTTPS (a local server with a throwaway certificate);
# the installer runs only after verification; and each of these is refused
# with nothing run and the temporary directory removed: a changed program, a
# changed manifest, another key, a missing file, a manifest for another
# product, an older release (than the installed one, or than the script's
# own), a release other than the one asked for, a script cut off at any byte
# of its last line and at many places before, a script without a release key
# or without its release's version, http:// and other sources, a folder or a
# temporary directory that another account owns or can write, an unknown
# architecture, another system, a missing openssl or curl (wget alone
# downloads nothing), no systemd, no terminal. A download ends at its size
# limit whatever the server sends; text of unsigned files is not shown raw.
# repair, uninstall and status go to the release that is installed, however
# old it is, and a repair to no other.
# Then: scripts/verify-release.sh holds no rule of its own and passes its
# own tests (scripts/test-verify-release.sh) under the same shell.
#
# Needs Docker and network access for the containers' packages (openssl,
# curl, wget, bash). TEST_INSTALL_DEBIAN_IMAGE and TEST_INSTALL_ALPINE_IMAGE
# name other images (ones that have the tools already need no network).
# Only the containers this script starts (labelled with its run id) are
# touched and removed.
#
# End to end (--e2e): BIN_DIR is a folder with Linux binaries of this
# machine's architecture as scripts/build-release-binaries.sh writes them,
# built with the public half of a THROWAWAY key
# (PLOYRIX_GATEWAY_RELEASE_KEY), and RELEASE_KEY_FILE is that key's private
# PEM file. Never a real release key. scripts/release.sh makes the release
# folder (so bash, python3, cargo and pnpm are needed, as for a release),
# then in a systemd container (IMAGE, default
# ployrix-test/ubuntu-systemd:24.04; openssl is installed into the container
# if the image lacks it) `cat install.sh | sh -s -- --from <folder> install
# --answers <file>` installs the gateway in terminal mode, and the services,
# their health and a second run (upgrade) are checked; before that, a dry
# run, a changed program, and the interactive installer with and without a
# terminal.
set -eu
here="$(cd "$(dirname "$0")/.." && pwd)"
fail() { echo "test-install: FAIL $*" >&2; exit 1; }

# ===========================================================================
# Inside a container: the suite, against the shell "$2".
# ===========================================================================
inside() {
  SH="$1"
  S="$here/scripts"
  N=0
  pass() { N=$((N + 1)); }
  w="$(mktemp -d)"
  server=""
  trap '[ -z "$server" ] || kill "$server" 2>/dev/null || :; rm -rf -- "$w" /etc/ployrix-gateway' EXIT
  mkdir "$w/tmp"
  ran="$w/ran"
  case "$(uname -m)" in
    x86_64 | amd64) M=x86_64 ;;
    aarch64 | arm64) M=aarch64 ;;
    *) fail "this machine's architecture has no release" ;;
  esac
  sha() { sha256sum < "$1" | cut -d' ' -f1; }

  openssl genpkey -algorithm ed25519 -out "$w/key.pem" 2>/dev/null
  openssl genpkey -algorithm ed25519 -out "$w/other.pem" 2>/dev/null
  pub() { openssl pkey -in "$1" -pubout -outform DER | tail -c 32 | openssl base64 -A; }
  key="$(pub "$w/key.pem")"
  other="$(pub "$w/other.pem")"
  # The script under test is the install.sh of a release 1.0.0.
  "$S/stamp-install.sh" --version 1.0.0 "$key" "$w/install.sh" >/dev/null
  "$S/stamp-install.sh" --version 1.0.0 "$other" "$w/install-other-key.sh" >/dev/null

  # A release folder $1 of version $2 (product $3), as scripts/release.sh
  # lays it out: this architecture's three programs, install.sh, the signed
  # manifest and SHA256SUMS.
  mkrelease() {
    mk_d="$1" mk_v="$2" mk_p="${3:-ployrix-gateway}"
    mkdir "$mk_d"
    printf '#!/bin/sh\necho gateway\n' > "$mk_d/ployrix-gateway-linux-$M"
    printf '#!/bin/sh\necho admin\n' > "$mk_d/ployrix-gateway-admin-linux-$M"
    # single quotes on purpose: the text is expanded later, by the script or shell it is written for
    # shellcheck disable=SC2016
    printf '#!/bin/sh\nprintf "%%s\\n" "$*" >> "%s"\n[ "${1:-}" != --version ] || echo "ployrix-gateway-installer 0.0.0"\n' "$ran" \
      > "$mk_d/ployrix-gateway-installer-linux-$M"
    cp "$w/install.sh" "$mk_d/install.sh"
    cat > "$mk_d/manifest.json" <<EOF
{
 "assets": {
  "gateway-admin-linux-$M": {
   "sha256": "$(sha "$mk_d/ployrix-gateway-admin-linux-$M")",
   "url": "https://example.test/gw/ployrix-gateway-admin-linux-$M"
  },
  "gateway-installer-linux-$M": {
   "sha256": "$(sha "$mk_d/ployrix-gateway-installer-linux-$M")",
   "url": "https://example.test/gw/ployrix-gateway-installer-linux-$M"
  },
  "gateway-linux-$M": {
   "sha256": "$(sha "$mk_d/ployrix-gateway-linux-$M")",
   "url": "https://example.test/gw/ployrix-gateway-linux-$M"
  },
  "install-script": {
   "sha256": "$(sha "$mk_d/install.sh")",
   "url": "https://example.test/gw/install.sh"
  }
 },
 "product": "$mk_p",
 "version": "$mk_v"
}
EOF
    resign "$mk_d"
  }
  # Signs the manifest of $1 again and rewrites SHA256SUMS.
  resign() {
    openssl pkeyutl -sign -inkey "$w/key.pem" -rawin -in "$1/manifest.json" | openssl base64 -A > "$1/manifest.json.sig"
    sums "$1"
  }
  sums() {
    rm -f "$1/SHA256SUMS"
    for su_f in "$1"/*; do printf '%s  %s\n' "$(sha "$su_f")" "${su_f##*/}"; done > "$w/sums"
    mv "$w/sums" "$1/SHA256SUMS"
  }

  # run <script> [arguments]: the script through a pipe into the shell, as
  # `curl ... | sh -s -- arguments` does. Leaves st, $w/out and $w/err.
  run() {
    run_s="$1"
    shift
    rm -f "$ran"
    st=0
    # stdin is a pipe on purpose: the script runs as it does under curl | sh
    # shellcheck disable=SC2002,SC2086
    cat "$run_s" | TMPDIR="$w/tmp" $SH -s -- "$@" > "$w/out" 2> "$w/err" || st=$?
  }
  nothing_ran() { [ ! -e "$ran" ] || fail "$1: the installer was run: $(cat "$ran")"; }
  clean() { [ -z "$(ls -A "$w/tmp")" ] || fail "$1: the temporary directory was left behind: $(ls -A "$w/tmp")"; }
  # accepted <what> <words expected in the output> <script> [arguments]
  accepted() {
    ac_what="$1" ac_words="$2"
    shift 2
    run "$@"
    [ "$st" = 0 ] || fail "$ac_what was refused: $(cat "$w/err")"
    grep -qF -- "$ac_words" "$w/out" || fail "$ac_what: no \"$ac_words\" in: $(cat "$w/out")"
    clean "$ac_what"
    pass
  }
  # refused <what> <words the refusal must contain> <script> [arguments]
  refused() {
    re_what="$1" re_why="$2"
    shift 2
    run "$@"
    [ "$st" != 0 ] || fail "$re_what was accepted: $(cat "$w/out")"
    grep -qF -- "$re_why" "$w/err" || fail "$re_what was refused for another reason than \"$re_why\": $(cat "$w/err")"
    nothing_ran "$re_what"
    clean "$re_what"
    pass
  }

  r="$w/rel"
  mkrelease "$r" 1.2.3
  I="$w/install.sh"

  # -- the script itself --------------------------------------------------------
  # shellcheck disable=SC2086
  $SH -n "$S/install.sh" || fail "install.sh does not parse"
  pass
  [ "$(tail -n 1 "$S/install.sh")" = 'ployrix_gateway_install "$@" "--end-of-ployrix-gateway-install-script"' ] \
    || fail "the last line of install.sh is not the one call of the main function"
  pass
  # Before the last line: comments, assignments and function definitions only.
  for f in "$S/install.sh" "$I"; do
    sed '$d' "$f" | awk '
      infn { if ($0 == "}") infn = 0; next }
      /^[a-z_]+[(][)] [{].*[}]$/ { next }
      /^[a-z_]+[(][)] [{]$/ { infn = 1; next }
      /^(#.*)?$/ { next }
      /^set -eu$/ { next }
      /^[A-Z_]+=[^ ;|&`$()]*( +#.*)?$/ { next }
      { print NR ": " $0; bad = 1 }
      END { exit bad }' >&2 || fail "install.sh has a top-level command before its last line (shown above)"
  done
  pass
  accepted "--help" "curl -fsSL https://get.ployrix.com/gateway | sudo sh" "$I" --help
  nothing_ran "--help"

  # -- a good release ---------------------------------------------------------------
  accepted "a dry run from a folder" "release verified: 1.2.3" "$I" --from "$r" --dry-run
  nothing_ran "a dry run"
  grep -qx "Would run: ployrix-gateway-installer-linux-$M --bundle $w/tmp/ployrix-gateway-install\\.[A-Za-z0-9]*/release" "$w/out" \
    || fail "a dry run does not say what it would run: $(cat "$w/out")"
  accepted "a dry run from a file:// URL" "release verified: 1.2.3" "$I" --from "file://$r" --dry-run
  nothing_ran "a dry run from a file:// URL"
  PLOYRIX_GATEWAY_RELEASE_URL="$r"; export PLOYRIX_GATEWAY_RELEASE_URL
  accepted "a dry run with the folder in PLOYRIX_GATEWAY_RELEASE_URL" "release verified: 1.2.3" "$I" --dry-run
  unset PLOYRIX_GATEWAY_RELEASE_URL
  accepted "a dry run of an unattended install" "install --answers /a.json --bundle" "$I" --from "$r" --dry-run install --answers /a.json
  nothing_ran "a dry run of an unattended install"
  accepted "the release asked for with --version" "release verified: 1.2.3" "$I" --from "$r" --version 1.2.3 --dry-run
  accepted "the release asked for as v1.2.3" "release verified: 1.2.3" "$I" --from "$r" --version v1.2.3 --dry-run
  # The stand-in installer is run, after verification, with the folder.
  accepted "check (the installer is run)" "Running the installer of release 1.2.3" "$I" --from "$r" check
  if ! { [ "$(sed -n '1p' "$ran")" = "--version" ] && [ "$(wc -l < "$ran" | tr -d ' ')" = 2 ]; }; then fail "the installer was not run as expected: $(cat "$ran")"; fi
  case "$(sed -n '2p' "$ran")" in "check --bundle $w/tmp/ployrix-gateway-install."*"/release") ;; *) fail "the bundle given to the installer: $(cat "$ran")" ;; esac
  pass
  # The installer's exit status is this script's.
  cp -R "$r" "$w/exit7"
  # single quotes on purpose: the text is expanded later, by the script or shell it is written for
  # shellcheck disable=SC2016
  printf '#!/bin/sh\n[ "${1:-}" != check ] || exit 7\n' > "$w/exit7/ployrix-gateway-installer-linux-$M"
  sed "s/$(sha "$r/ployrix-gateway-installer-linux-$M")/$(sha "$w/exit7/ployrix-gateway-installer-linux-$M")/" "$r/manifest.json" > "$w/exit7/manifest.json"
  resign "$w/exit7"
  run "$I" --from "$w/exit7" check
  [ "$st" = 7 ] || fail "the installer's exit status 7 came back as $st: $(cat "$w/err")"
  clean "a failing installer"
  pass

  # -- refused: the folder ------------------------------------------------------------
  cp -R "$r" "$w/a"; printf 'x' >> "$w/a/ployrix-gateway-linux-$M"
  refused "a changed program" "SHA-256" "$I" --from "$w/a" check
  cp -R "$r" "$w/a2"; printf 'x' >> "$w/a2/ployrix-gateway-installer-linux-$M"
  refused "a changed installer" "SHA-256" "$I" --from "$w/a2" check
  cp -R "$r" "$w/b"; sed 's/1\.2\.3"/1.2.4"/' "$r/manifest.json" > "$w/b/manifest.json"
  refused "a changed manifest" "does not verify" "$I" --from "$w/b" check
  refused "another key" "does not verify" "$w/install-other-key.sh" --from "$r" check
  cp -R "$r" "$w/c"; rm "$w/c/ployrix-gateway-admin-linux-$M"
  refused "a missing program" "has no ployrix-gateway-admin-linux-$M" "$I" --from "$w/c" check
  cp -R "$r" "$w/c2"; rm "$w/c2/manifest.json.sig"
  refused "a missing signature" "has no manifest.json.sig" "$I" --from "$w/c2" check
  cp -R "$r" "$w/c3"; rm "$w/c3/SHA256SUMS"
  refused "a missing SHA256SUMS" "has no SHA256SUMS" "$I" --from "$w/c3" check
  cp -R "$r" "$w/c4"; grep -v "ployrix-gateway-linux-$M" "$r/SHA256SUMS" > "$w/c4/SHA256SUMS"
  refused "a program SHA256SUMS does not list" "SHA256SUMS does not list ployrix-gateway-linux-$M" "$I" --from "$w/c4" check
  cp -R "$r" "$w/c5"; rm "$w/c5/ployrix-gateway-linux-$M"; ln -s /bin/sh "$w/c5/ployrix-gateway-linux-$M"
  refused "a program replaced by a link" "link" "$I" --from "$w/c5" check
  mkrelease "$w/d" 1.2.3 ployrix
  refused "a manifest for another product" "not a ployrix-gateway release" "$I" --from "$w/d" check
  cp -R "$r" "$w/e"; tr -d '\n' < "$r/manifest.json" > "$w/e/manifest.json"; resign "$w/e"
  refused "a signed manifest in another layout" "not written as a release writes it" "$I" --from "$w/e" check
  case "$M" in x86_64) o=aarch64 ;; *) o=x86_64 ;; esac
  cp -R "$r" "$w/f"; sed "s/-linux-$M/-linux-$o/g" "$r/manifest.json" > "$w/f/manifest.json"; resign "$w/f"
  refused "a release without this architecture" "has no programs for $M" "$I" --from "$w/f" check
  refused "another release than --version asks for" "asked for release 9.9.9" "$I" --from "$r" --version 9.9.9 check
  refused "a --version in an odd spelling" "canonical spelling" "$I" --from "$r" --version 1.02.3 check
  refused "a folder that is not there" "is not a folder" "$I" --from "$w/nowhere" check
  cp -R "$r" "$w/g4"; rm "$w/g4/manifest.json.sig"; mkfifo "$w/g4/manifest.json.sig"
  refused "a FIFO in a file's place" "not a regular file" "$I" --from "$w/g4" check
  cp -R "$r" "$w/g5"; head -c 5000 /dev/zero > "$w/g5/manifest.json.sig"
  refused "a signature larger than its limit" "is larger than 4096 bytes" "$I" --from "$w/g5" check

  # -- refused: a folder that another account could change while it is read ----------------
  cp -R "$r" "$w/g1"; chmod o+w "$w/g1"
  refused "a folder every account can write" "can be written by every account" "$I" --from "$w/g1" check
  if [ "$(id -u)" = 0 ]; then
    cp -R "$r" "$w/g2"; chgrp 4242 "$w/g2"; chmod g+w "$w/g2"
    refused "a folder another group can write" "can be written by its group (gid 4242)" "$I" --from "$w/g2" check
    cp -R "$r" "$w/g3"; chown 4242 "$w/g3"
    refused "a folder of another account" "belongs to another account (uid 4242)" "$I" --from "$w/g3" check
    # A group may never write the folder, also not the group whose number
    # is the owner's (root's own group here).
    cp -R "$r" "$w/g6"; chown 0:0 "$w/g6"; chmod g+w "$w/g6"
    refused "a folder the group with its owner's number can write" "can be written by its group (gid 0)" "$I" --from "$w/g6" check
    if ! { grep -qF "chmod g-w $w/g6" "$w/err" && grep -qF "cp -R" "$w/err"; }; then fail "the refusal of a group-writable folder does not say what to do: $(cat "$w/err")"; fi
    # Under sudo, the folder of the account that called it is that
    # account's own.
    from_sudo() {
      fs_uid="$1" fs_gid="$2"
      shift 2
      rm -f "$ran"; st=0
      # stdin is a pipe on purpose: the script runs as it does under curl | sh
      # shellcheck disable=SC2002,SC2086
      cat "$I" | SUDO_UID="$fs_uid" SUDO_GID="$fs_gid" TMPDIR="$w/tmp" $SH -s -- "$@" > "$w/out" 2> "$w/err" || st=$?
    }
    from_sudo 4242 4242 --from "$w/g3" --dry-run
    if ! { [ "$st" = 0 ] && grep -qx "release verified: 1.2.3" "$w/out"; }; then fail "the folder of the account that called sudo: $(cat "$w/err")"; fi
    # Not with a group's write permission, though: neither the group
    # whose number is the owner's nor another, whatever group the caller
    # of sudo is in.
    chmod g+w "$w/g3"
    for fs_dg in 4242 4243; do
      chgrp "$fs_dg" "$w/g3"
      for fs_g in 4242 4243; do
        from_sudo 4242 "$fs_g" --from "$w/g3" --dry-run
        if ! { [ "$st" != 0 ] && grep -qF "can be written by its group (gid $fs_dg)" "$w/err"; }; then
          fail "a folder its group $fs_dg can write was taken under sudo (owner 4242, caller's group $fs_g): $(cat "$w/err")"
        fi
        if ! { grep -qF "chmod g-w $w/g3" "$w/err" && grep -qF "cp -R" "$w/err"; }; then fail "the refusal of a group-writable folder does not say what to do: $(cat "$w/err")"; fi
      done
    done
    chgrp 4242 "$w/g3"
    from_sudo "4242 0" 4242 --from "$w/g3" --dry-run
    if ! { [ "$st" != 0 ] && grep -qF "belongs to another account" "$w/err"; }; then fail "a SUDO_UID that is no number was taken: $(cat "$w/err")"; fi
    nothing_ran "folders under sudo"; clean "folders under sudo"; pass
  else
    echo "test-install: note: folders of other accounts were not tried (the suite does not run as root)"
  fi

  # -- refused: a folder below one that another account could change -------------------------
  # Whoever can write a folder above the release can put another folder in
  # its place, also through a link that leads there.
  mkdir "$w/open"; chmod 777 "$w/open"
  cp -R "$r" "$w/open/rel"
  refused "a folder below one every account can write" "$w/open, which it is in, can be written by other accounts" "$I" --from "$w/open/rel" check
  ln -s "$w/open/rel" "$w/rel-link"
  refused "a link to a folder below one every account can write" "$w/open, which it is in, can be written by other accounts" "$I" --from "$w/rel-link" check
  ln -s "$r" "$w/rel-good-link"
  accepted "a link to a release folder" "release verified: 1.2.3" "$I" --from "$w/rel-good-link" check
  # stdin is a pipe on purpose: the script runs as it does under curl | sh
  # shellcheck disable=SC2002
  (cd "$w" && cat "$I" | CDPATH="$w/open" TMPDIR="$w/tmp" $SH -s -- --from rel check > "$w/out" 2> "$w/err") \
    || fail "a relative folder with CDPATH set: $(cat "$w/err")"
  grep -qF "Release folder: $r" "$w/out" || fail "a relative folder with CDPATH set was looked for elsewhere: $(cat "$w/out")"
  pass
  if [ "$(id -u)" = 0 ]; then
    mkdir "$w/theirs"; cp -R "$r" "$w/theirs/rel"; chown 4242 "$w/theirs"
    refused "a folder below another account's" "$w/theirs, which it is in, belongs to another account (uid 4242)" "$I" --from "$w/theirs/rel" check
    # Under sudo the caller's own folders may be above it.
    from_sudo 4242 4242 --from "$w/theirs/rel" --dry-run
    [ "$st" = 0 ] || fail "a folder below the sudo caller's own: $(cat "$w/err")"
    clean "a folder below the sudo caller's own"; pass
  fi

  # -- refused: a temporary directory that is not root's alone ------------------------------
  # in_tmp <TMPDIR> [arguments]
  in_tmp() {
    it_d="$1"
    shift
    rm -f "$ran"; st=0
    # stdin is a pipe on purpose: the script runs as it does under curl | sh
    # shellcheck disable=SC2002,SC2086
    cat "$I" | TMPDIR="$it_d" $SH -s -- "$@" > "$w/out" 2> "$w/err" || st=$?
  }
  refused_tmp() {
    in_tmp "$3" --from "$r" check
    [ "$st" != 0 ] || fail "$1 was accepted: $(cat "$w/out")"
    grep -qF -- "$2" "$w/err" || fail "$1 was refused for another reason than \"$2\": $(cat "$w/err")"
    grep -qF "Leave TMPDIR unset" "$w/err" || fail "$1: the refusal does not say what to use: $(cat "$w/err")"
    nothing_ran "$1"
    [ ! -d "$3" ] || [ -z "$(ls -A "$3")" ] || fail "$1: something was made in it: $(ls -A "$3")"
    pass
  }
  mkdir "$w/t1"; chmod 777 "$w/t1"
  refused_tmp "a TMPDIR every account can write, without the sticky bit" "has no sticky bit" "$w/t1"
  mkdir "$w/t2"; chmod 770 "$w/t2"
  refused_tmp "a TMPDIR a group can write, without the sticky bit" "has no sticky bit" "$w/t2"
  : > "$w/t4"
  refused_tmp "a TMPDIR that is a file" "is not a directory" "$w/t4"
  refused_tmp "a TMPDIR that is not there" "is not a directory" "$w/t5"
  if [ "$(id -u)" = 0 ]; then
    mkdir "$w/t3"; chown 4242 "$w/t3"
    refused_tmp "a TMPDIR of another account" "belongs to another account (uid 4242)" "$w/t3"
  fi
  mkdir "$w/t6"; chmod 1777 "$w/t6"
  in_tmp "$w/t6" --from "$r" check
  if ! { [ "$st" = 0 ] && [ -z "$(ls -A "$w/t6")" ]; }; then fail "a TMPDIR like /tmp (root's, sticky) was refused: $(cat "$w/err")"; fi
  pass
  # The directories above it count too, and a link is followed to where
  # it leads before anything is judged.
  mkdir "$w/open/t"; chmod 700 "$w/open/t"
  refused_tmp "a TMPDIR below a directory every account can write" "$w/open, which it is in, can be written by other accounts" "$w/open/t"
  ln -s "$w/open/t" "$w/t-link"
  refused_tmp "a TMPDIR that is a link to such a directory" "$w/open, which it is in, can be written by other accounts" "$w/t-link"
  [ -z "$(ls -A "$w/open/t")" ] || fail "something was made where the link leads: $(ls -A "$w/open/t")"
  ln -s "$w/t1" "$w/t1-link"
  refused_tmp "a TMPDIR that is a link to a directory every account can write" "has no sticky bit" "$w/t1-link"
  [ -z "$(ls -A "$w/t1")" ] || fail "something was made where the link leads: $(ls -A "$w/t1")"
  if [ "$(id -u)" = 0 ]; then
    mkdir -p "$w/theirs/t"
    refused_tmp "a TMPDIR below another account's directory" "$w/theirs, which it is in, belongs to another account (uid 4242)" "$w/theirs/t"
  fi
  ln -s "$w/t6" "$w/t6-link"
  in_tmp "$w/t6-link" --from "$r" check
  if ! { [ "$st" = 0 ] && [ -z "$(ls -A "$w/t6")" ]; }; then fail "a link to a TMPDIR like /tmp was refused: $(cat "$w/err")"; fi
  # No TMPDIR at all: /tmp itself (root's, sticky, below /).
  rm -f "$ran"; st=0
  # stdin is a pipe on purpose: the script runs as it does under curl | sh
  # shellcheck disable=SC2002,SC2086
  (unset TMPDIR; cat "$I" | $SH -s -- --from "$r" check > "$w/out" 2> "$w/err") || st=$?
  [ "$st" = 0 ] || fail "the default /tmp was refused: $(cat "$w/err")"
  [ -z "$(find /tmp -maxdepth 1 -name 'ployrix-gateway-install.*')" ] || fail "the default /tmp: the temporary directory was left behind"
  pass

  # -- text nobody signed is not shown as it is ----------------------------------------------
  esc="$(printf '\033')"
  cp -R "$r" "$w/h1"; printf '%s  %s[2Jevil\n' "$(sha "$r/install.sh")" "$esc" >> "$w/h1/SHA256SUMS"
  refused "a line of SHA256SUMS with a control sequence" "SHA256SUMS, line $(wc -l < "$w/h1/SHA256SUMS" | tr -d ' '): not a plain file name" "$I" --from "$w/h1" check
  if grep -q -e "$esc" -e evil "$w/err"; then fail "text of SHA256SUMS was shown as it is"; fi
  cp -R "$r" "$w/h1b"; printf 'evil%s[2J  x\n' "$esc" >> "$w/h1b/SHA256SUMS"
  refused "a line of SHA256SUMS without a hash" "SHA256SUMS, line $(wc -l < "$w/h1b/SHA256SUMS" | tr -d ' '): no SHA-256" "$I" --from "$w/h1b" check
  if grep -q -e "$esc" -e evil "$w/err"; then fail "text of SHA256SUMS was shown as it is"; fi
  cp -R "$r" "$w/h2"; : > "$w/h2/x${esc}[2Jy"
  # shellcheck disable=SC2086
  $SH "$S/verify-release.sh" "$w/h2" --public-key "$key" > "$w/out" 2> "$w/err" || fail "a stray file made verify-release.sh refuse the folder: $(cat "$w/err")"
  grep -qF "x??2Jy is in the folder but not in the release" "$w/err" || fail "a stray file is not named in plain characters: $(cat -v "$w/err")"
  if grep -q "$esc" "$w/err"; then fail "a file name was shown as it is"; fi
  pass

  # -- refused: an older release ----------------------------------------------------------
  mkdir -p /etc/ployrix-gateway
  record() { printf '{\n  "release_version": "%s",\n  "installer_version": "%s"\n}\n' "$1" "$1" > /etc/ployrix-gateway/install.json; }
  record 2.0.0
  refused "a release older than the installed one" "release 1.2.3 is older than the installed 2.0.0" "$I" --from "$r" --dry-run
  grep -qF -- "--allow-downgrade" "$w/err" || fail "the refusal of a downgrade does not name --allow-downgrade"
  accepted "an older release with --allow-downgrade" "Would run: ployrix-gateway-installer-linux-$M upgrade --bundle" "$I" --from "$r" --allow-downgrade --dry-run
  grep -q -- "--allow-downgrade\$" "$w/out" || fail "--allow-downgrade is not given to the installer: $(cat "$w/out")"
  # The installed installer has the panel's database of before; a link or
  # something that is no program in its place is not run.
  kept=/usr/local/bin/ployrix-gateway-installer
  cat > "$kept" <<'PROGRAM'
#!/bin/sh
echo "installed one: $*"
PROGRAM
  accepted "an older release, with something in the installer's place that is no program" "Would run: ployrix-gateway-installer-linux-$M upgrade --bundle" "$I" --from "$r" --allow-downgrade --dry-run
  chmod 755 "$kept"
  accepted "an older release, by the installed installer" "Would run: $kept upgrade --bundle" "$I" --from "$r" --allow-downgrade --dry-run
  # Nobody else may be able to write what runs as root.
  chmod 775 "$kept"
  refused "an installed installer its group can write" "$kept, which puts the panel's database of before back, can be written by other accounts" "$I" --from "$r" --allow-downgrade --dry-run
  chmod 755 "$kept"; chown 1234 "$kept"
  refused "an installed installer of another account" "belongs to another account (uid 1234)" "$I" --from "$r" --allow-downgrade --dry-run
  chown 0 "$kept"; chmod g+w /usr/local/bin
  refused "an installed installer in a directory others can write" "/usr/local/bin, which it is in, can be written by other accounts" "$I" --from "$r" --allow-downgrade --dry-run
  chmod g-w /usr/local/bin
  # Looked at, and run, is what the way with its links leads to.
  mkdir -p /srv/u; mv /usr/local/bin /srv/u/bin; ln -s /srv/u/bin /usr/local/bin; chown 1234 /srv/u
  refused "an installed installer behind a link, in a directory of another account" "/srv/u, which it is in, belongs to another account (uid 1234)" "$I" --from "$r" --allow-downgrade --dry-run
  chown 0 /srv/u; mkdir -p /run/systemd/system
  accepted "an older release, by the installed installer behind a link" "installed one: upgrade --bundle" "$I" --from "$r" --allow-downgrade
  rmdir /run/systemd/system
  case "$(ls -ld /srv/u/bin/ployrix-gateway-installer)" in -rwxr-xr-x*) ;; *) fail "the installed installer's permissions were changed" ;; esac
  rm /usr/local/bin; mv /srv/u/bin /usr/local/bin; rmdir /srv/u
  accepted "an older release, by the installed installer: its command" "Would run: ployrix-gateway-installer-linux-$M status" "$I" --from "$r" --allow-downgrade --dry-run status
  record 1.2.2
  accepted "a newer release, by its own installer" "Would run: ployrix-gateway-installer-linux-$M upgrade --bundle" "$I" --from "$r" --allow-downgrade --dry-run
  record 2.0.0
  mv "$kept" "$w/elsewhere"; ln -s "$w/elsewhere" "$kept"
  accepted "an older release, with a link in the installer's place" "Would run: ployrix-gateway-installer-linux-$M upgrade --bundle" "$I" --from "$r" --allow-downgrade --dry-run
  rm -f "$kept" "$w/elsewhere"
  record 1.2.3
  accepted "the installed release again (upgrade)" "Would run: ployrix-gateway-installer-linux-$M upgrade --bundle" "$I" --from "$r" --dry-run
  grep -qF "is installed on this server (release 1.2.3): upgrading" "$w/out" || fail "a second run does not say that it upgrades"
  record 1.2.3-rc.1
  accepted "a release over its own pre-release" "release verified: 1.2.3" "$I" --from "$r" --dry-run
  record 1.2.4-rc.1
  refused "a release older than an installed pre-release" "older than the installed 1.2.4-rc.1" "$I" --from "$r" --dry-run
  mkrelease "$w/rc2" 1.2.3-rc.2
  mkrelease "$w/rc10" 1.2.3-rc.10
  record 1.2.3-rc.10
  refused "rc.2 over rc.10" "older than the installed 1.2.3-rc.10" "$I" --from "$w/rc2" --dry-run
  record 1.2.3-rc.2
  accepted "rc.10 over rc.2" "release verified: 1.2.3-rc.10" "$I" --from "$w/rc10" --dry-run
  record 1.2.3
  refused "a pre-release over its release" "older than the installed 1.2.3" "$I" --from "$w/rc10" --dry-run
  record 1.2.3-rc.2.1
  refused "rc.2 over rc.2.1" "older than the installed 1.2.3-rc.2.1" "$I" --from "$w/rc2" --dry-run
  record 1.2.3-beta
  accepted "rc over beta" "release verified: 1.2.3-rc.2" "$I" --from "$w/rc2" --dry-run
  record 1.2.3-rc.x
  refused "rc.2 over rc.x (a number is before a word)" "older than the installed 1.2.3-rc.x" "$I" --from "$w/rc2" --dry-run
  rm -rf /etc/ployrix-gateway

  # -- refused: a release older than the script's own (no installation needed) -----------
  mkrelease "$w/old" 0.9.0
  refused "a release older than the script's own, on a new server" "older than this script's own release 1.0.0" "$I" --from "$w/old" --dry-run
  grep -qF -- "--allow-downgrade" "$w/err" || fail "the refusal of an old release does not name --allow-downgrade"
  refused "an older release pinned with --version" "use that release's own script" "$I" --from "$w/old" --version 0.9.0 --dry-run
  if ! { grep -qF "releases/download/v0.9.0/install.sh" "$w/err" && grep -qF -- "--allow-downgrade" "$w/err"; }; then
    fail "the refusal of a pinned old release does not say how to install it: $(cat "$w/err")"
  fi
  refused "an older release, installer and all" "older than this script's own release 1.0.0" "$I" --from "$w/old" check
  accepted "an older release with --allow-downgrade" "release verified: 0.9.0" "$I" --from "$w/old" --allow-downgrade --dry-run
  mkrelease "$w/same" 1.0.0
  accepted "the script's own release" "release verified: 1.0.0" "$I" --from "$w/same" --dry-run
  mkrelease "$w/pre" 1.0.0-rc.1
  refused "a pre-release of the script's own release" "older than this script's own release 1.0.0" "$I" --from "$w/pre" --dry-run
  # A key and no version: not what a release ships.
  sed 's/^RELEASE_VERSION=.*/RELEASE_VERSION="@RELEASE_VERSION@"/' "$I" > "$w/noversion.sh"
  refused "a script with a key and without its release's version" "not the version of its release" "$w/noversion.sh" --from "$r" check

  # -- refused: the script ------------------------------------------------------------------
  refused "the script without a release key" "carries no release key" "$S/install.sh" --from "$r" check
  run "$S/install.sh" --from "$r" --allow-unsigned --dry-run
  [ "$st" = 0 ] || fail "a script without a key refused --allow-unsigned: $(cat "$w/err")"
  grep -qF "NOTHING WAS VERIFIED" "$w/err" || fail "--allow-unsigned gives no loud warning: $(cat "$w/err")"
  grep -q -- "--bundle .* --allow-unsigned\$" "$w/out" || fail "--allow-unsigned is not given to the installer: $(cat "$w/out")"
  if grep -q "release verified" "$w/out"; then fail "an unsigned run claims a verification"; fi
  nothing_ran "an unsigned dry run"; clean "an unsigned dry run"; pass
  refused "--allow-unsigned on a script with a key" "always verifies" "$I" --from "$r" --allow-unsigned check
  refused "--bundle" "--bundle is set by this script" "$I" --from "$r" check --bundle /x
  refused "a command this script does not pass on" "is not done by this script" "$I" --from "$r" update-source --off
  refused "an unknown option" "unknown option --frm" "$I" --frm "$r"

  # Cut off: every byte of the last line, and places before it. Nothing is
  # run, nothing is written, nothing is left behind.
  size="$(wc -c < "$I" | tr -d ' ')"
  last="$(tail -n 1 "$I" | wc -c | tr -d ' ')"
  cuts=""
  c=$((size - last - 3))
  while [ "$c" -lt $((size - 1)) ]; do cuts="$cuts $c"; c=$((c + 1)); done
  c=1
  while [ "$c" -lt $((size - last)) ]; do cuts="$cuts $c"; c=$((c + 613)); done
  k=0
  for c in $cuts; do
    head -c "$c" "$I" > "$w/cut.sh"
    run "$w/cut.sh" --from "$r" check
    nothing_ran "the script cut at byte $c"
    clean "the script cut at byte $c"
    [ ! -s "$w/out" ] || fail "the script cut at byte $c wrote: $(cat "$w/out")"
    if [ "$c" -gt $((size - last)) ] && [ "$st" = 0 ]; then fail "the script cut at byte $c (in its last line) ended with success"; fi
    k=$((k + 1))
  done
  [ "$k" -gt 80 ] || fail "only $k cut-off scripts were tried"
  # The bare call without its marker is the case the marker is for.
  { sed '$d' "$I"; printf 'ployrix_gateway_install "$@"\n'; } > "$w/cut.sh"
  refused "the script without the end of its last line" "incomplete" "$w/cut.sh" --from "$r" check
  { sed '$d' "$I"; printf 'ployrix_gateway_install\n'; } > "$w/cut.sh"
  refused "the script cut after the function's name" "incomplete" "$w/cut.sh" --from "$r" check
  # And whole, without the final line feed, it still runs.
  head -c $((size - 1)) "$I" > "$w/cut.sh"
  accepted "the script without its final line feed" "release verified: 1.2.3" "$w/cut.sh" --from "$r" --dry-run
  echo "test-install: $k cut-off scripts ran nothing"

  # -- refused: the source ---------------------------------------------------------------------
  refused "an http:// source" "is refused" "$I" --from "http://127.0.0.1:9/rel" check
  refused "an ftp:// source" "is refused" "$I" --from "ftp://127.0.0.1/rel" check
  refused "a file: URL without a path" "is refused" "$I" --from "file:rel" check
  # single quotes on purpose: the literal $(id) is the odd character under test
  # shellcheck disable=SC2016
  refused "an https URL with odd characters" "characters other than" "$I" --from 'https://127.0.0.1/rel?x=$(id)' check
  rm -f "$ran"; st=0
  # stdin is a pipe on purpose: the script runs as it does under curl | sh
  # shellcheck disable=SC2002,SC2086
  cat "$I" | PLOYRIX_GATEWAY_RELEASE_URL="http://127.0.0.1:9/rel" TMPDIR="$w/tmp" $SH -s -- check > "$w/out" 2> "$w/err" || st=$?
  if ! { [ "$st" != 0 ] && grep -qF "is refused" "$w/err"; }; then fail "an http:// source in PLOYRIX_GATEWAY_RELEASE_URL: $(cat "$w/err")"; fi
  nothing_ran "an http:// source in the environment"; pass

  # -- refused: this machine -----------------------------------------------------------------------
  # A PATH of links to the system's programs, without the ones named.
  path_without() {
    pw_d="$w/path-$1"
    shift
    rm -rf "$pw_d"; mkdir "$pw_d"
    for pw_dir in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do
      for pw_f in "$pw_dir"/*; do
        [ -x "$pw_f" ] || continue
        pw_b="${pw_f##*/}"
        for pw_x in "$@"; do [ "$pw_b" != "$pw_x" ] || continue 2; done
        [ -e "$pw_d/$pw_b" ] || ln -s "$pw_f" "$pw_d/$pw_b"
      done
    done
    printf '%s\n' "$pw_d"
  }
  # The shell under test by its full path: PATH is replaced below.
  sh_bin="$(command -v "${SH%% *}")"
  case "$SH" in *" "*) sh_abs="$sh_bin ${SH#* }" ;; *) sh_abs="$sh_bin" ;; esac
  # with_path <PATH> <script> [arguments]
  with_path() {
    wp_p="$1" wp_s="$2"
    shift 2
    rm -f "$ran"; st=0
    # shellcheck disable=SC2086
    PATH="$wp_p" TMPDIR="$w/tmp" $sh_abs -s -- "$@" < "$wp_s" > "$w/out" 2> "$w/err" || st=$?
  }
  refused_with_path() {
    rp_what="$1" rp_why="$2"
    shift 2
    with_path "$@"
    [ "$st" != 0 ] || fail "$rp_what was accepted: $(cat "$w/out")"
    grep -qF -- "$rp_why" "$w/err" || fail "$rp_what was refused for another reason than \"$rp_why\": $(cat "$w/err")"
    nothing_ran "$rp_what"; clean "$rp_what"; pass
  }
  # A directory with an access control list (ls shows a + after the
  # permissions): refused, whatever its owner and mode, as the release
  # folder, as the temporary directory and as a directory above either.
  # The ls here says so of the one directory named.
  # ls_with_acl <directory of programs> <directory said to have a list>
  ls_with_acl() {
    cat > "$1/ls" <<LS
#!/bin/sh
case "\$1 \${3:-}" in
  "-ldn $2/.") "$(command -v ls)" "\$@" | sed 's/^\([^ ]*\) /\1+ /' ;;
  *) exec "$(command -v ls)" "\$@" ;;
esac
LS
    chmod 755 "$1/ls"
  }
  # refused_tmp_with_path <what> <reason> <PATH> <TMPDIR>
  refused_tmp_with_path() {
    rm -f "$ran"; st=0
    # shellcheck disable=SC2086
    PATH="$3" TMPDIR="$4" $sh_abs -s -- --from "$r" check < "$I" > "$w/out" 2> "$w/err" || st=$?
    [ "$st" != 0 ] || fail "$1 was accepted: $(cat "$w/out")"
    grep -qF -- "$2" "$w/err" || fail "$1 was refused for another reason than \"$2\": $(cat "$w/err")"
    grep -qF "Leave TMPDIR unset" "$w/err" || fail "$1: the refusal does not say what to use: $(cat "$w/err")"
    nothing_ran "$1"
    [ -z "$(ls -A "$4")" ] || fail "$1: something was made in it: $(ls -A "$4")"
    pass
  }
  p="$(path_without acl-tmp ls)"
  mkdir "$w/t7"; chmod 700 "$w/t7"
  ls_with_acl "$p" "$w/t7"
  refused_tmp_with_path "a TMPDIR with an access control list" "the temporary directory $w/t7 (TMPDIR) has an access control list" "$p" "$w/t7"
  p="$(path_without acl-above ls)"
  mkdir "$w/listed"; cp -R "$r" "$w/listed/rel"; mkdir "$w/listed/t"; chmod 700 "$w/listed/t"
  ls_with_acl "$p" "$w/listed"
  refused_with_path "a folder below one with an access control list" "$w/listed, which it is in, has an access control list" "$p" "$I" --from "$w/listed/rel" check
  grep -qF "setfacl -b $w/listed" "$w/err" || fail "the refusal of an access control list above the folder does not say what to do: $(cat "$w/err")"
  refused_tmp_with_path "a TMPDIR below a directory with an access control list" "$w/listed, which it is in, has an access control list" "$p" "$w/listed/t"
  # The ls here says so of every directory it is asked about.
  p="$(path_without acl ls)"
  ls_real="$(command -v ls)"
  cat > "$p/ls" <<LS
#!/bin/sh
case "\$1" in
  -ldn) "$ls_real" "\$@" | sed 's/^\([^ ]*\) /\1+ /' ;;
  *) exec "$ls_real" "\$@" ;;
esac
LS
  chmod 755 "$p/ls"
  refused_with_path "a folder with an access control list" "has an access control list" "$p" "$I" --from "$r" check
  if ! { grep -qF "setfacl -b" "$w/err" && grep -qF "cp -R" "$w/err"; }; then fail "the refusal of an access control list does not say what to do: $(cat "$w/err")"; fi
  p="$(path_without openssl openssl)"
  refused_with_path "a machine without openssl" "openssl is required" "$p" "$I" --from "$r" check
  p="$(path_without downloader curl wget)"
  refused_with_path "a machine without curl and wget" "curl is required" "$p" "$I" --from "https://127.0.0.1:9/rel" check
  with_path "$p" "$I" --from "$r" --dry-run
  [ "$st" = 0 ] || fail "a local folder needed a downloader: $(cat "$w/err")"
  pass
  p="$(path_without uname uname)"
  # single quotes on purpose: the text is expanded later, by the script or shell it is written for
  # shellcheck disable=SC2016
  printf '#!/bin/sh\ncase "${1:-}" in -m) echo mips64 ;; *) echo Linux ;; esac\n' > "$p/uname"; chmod 755 "$p/uname"
  refused_with_path "an unknown architecture" "no release for the architecture mips64" "$p" "$I" --from "$r" check
  # single quotes on purpose: the text is expanded later, by the script or shell it is written for
  # shellcheck disable=SC2016
  printf '#!/bin/sh\ncase "${1:-}" in -m) echo arm64 ;; *) echo Darwin ;; esac\n' > "$p/uname"
  refused_with_path "another system" "is installed on Linux; this is Darwin" "$p" "$I" --from "$r" check
  # No systemd in this container: everything but `check`, `status` and a dry run stops.
  [ ! -d /run/systemd/system ] || fail "this container runs systemd; the suite expects none"
  refused "an install without systemd" "systemd is not running" "$I" --from "$r" install --answers /a.json
  # With systemd (its directory, for this one check) and no terminal, the
  # interactive installer is not started and the unattended form is shown.
  mkdir -p /run/systemd/system
  run "$I" --from "$r"
  rmdir /run/systemd/system
  if ! { [ "$st" != 0 ] && grep -qF "sudo sh -s -- install --answers answers.json" "$w/err"; }; then
    fail "without a terminal the unattended form is not shown: $(cat "$w/err")"
  fi
  nothing_ran "no terminal"; clean "no terminal"; pass
  # What is installed is repaired, shown and removed by the installer of its
  # own release, fetched and verified like any other: headless mode keeps no
  # installer on the server, and an uninstall removes the one that was kept.
  # The curl here answers for the project's releases: 1.2.3 is the latest.
  p="$(path_without releases curl)"
  cat > "$p/curl" <<STANDIN
#!/bin/sh
for u in "\$@"; do :; done
case "\$u" in
  https://github.com/ployrix/gateway/releases/latest/download/*) exec cat "$r/\${u##*/}" ;;
  https://github.com/ployrix/gateway/releases/download/v1.2.3/*) exec cat "$r/\${u##*/}" ;;
  https://github.com/ployrix/gateway/releases/download/v0.9.0/*) exec cat "$w/old/\${u##*/}" ;;
esac
exit 22
STANDIN
  chmod 755 "$p/curl"
  # handed_on <what> <release that must do it> <arguments the installer gets> [arguments]
  handed_on() {
    ho_what="$1" ho_release="$2" ho_args="$3"
    shift 3
    with_path "$p" "$I" "$@"
    [ "$st" = 0 ] || fail "$ho_what was refused: $(cat "$w/err")"
    grep -qxF "Running the installer of release $ho_release" "$w/out" || fail "$ho_what: not by release $ho_release: $(cat "$w/out")"
    case "$(sed -n '2p' "$ran")" in "$ho_args --bundle $w/tmp/ployrix-gateway-install."*"/release") ;; *) fail "$ho_what: the installer was run as: $(cat "$ran")" ;; esac
    clean "$ho_what"
    pass
  }
  mkdir -p /etc/ployrix-gateway /run/systemd/system
  record 0.9.0
  handed_on "status" 0.9.0 "status" status
  handed_on "repair" 0.9.0 "repair" repair
  handed_on "uninstall" 0.9.0 "uninstall" uninstall
  # An upgrade goes to the latest, as before.
  handed_on "a run without a command" 1.2.3 "upgrade"
  # After a plain uninstall there is no record of a release: the latest
  # reads what was left.
  rm -f /etc/ployrix-gateway/install.json
  handed_on "uninstall --purge after an uninstall" 1.2.3 "uninstall --purge" uninstall --purge
  # Another release may show and remove what is installed when it is newer,
  # and never repairs it: it would write the services of its own programs.
  record 1.2.2
  handed_on "status by a newer release" 1.2.3 "status" --version 1.2.3 status
  handed_on "uninstall by a newer release" 1.2.3 "uninstall" --version 1.2.3 uninstall
  refused_with_path "repair by another release" "repair is done by the release that is installed (1.2.2), and the source holds 1.2.3" "$p" "$I" --from "$r" repair
  record 2.0.0
  refused_with_path "uninstall by an older release" "release 1.2.3 is older than the installed 2.0.0" "$p" "$I" --from "$r" uninstall
  # The release is still verified first.
  record 1.2.3
  refused_with_path "uninstall with a changed program" "SHA-256" "$p" "$I" --from "$w/a" uninstall
  rmdir /run/systemd/system
  # status changes nothing and asks for no systemd; the others do.
  handed_on "status without systemd" 1.2.3 "status" status
  refused_with_path "uninstall without systemd" "systemd is not running" "$p" "$I" uninstall
  rm -rf /etc/ployrix-gateway
  if [ "$(id -u)" = 0 ] && setpriv --reuid 65534 --regid 65534 --clear-groups true 2>/dev/null; then
    rm -f "$ran"; st=0
    chmod -R a+rX "$w"; chmod 1777 "$w/tmp"
    # stdin is a pipe on purpose: the script runs as it does under curl | sh
    # shellcheck disable=SC2002,SC2086
    cat "$I" | TMPDIR="$w/tmp" setpriv --reuid 65534 --regid 65534 --clear-groups $SH -s -- --from "$r" check > "$w/out" 2> "$w/err" || st=$?
    if ! { [ "$st" != 0 ] && grep -qF "run this as root" "$w/err"; }; then fail "an account other than root: $(cat "$w/err")"; fi
    nothing_ran "not root"; pass
    # A dry run needs no root.
    st=0
    # stdin is a pipe on purpose: the script runs as it does under curl | sh
    # shellcheck disable=SC2002,SC2086
    cat "$I" | TMPDIR="$w/tmp" setpriv --reuid 65534 --regid 65534 --clear-groups $SH -s -- --from "$r" --dry-run > "$w/out" 2> "$w/err" || st=$?
    if ! { [ "$st" = 0 ] && grep -qx "release verified: 1.2.3" "$w/out"; }; then fail "a dry run as an account other than root: $(cat "$w/err")"; fi
    clean "a dry run as another account"; pass
    chmod 700 "$w/tmp"
  else
    echo "test-install: note: the refusal of an account other than root was not tried (no setpriv that changes the user)"
  fi

  # -- over HTTPS (a local server with a throwaway certificate) -------------------------------
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost -keyout "$w/tls.key" -out "$w/tls.crt" 2>/dev/null || fail "openssl req"
  mkdir "$w/www"
  cp -R "$r" "$w/www/rel"
  cp -R "$w/a" "$w/www/changed"
  cp -R "$r" "$w/www/big"; head -c 20000 /dev/zero | tr '\0' 'A' > "$w/www/big/manifest.json.sig"
  (cd "$w/www" && exec openssl s_server -accept 127.0.0.1:8443 -cert "$w/tls.crt" -key "$w/tls.key" -WWW -quiet) > "$w/server.log" 2>&1 &
  server=$!
  i=0
  while ! curl -fsS --cacert "$w/tls.crt" -o /dev/null https://localhost:8443/rel/SHA256SUMS 2>/dev/null; do
    i=$((i + 1)); [ "$i" -lt 50 ] || fail "the local HTTPS server did not start: $(cat "$w/server.log")"
    sleep 0.2
  done
  https() {
    ht_s="$1"
    shift
    rm -f "$ran"; st=0
    # stdin is a pipe on purpose: the script runs as it does under curl | sh
    # shellcheck disable=SC2002,SC2086
    cat "$ht_s" | CURL_CA_BUNDLE="$w/tls.crt" TMPDIR="$w/tmp" $SH -s -- "$@" > "$w/out" 2> "$w/err" || st=$?
  }
  https "$I" --from https://localhost:8443/rel --dry-run
  if ! { [ "$st" = 0 ] && grep -qx "release verified: 1.2.3" "$w/out"; }; then fail "a dry run over HTTPS (curl): $(cat "$w/err")"; fi
  grep -qF "Downloading the release from https://localhost:8443/rel" "$w/out" || fail "the download is not announced"
  nothing_ran "a dry run over HTTPS"; clean "a dry run over HTTPS"; pass
  https "$I" --from https://localhost:8443/rel/ check
  if ! { [ "$st" = 0 ] && [ "$(sed -n '2p' "$ran" | cut -d' ' -f1-2)" = "check --bundle" ]; }; then fail "check over HTTPS: $(cat "$w/err")"; fi
  clean "check over HTTPS"; pass
  https "$I" --from https://localhost:8443/changed check
  if ! { [ "$st" != 0 ] && grep -qF "SHA-256" "$w/err"; }; then fail "a changed program over HTTPS: $(cat "$w/err")"; fi
  nothing_ran "a changed program over HTTPS"; clean "a changed program over HTTPS"; pass
  https "$I" --from https://localhost:8443/big check
  if ! { [ "$st" != 0 ] && grep -qE "could not download|is larger than" "$w/err"; }; then fail "a signature of 20 kB over HTTPS: $(cat "$w/err")"; fi
  nothing_ran "an oversized file"; clean "an oversized file"; pass
  https "$I" --from https://localhost:8443/nothing-here check
  [ "$st" != 0 ] || fail "a source without a release was accepted"
  nothing_ran "a source without a release"; clean "a source without a release"; pass
  # A certificate nobody vouches for: no download.
  run "$I" --from https://localhost:8443/rel check
  if ! { [ "$st" != 0 ] && grep -qF "could not download" "$w/err"; }; then fail "an untrusted certificate: $(cat "$w/err")"; fi
  nothing_ran "an untrusted certificate"; clean "an untrusted certificate"; pass
  # curl is the one downloader (it keeps every redirect on HTTPS): where
  # only wget is installed, nothing is downloaded.
  p="$(path_without curl curl)"
  if [ -e "$p/wget" ]; then
    refused_with_path "a machine with wget and without curl" "curl is required" "$p" "$I" --from https://localhost:8443/rel check
  else
    echo "test-install: note: no wget here; a machine with wget alone was not tried"
  fi
  # A download ends at its limit whatever is sent and whatever the shell
  # can limit: a stand-in curl that heeds no limit and sends 8 MiB for
  # every file (it notes when it could send all of it), under a shell
  # whose ulimit fails.
  cat > "$p/curl" <<'STANDIN'
#!/bin/sh
out=""
while [ $# -gt 0 ]; do
  case "$1" in -o) out="$2"; shift ;; esac
  shift
done
if [ -n "$out" ]; then head -c 8388608 /dev/zero > "$out"; else head -c 8388608 /dev/zero; fi && echo sent >> "$CURL_SENT_ALL"
STANDIN
  chmod 755 "$p/curl"
  { printf 'ulimit() { return 1; }\n'; cat "$I"; } > "$w/no-ulimit.sh"
  rm -f "$ran" "$w/sent-all"; st=0
  # shellcheck disable=SC2086
  PATH="$p" CURL_SENT_ALL="$w/sent-all" TMPDIR="$w/tmp" $sh_abs -s -- --from https://localhost:8443/rel check < "$w/no-ulimit.sh" > "$w/out" 2> "$w/err" || st=$?
  if ! { [ "$st" != 0 ] && grep -qF "is larger than 262144 bytes" "$w/err"; }; then fail "a download without an end: $(cat "$w/err")"; fi
  [ ! -e "$w/sent-all" ] || fail "a download without an end was taken whole (8 MiB for a file of at most 256 KiB)"
  nothing_ran "a download without an end"; clean "a download without an end"; pass
  kill "$server" 2>/dev/null || :
  server=""

  # -- one implementation of the release check ------------------------------------------------------
  # verify-release.sh reads install.sh and calls release_verify; it has no
  # rule of its own (no program that parses, hashes or verifies).
  # single quotes on purpose: the $ names are the literal text looked for
  # shellcheck disable=SC2016
  grep -qxF '. "$vr_here/install.sh"' "$S/verify-release.sh" || fail "verify-release.sh does not read install.sh"
  # single quotes on purpose: the $ names are the literal text looked for
  # shellcheck disable=SC2016
  grep -qx 'release_verify "$vr_dir" "$vr_key" "$vr_min" "$vr_max_age" "" "$vr_work"' "$S/verify-release.sh" \
    || fail "verify-release.sh does not call release_verify"
  if grep -v '^ *#' "$S/verify-release.sh" | grep -nE 'openssl|grep|sha256|shasum|cmp|cut|awk|manifest|SHA256SUMS|\[\[|=~' >&2; then
    fail "verify-release.sh has a rule of its own (shown above); the rules belong in install.sh's release_verify"
  fi
  [ "$(grep -c '^release_verify() {$' "$S/install.sh")" = 1 ] || fail "install.sh does not define release_verify once"
  for f in "$S"/*.sh; do
    case "${f##*/}" in install.sh | test-install.sh | test-verify-release.sh) continue ;; esac
    if grep -nE 'pkeyutl +-verify|"sha256": "' "$f" >&2; then fail "${f##*/} verifies or parses a manifest itself (shown above)"; fi
  done
  pass
  # The script of a release is scripts/install.sh with the key in one line.
  "$S/stamp-install.sh" --check --version 1.0.0 "$key" "$I" >/dev/null || fail "stamp-install.sh --check refuses its own output"
  [ "$(diff "$S/install.sh" "$I" | grep -cE '^([<>] |[-+][^-+])')" = 4 ] || fail "the stamped script differs from scripts/install.sh in more than the key line and the version line"
  grep -qxF 'RELEASE_VERSION="1.0.0"' "$I" || fail "the stamped script does not name its release"
  if "$S/stamp-install.sh" --check "$key" "$S/install.sh" >/dev/null 2>"$w/err"; then fail "the script with the placeholder passed --check"; fi
  grep -qF "placeholder" "$w/err" || fail "the placeholder is not named: $(cat "$w/err")"
  if "$S/stamp-install.sh" --check --version 1.0.0 "$other" "$I" >/dev/null 2>&1; then fail "a script with another key passed --check"; fi
  { cat "$I"; echo "id"; } > "$w/more.sh"
  if "$S/stamp-install.sh" --check --version 1.0.0 "$key" "$w/more.sh" >/dev/null 2>&1; then fail "a script with an added line passed --check"; fi
  # The version: another release's script, and one that names none.
  if "$S/stamp-install.sh" --check --version 1.0.1 "$key" "$I" >/dev/null 2>"$w/err"; then fail "a script of another release passed --check"; fi
  grep -qF "not stamped with release 1.0.1" "$w/err" || fail "the other release is not named: $(cat "$w/err")"
  if "$S/stamp-install.sh" --check --version 1.0.0 "$key" "$w/noversion.sh" >/dev/null 2>"$w/err"; then fail "a script without its release's version passed --check"; fi
  grep -qF "placeholder of its version" "$w/err" || fail "the missing version is not named: $(cat "$w/err")"
  if "$S/stamp-install.sh" --version 1.02.0 "$key" "$w/x.sh" >/dev/null 2>&1; then fail "stamp-install.sh took a version in an odd spelling"; fi
  # Without --version: the workspace's, which is what a release is made of
  # (and what --check then asks for).
  ws="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' "$here/Cargo.toml" | head -n 1)"
  "$S/stamp-install.sh" "$key" "$w/ws.sh" >/dev/null || fail "stamp-install.sh without --version"
  grep -qxF "RELEASE_VERSION=\"$ws\"" "$w/ws.sh" || fail "stamp-install.sh does not write the workspace version $ws"
  "$S/stamp-install.sh" --check "$key" "$w/ws.sh" >/dev/null || fail "--check refuses the script of the workspace's release"
  if "$S/stamp-install.sh" --check "$key" "$I" >/dev/null 2>&1 && [ "$ws" != 1.0.0 ]; then fail "--check took a script of a release other than the workspace's"; fi
  if "$S/stamp-install.sh" "not-a-key" "$w/x.sh" >/dev/null 2>&1; then fail "stamp-install.sh took a key that is none"; fi
  [ ! -e "$w/x.sh" ] || fail "stamp-install.sh wrote a file for a key that is none"
  pass
  # single quotes on purpose: the $ names are the literal text looked for
  # shellcheck disable=SC2016
  grep -q 'stamp-install.sh" "\$PUB" "\$OUT/install.sh"' "$S/release.sh" || fail "release.sh does not put the stamped install.sh into the release"
  # single quotes on purpose: the $ names are the literal text looked for
  # shellcheck disable=SC2016
  grep -q 'stamp-install.sh" --check "\$PUB" "\$OUT/install.sh"' "$S/release.sh" || fail "release.sh does not check install.sh before it signs"
  grep -q '"install-script"' "$S/release.sh" || fail "release.sh does not list install.sh in the manifest"
  # single quotes on purpose: the $ names are the literal text looked for
  # shellcheck disable=SC2016
  grep -qF 'grep -cxF -- "RELEASE_VERSION=\"$VERSION\"" "$OUT/install.sh"' "$S/release.sh" \
    || fail "release.sh does not check that install.sh names the release before it signs"
  # Every file of a release is in the signed manifest.
  for a in '"systemd-unit", "ployrix-gateway.service"' '"buildinfo", "BUILDINFO"' 'f"sbom-{part}-linux-{m}", f"ployrix-{part}-linux-{m}.cdx.json"'; do
    grep -qF "asset($a)" "$S/release.sh" || fail "release.sh does not list $a in the manifest"
  done
  pass
  # A file that only SHA256SUMS lists is named: the signature says nothing
  # about it.
  cp -R "$r" "$w/h3"; echo notes > "$w/h3/NOTES"; sums "$w/h3"
  # shellcheck disable=SC2086
  $SH "$S/verify-release.sh" "$w/h3" --public-key "$key" > "$w/out" 2> "$w/err" || fail "verify-release.sh refuses a folder with a file only SHA256SUMS lists: $(cat "$w/err")"
  grep -qF "NOTES is listed in SHA256SUMS only, not in the signed manifest" "$w/err" || fail "a file only SHA256SUMS lists is not named: $(cat "$w/err")"
  pass
  # The whole folder, as a person checks it, by the same function.
  # shellcheck disable=SC2086
  $SH "$S/verify-release.sh" "$r" --public-key "$key" > "$w/out" 2> "$w/err" || fail "verify-release.sh refuses the release folder: $(cat "$w/err")"
  if ! { grep -qx "install.sh: ok" "$w/out" && grep -qx "release verified: 1.2.3" "$w/out"; }; then fail "verify-release.sh: $(cat "$w/out")"; fi
  [ ! -s "$w/err" ] || fail "verify-release.sh warns about a good folder: $(cat "$w/err")"
  pass
  # shellcheck disable=SC2086
  if $SH "$S/verify-release.sh" "$w/a" --public-key "$key" >/dev/null 2>&1; then fail "verify-release.sh accepts a changed program"; fi
  pass
  echo "test-install: all $N checks passed under $SH"
  # Its own tests (written in bash), with the script run by the shell under test.
  if command -v bash >/dev/null 2>&1; then
    VERIFY_SH="$SH" bash "$S/test-verify-release.sh" | sed "s/\$/ (verify-release.sh under $SH)/"
  else
    fail "bash is needed for scripts/test-verify-release.sh"
  fi
}

# ===========================================================================
# End to end: a real install on systemd in a container.
# ===========================================================================
e2e() {
  BIN_DIR="${BIN_DIR:?set BIN_DIR to the directory with the Linux binaries (built with the throwaway key)}"
  RELEASE_KEY_FILE="${RELEASE_KEY_FILE:?set RELEASE_KEY_FILE to the private half of the throwaway key the binaries were built with}"
  IMAGE="${IMAGE:-ployrix-test/ubuntu-systemd:24.04}"
  RUN="test-install-e2e-$$"
  C="" rel=""
  PASS=0
  # called only by the EXIT trap below
  # shellcheck disable=SC2317,SC2329
  cleanup_e2e() {
    [ -z "$C" ] || docker rm -f "$C" >/dev/null 2>&1 || :
    [ -z "$rel" ] || rm -rf -- "$rel"
  }
  trap cleanup_e2e EXIT
  ok() { PASS=$((PASS + 1)); echo "ok   $*"; }
  bad() {
    echo "FAIL $*" >&2
    docker exec "$C" journalctl -n 40 --no-pager -u ployrix-gateway -u ployrix-gateway-admin >&2 || :
    exit 1
  }
  in_c() { docker exec "$C" "$@"; }
  # install.sh through a pipe into sh, as `curl ... | sudo sh -s -- ...`.
  piped() { docker exec "$C" sh -c 'script="$1"; shift; cat "$script" | sh -s -- "$@"' sh "$@" 2>&1; }

  version="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' "$here/Cargo.toml" | head -n 1)"
  rel="$(mktemp -d)"
  C="$(docker run -d --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
    --tmpfs /run --tmpfs /run/lock --label "dev.ployrix.test=$RUN" "$IMAGE")"
  i=0 state=""
  while [ "$i" -lt 60 ]; do
    state="$(in_c systemctl is-system-running 2>/dev/null || :)"
    case "$state" in running | degraded) break ;; esac
    sleep 1; i=$((i + 1))
  done
  echo "container $C ($state)"
  case "$(in_c uname -m)" in
    x86_64) arch=amd64 m=x86_64 ;;
    aarch64) arch=arm64 m=aarch64 ;;
    *) bad "the container's architecture" ;;
  esac
  if ! in_c sh -c 'command -v openssl >/dev/null'; then
    echo "note: the image has no openssl; installing it into the test container"
    in_c sh -c 'apt-get update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends openssl >/dev/null' \
      || bad "openssl could not be installed into the container"
  fi

  # The release folder, by the release tooling itself.
  pubkey="$(openssl pkey -in "$RELEASE_KEY_FILE" -pubout -outform DER | tail -c 32 | openssl base64 -A)"
  "$here/scripts/release.sh" --version "$version" --base-url "https://releases.e2e.test/gateway" \
    --key "$RELEASE_KEY_FILE" --expect-public-key "$pubkey" --out "$rel/release" --arch "$arch" --bin-dir "$BIN_DIR" --allow-dirty \
    > "$rel/release.log" 2>&1 || { cat "$rel/release.log" >&2; bad "scripts/release.sh"; }
  grep -qxF "RELEASE_KEY=\"$pubkey\"" "$rel/release/install.sh" || bad "the release's install.sh does not carry the key"
  grep -q '"install-script": {' "$rel/release/manifest.json" || bad "the manifest does not list install.sh"
  grep -q '  install.sh$' "$rel/release/SHA256SUMS" || bad "SHA256SUMS does not list install.sh"
  # ls only counts the release files for the message
  # shellcheck disable=SC2012
  ok "scripts/release.sh: install.sh with the key is in the folder, the signed manifest and SHA256SUMS ($(ls "$rel/release" | wc -l | tr -d ' ') files, release $version)"

  docker cp "$rel/release" "$C:/opt/release" >/dev/null
  # docker cp keeps the host account's uid; a release folder is taken from root's.
  in_c chown -R root:root /opt/release
  in_c chmod -R a+rX /opt/release
  in_c sh -c 'printf "%s\n" "{\"mode\": \"terminal\", \"hostname\": \"e2e-gw\"}" > /root/answers.json'
  # An emulated architecture (E2E_EMULATED=1, e.g. amd64 on an arm64 host):
  # the emulator's translator needs writable-and-executable memory, which the
  # units' MemoryDenyWriteExecute=yes forbids. Only for such a run, drop-ins
  # made beforehand lift that one setting; nothing else is relaxed.
  if [ "${E2E_EMULATED:-0}" = 1 ]; then
    for u in ployrix-gateway ployrix-gateway-admin ployrix-gateway-host; do
      # single quotes on purpose: the text is expanded later, by the script or shell it is written for
      # shellcheck disable=SC2016
      in_c sh -c 'mkdir -p "/etc/systemd/system/$1.service.d" && printf "[Service]\nMemoryDenyWriteExecute=no\n" > "/etc/systemd/system/$1.service.d/emulated.conf"' sh "$u"
    done
    echo "note: emulated run, MemoryDenyWriteExecute lifted by drop-ins"
  fi
  nothing_installed() {
    # single quotes on purpose: the text is expanded later, by the script or shell it is written for
    # shellcheck disable=SC2016
    in_c sh -c '[ ! -e /etc/ployrix-gateway ] && [ ! -e /usr/local/bin/ployrix-gateway ] && ! id ployrix-gateway 2>/dev/null && [ -z "$(ls -d /tmp/ployrix-gateway-install.* 2>/dev/null)" ]'
  }

  out="$(piped /opt/release/install.sh --from /opt/release --dry-run)" || bad "dry run: $out"
  printf '%s\n' "$out" | grep -qx "release verified: $version" || bad "dry run: $out"
  nothing_installed || bad "a dry run left something behind"
  ok "dry run: release $version verified, nothing installed"

  in_c sh -c "cp -R /opt/release /opt/changed && printf x >> /opt/changed/ployrix-gateway-linux-$m"
  if out="$(piped /opt/release/install.sh --from /opt/changed install --answers /root/answers.json)"; then bad "a changed program was installed: $out"; fi
  printf '%s\n' "$out" | grep -q "SHA-256" || bad "a changed program: $out"
  nothing_installed || bad "a refused install left something behind"
  ok "a changed program is refused before the installer runs; nothing installed"

  if out="$(piped /opt/release/install.sh --from /opt/release)"; then bad "the interactive installer started without a terminal: $out"; fi
  printf '%s\n' "$out" | grep -q "install --answers answers.json" || bad "no terminal: $out"
  nothing_installed || bad "a refused interactive install left something behind"
  ok "without a terminal the interactive installer is not started; the unattended form is shown"

  # With a terminal (a pseudo-terminal from `script`) and the script on
  # standard input, the interactive installer gets the terminal: it draws
  # its first step and quits on q.
  out="$( (sleep 5; printf q) | docker exec -i -e TERM=xterm-256color "$C" script -qfec \
    "stty cols 120 rows 40; cat /opt/release/install.sh | sh -s -- --from /opt/release" /dev/null 2>&1 | tr -d '\033')" || :
  printf '%s\n' "$out" | grep -q "System requirements" \
    || bad "the interactive installer did not draw its first step: $(printf '%s' "$out" | head -c 600 | cat -v)"
  nothing_installed || bad "quitting the interactive installer left something behind"
  ok "with a terminal the interactive installer starts on it (script piped into sh), quits on q, installs nothing"

  out="$(piped /opt/release/install.sh --from /opt/release install --answers /root/answers.json)" || bad "install: $out"
  printf '%s\n' "$out" | grep -q "^Installed" || bad "install output: $out"
  ok "cat install.sh | sh -s -- --from <folder> install --answers <file>: installed"
  for u in ployrix-gateway ployrix-gateway-admin; do
    [ "$(in_c systemctl is-active "$u")" = active ] || bad "$u is not active"
  done
  ok "ployrix-gateway and ployrix-gateway-admin are active"
  in_c /usr/local/bin/ployrix-gateway --healthcheck --admin-socket /run/ployrix-gateway/admin.sock || bad "the gateway's health check"
  out="$(in_c /usr/local/bin/ployrix-gateway status 2>&1)" || bad "ployrix-gateway status: $out"
  first="$(in_c bash -c 'exec 3<>/dev/tcp/127.0.0.1/80; printf "GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n" >&3; head -n 1 <&3')" || bad "nothing answers on :80"
  case "$first" in HTTP/*) ;; *) bad "port 80 answered: $first" ;; esac
  ok "health: the gateway's /healthz on its socket, the management API (ployrix-gateway status), HTTP on :80 ($(printf '%s' "$first" | tr -d '\r'))"
  in_c /usr/local/bin/ployrix-gateway-installer status | grep -q "^Release $version installed" || bad "the record: $(in_c /usr/local/bin/ployrix-gateway-installer status)"
  [ "$(in_c /usr/local/bin/ployrix-gateway-installer release-key)" = "$pubkey" ] || bad "the installed installer's key"
  # single quotes on purpose: the text is expanded later, by the script or shell it is written for
  # shellcheck disable=SC2016
  in_c sh -c '[ -z "$(ls -d /tmp/ployrix-gateway-install.* 2>/dev/null)" ]' || bad "the temporary directory was left behind"
  ok "the record names release $version; the temporary directory is gone"

  out="$(piped /opt/release/install.sh --from /opt/release)" || bad "second run: $out"
  if ! { printf '%s\n' "$out" | grep -q "upgrading" && printf '%s\n' "$out" | grep -q "^Upgraded"; }; then bad "second run: $out"; fi
  for u in ployrix-gateway ployrix-gateway-admin; do
    [ "$(in_c systemctl is-active "$u")" = active ] || bad "$u is not active after the upgrade"
  done
  in_c /usr/local/bin/ployrix-gateway --healthcheck --admin-socket /run/ployrix-gateway/admin.sock || bad "health after the upgrade"
  ok "a second run upgrades (same release); services active and healthy"
  echo "test-install: end to end, all $PASS checks passed (linux/$arch)"
}

case "${1:-}" in
  --inside) inside "${2:?--inside needs the shell to test}"; exit 0 ;;
  --e2e) e2e; exit 0 ;;
  "") ;;
  *) fail "usage: $0 [--e2e]" ;;
esac

# ===========================================================================
# On the host: the suite in two containers.
# ===========================================================================
command -v docker >/dev/null 2>&1 || fail "docker is required (the suite runs under dash and busybox ash in containers)"
RUN="test-install-$$"
stop() {
  ids="$(docker ps -aq --filter "label=dev.ployrix.test=$RUN")"
  # shellcheck disable=SC2086
  [ -z "$ids" ] || docker rm -f $ids >/dev/null 2>&1 || :
}
trap stop EXIT
if command -v shellcheck >/dev/null 2>&1; then
  shellcheck -s sh "$here/scripts/install.sh" "$here/scripts/verify-release.sh" "$here/scripts/stamp-install.sh" "$here/scripts/test-install.sh" \
    || fail "shellcheck"
  echo "test-install: shellcheck passed"
else
  # No shellcheck binary (a local run): the official image, pinned by digest,
  # with the same arguments from the same folder as above.
  sc_image="koalaman/shellcheck@sha256:c9a9cafadb136460fb5a362f6d111427486be1762adb3493d80a56a53c1cc00f"
  docker run --rm --label "dev.ployrix.test=$RUN" -v "$here":/src:ro -w /src "$sc_image" \
    -s sh scripts/install.sh scripts/verify-release.sh scripts/stamp-install.sh scripts/test-install.sh \
    || fail "shellcheck ($sc_image)"
  echo "test-install: shellcheck passed ($sc_image)"
fi
# The tools the suite needs, from the image's own package source when the
# image does not have them.
# single quotes on purpose: the text is expanded later, by the script or shell it is written for
# shellcheck disable=SC2016
prepare='
  set -eu
  need=""
  for t in openssl curl bash; do command -v "$t" >/dev/null 2>&1 || need="$need $t"; done
  if [ -n "$need" ]; then
    if command -v apk >/dev/null 2>&1; then apk add --no-cache -q openssl curl bash >/dev/null
    elif command -v apt-get >/dev/null 2>&1; then
      apt-get update -q >/dev/null
      DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends openssl curl wget ca-certificates util-linux >/dev/null 2>&1
    else echo "this image has no$need and no known package tool" >&2; exit 1
    fi
  fi
  exec sh /src/scripts/test-install.sh --inside "$1"
'
for target in "${TEST_INSTALL_DEBIAN_IMAGE:-debian:12}|dash" "${TEST_INSTALL_ALPINE_IMAGE:-alpine:3.23}|busybox sh"; do
  image="${target%%|*}" shell="${target#*|}"
  echo "test-install: $shell in $image"
  docker run --rm --label "dev.ployrix.test=$RUN" -v "$here":/src:ro "$image" sh -c "$prepare" sh "$shell" \
    || fail "the suite under $shell ($image)"
done
echo "test-install: passed under dash and busybox ash"
