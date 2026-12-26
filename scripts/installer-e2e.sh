#!/usr/bin/env bash
# The installer on a real systemd: what it refuses to install (a folder it
# cannot verify, a changed program, an older release), install (panel mode,
# unattended), the services' health, the first configuration applied through
# the gateway's admin API, the log of requests beside the journal, a refused
# second install, upgrade, repair, an upgrade that fails and is undone,
# updates and route sources through the host-request service (signed release
# staged by the panel's account), the confinement of that root service (its
# sandbox as systemd reports it, a request refused when the held directory
# cannot be named through /proc), going back to the release before and forward
# again, repair over a data directory with planted links, a failed install that
# rolls back, and uninstall --purge.
#
# Release folders are signed here with a throwaway Ed25519 key made in a
# temporary directory. Two kinds of binaries are accepted:
# - built without a release key (scripts/build-release-binaries.sh
#   --unsigned-dev, or a plain cargo build): the installer cannot verify, so
#   the run checks that it refuses and then installs with --allow-unsigned;
# - built with the public half of a throwaway key
#   (PLOYRIX_GATEWAY_RELEASE_KEY): set RELEASE_KEY_FILE to that key's
#   private PEM file, and the run checks real signature verification.
#   Never a real release key: this script signs test folders with it.
#
# EMULATED=1 when the image's architecture is emulated (see below).
# Needs Docker with a systemd image (default ployrix-test/ubuntu-systemd:24.04,
# /sbin/init as its command) and Linux binaries of ployrix-gateway,
# ployrix-gateway-admin and ployrix-gateway-installer in $BIN_DIR.
# Only the container this script starts (labelled with its run id) is
# touched and removed.
set -euo pipefail

BIN_DIR="${BIN_DIR:?set BIN_DIR to the directory with the Linux binaries}"
IMAGE="${IMAGE:-ployrix-test/ubuntu-systemd:24.04}"
RUN="installer-e2e-$$-$RANDOM"
C=""
PASS=0

rel_dir="" bundle=""
cleanup() {
  [[ -n "$C" ]] && docker rm -f "$C" >/dev/null 2>&1 || true
  # The throwaway key and the folders signed with it.
  rm -rf ${rel_dir:+"$rel_dir"} ${bundle:+"$bundle"}
}
trap cleanup EXIT

ok() { PASS=$((PASS + 1)); echo "ok   $*"; }
fail() { echo "FAIL $*" >&2; docker exec "$C" journalctl -n 60 --no-pager -u ployrix-gateway -u ployrix-gateway-admin -u ployrix-gateway-host -u ployrix-gateway-host.path >&2 || true; exit 1; }
in_c() { docker exec "$C" "$@"; }

# One HTTP request from inside the container (bash /dev/tcp; no curl needed).
http() {
  in_c bash -c 'exec 3<>/dev/tcp/127.0.0.1/$1; h=""; [ -n "$3" ] && h="$3"$'"'"'\r\n'"'"'; printf "GET %s HTTP/1.0\r\nHost: 127.0.0.1\r\n%s\r\n" "$2" "$h" >&3; cat <&3' _ "$1" "$2" "${3:-}"
}

C=$(docker run -d --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  --tmpfs /run --tmpfs /run/lock --label "dev.ployrix.test=$RUN" "$IMAGE")
for _ in $(seq 1 60); do
  state=$(in_c systemctl is-system-running 2>/dev/null || true)
  [[ "$state" == running || "$state" == degraded ]] && break
  sleep 1
done
echo "container $C ($state)"

# Under qemu user emulation (EMULATED=1, e.g. amd64 on an arm64 host),
# MemoryDenyWriteExecute stops qemu's JIT and kills every process, even
# /bin/true. Only then, and only in this container, a drop-in turns that one
# option off; every other hardening option stays as the installer wrote it.
if [[ "${EMULATED:-0}" == 1 ]]; then
  for u in ployrix-gateway ployrix-gateway-admin ployrix-gateway-host; do
    in_c mkdir -p "/etc/systemd/system/$u.service.d"
    in_c bash -c "printf '[Service]\nMemoryDenyWriteExecute=no\n' > /etc/systemd/system/$u.service.d/zz-emulation.conf"
  done
  echo "note: emulated run, MemoryDenyWriteExecute relaxed in the test container"
fi

ARCH=$(in_c uname -m)
sha_of() { shasum -a 256 "$1" | cut -d' ' -f1; }
# Signs the folder $1 (on the host) as release $2 with the throwaway key:
# manifest.json over the three programs, under their plain or their release
# names, and manifest.json.sig.
sign_folder() {
  local d="$1" v="$2" assets="" sep="" part f
  for part in gateway gateway-admin gateway-installer; do
    f="ployrix-$part"; [[ -f "$d/$f" ]] || f="ployrix-$part-linux-$ARCH"
    assets="$assets$sep\"$part-linux-$ARCH\": {\"url\": \"https://releases.e2e.test/gateway/ployrix-$part-linux-$ARCH\", \"sha256\": \"$(sha_of "$d/$f")\"}"
    sep=", "
  done
  printf '{"product": "ployrix-gateway", "version": "%s", "assets": {%s}}\n' "$v" "$assets" > "$d/manifest.json"
  openssl pkeyutl -sign -inkey "$rel_dir/key" -rawin -in "$d/manifest.json" | base64 | tr -d '\n' > "$d/manifest.json.sig"
}
# Puts the folder $1 (on the host) at $2 in the container.
put_folder() {
  in_c rm -rf "$2" && docker cp "$1" "$C:$2" >/dev/null && in_c chmod -R a+rX "$2"
}

# The throwaway release key: the one the binaries were built for
# (RELEASE_KEY_FILE), or a new one. The installation trusts only releases
# it signs.
rel_dir=$(mktemp -d)
if [[ -n "${RELEASE_KEY_FILE:-}" ]]; then
  cp "$RELEASE_KEY_FILE" "$rel_dir/key" || fail "RELEASE_KEY_FILE"
else
  openssl genpkey -algorithm ed25519 -out "$rel_dir/key" 2>/dev/null || fail "openssl ed25519 on the host"
fi
REL_PUB=$(openssl pkey -in "$rel_dir/key" -pubout -outform DER 2>/dev/null | tail -c 32 | base64)
[[ -n "$REL_PUB" ]] || fail "the throwaway release key cannot be read"

# The release folder: the three programs and a signed manifest naming
# their version.
bundle=$(mktemp -d)
for b in ployrix-gateway ployrix-gateway-admin ployrix-gateway-installer; do
  cp "$BIN_DIR/$b" "$bundle/$b"; chmod 0755 "$bundle/$b"
done
in_c mkdir -p /opt/probe
docker cp "$BIN_DIR/ployrix-gateway-installer" "$C:/opt/probe/ployrix-gateway-installer" >/dev/null
VERSION=$(in_c /opt/probe/ployrix-gateway-installer --version | cut -d' ' -f2)
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+ ]] || fail "the installer's version: $VERSION"
sign_folder "$bundle" "$VERSION"
put_folder "$bundle" /opt/bundle

# Does this installer carry a release key? One without cannot verify and
# needs --allow-unsigned; one with a key never takes that option.
PINNED=$(in_c /opt/probe/ployrix-gateway-installer release-key)
UNVERIFIED=()
if [[ "$PINNED" == none ]]; then
  UNVERIFIED=(--allow-unsigned)
  echo "note: installer without a release key: installs run with --allow-unsigned"
elif [[ "$PINNED" != "$REL_PUB" ]]; then
  fail "the installer trusts release key $PINNED: set RELEASE_KEY_FILE to the private half of that throwaway key (never a real release key), or use binaries built with --unsigned-dev"
fi
printf '{"mode": "panel", "hostname": "e2e-gw", "admin_email": "owner@example.com",
 "panel_host": "admin.e2e.test", "tls": {"type": "files", "cert": "/root/tls.crt", "key": "/root/tls.key"},
 "update": {"url": "https://releases.e2e.test/gateway/", "public_key": "%s"}}\n' "$REL_PUB" \
  | docker exec -i "$C" bash -c 'cat > /root/answers.json'
# A self-signed certificate for the panel's host name, made on the host
# (the test image has no openssl).
tls_dir=$(mktemp -d)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
  -subj /CN=admin.e2e.test -addext subjectAltName=DNS:admin.e2e.test \
  -keyout "$tls_dir/tls.key" -out "$tls_dir/tls.crt" 2>/dev/null || fail "openssl on the host"
docker cp "$tls_dir/tls.crt" "$C:/root/tls.crt" >/dev/null
docker cp "$tls_dir/tls.key" "$C:/root/tls.key" >/dev/null
rm -rf "$tls_dir"
printf '%s' 'an end to end test passphrase' | docker exec -i "$C" bash -c 'umask 077; cat > /root/pw'

# -- what is not installed --
nothing_installed() {
  in_c bash -c '[ ! -e /etc/ployrix-gateway ] && [ ! -e /usr/local/bin/ployrix-gateway ] && [ ! -e /usr/local/bin/ployrix-gateway-admin ] && [ ! -e /var/lib/ployrix-gateway-admin ] && ! id ployrix-gateway 2>/dev/null'
}
install_from() { in_c /opt/bundle/ployrix-gateway-installer install --bundle "$1" --answers /root/answers.json --admin-password-file /root/pw "${@:2}" 2>&1; }
if [[ "$PINNED" == none ]]; then
  out=$(install_from /opt/bundle) && fail "an installer without a release key installed without --allow-unsigned: $out"
  grep -q -- "--allow-unsigned" <<<"$out" && grep -q "without a release public key" <<<"$out" || fail "the refusal does not say why: $out"
  nothing_installed || fail "a refused install left something behind"
  ok "an installer without a release key says so and installs nothing without --allow-unsigned"
else
  out=$(install_from /opt/bundle --allow-unsigned) && fail "an installer with a release key took --allow-unsigned: $out"
  grep -q -- "--allow-unsigned is refused" <<<"$out" || fail "refusal of --allow-unsigned: $out"
  bad=$(mktemp -d)
  # No manifest at all; a manifest without a signature; a folder signed by
  # another key; a program changed after signing.
  cp "$bundle"/ployrix-gateway* "$bad/"; put_folder "$bad" /opt/bad
  out=$(install_from /opt/bad) && fail "programs without a manifest were installed: $out"
  grep -q "manifest.json" <<<"$out" || fail "missing manifest: $out"
  cp "$bundle/manifest.json" "$bad/"; put_folder "$bad" /opt/bad
  out=$(install_from /opt/bad) && fail "a manifest without a signature was accepted: $out"
  grep -q "manifest.json.sig" <<<"$out" || fail "missing signature: $out"
  openssl genpkey -algorithm ed25519 -out "$bad/other.key" 2>/dev/null
  openssl pkeyutl -sign -inkey "$bad/other.key" -rawin -in "$bad/manifest.json" | base64 | tr -d '\n' > "$bad/manifest.json.sig"
  rm -f "$bad/other.key"; put_folder "$bad" /opt/bad
  out=$(install_from /opt/bad) && fail "a folder signed by another key was installed: $out"
  grep -q "not signed" <<<"$out" || fail "another key: $out"
  cp "$bundle/manifest.json.sig" "$bad/"; printf 'x' >> "$bad/ployrix-gateway"; put_folder "$bad" /opt/bad
  out=$(install_from /opt/bad) && fail "a program changed after signing was installed: $out"
  grep -q "signed manifest says" <<<"$out" || fail "changed program: $out"
  nothing_installed || fail "a refused install left something behind"
  rm -rf "$bad"
  ok "unsigned, foreign-signed and changed release folders are refused; nothing is installed"
fi

# -- install --
out=$(install_from /opt/bundle ${UNVERIFIED[@]+"${UNVERIFIED[@]}"}) \
  || fail "install: $out"
grep -q "Installed" <<<"$out" || fail "install output: $out"
ok "unattended install"

for u in ployrix-gateway ployrix-gateway-admin; do
  [[ "$(in_c systemctl is-active "$u")" == active ]] || fail "$u not active"
done
ok "both services active"

in_c id ployrix-gateway >/dev/null && in_c id ployrix-gw-admin >/dev/null || fail "service accounts"
[[ "$(in_c ps -o user= -C ployrix-gateway | head -1)" == ployrix-gateway ]] || fail "gateway does not run as its account"
ok "services run as their own accounts"

[[ "$(in_c stat -c %U:%G:%a /etc/ployrix-gateway/admin-token)" == root:ployrix-gateway:640 ]] || fail "token owner/mode: $(in_c stat -c %U:%G:%a /etc/ployrix-gateway/admin-token)"
[[ "$(in_c stat -c %U:%a /var/lib/ployrix-gateway-admin)" == ployrix-gw-admin:700 ]] || fail "admin data dir owner/mode: $(in_c stat -c %U:%a /var/lib/ployrix-gateway-admin)"
ok "token root:ployrix-gateway 0640, admin data owned by its account"

http 9443 /api/v1/health | grep >/dev/null '"ok":true' || fail "panel health"
ok "panel answers"

# The gateway's admin API is a Unix socket only: no TCP port.
[[ "$(in_c stat -c %U:%G:%a /run/ployrix-gateway/admin.sock)" == ployrix-gateway:ployrix-gateway:660 ]] || fail "admin socket owner/mode: $(in_c stat -c %U:%G:%a /run/ployrix-gateway/admin.sock)"
[[ "$(in_c stat -c %a /run/ployrix-gateway)" == 750 ]] || fail "admin socket directory mode"
if http 9901 /healthz >/dev/null 2>&1; then fail "something still listens on 127.0.0.1:9901"; fi
check=(/usr/local/bin/ployrix-gateway-admin gateway check --gateway-admin unix:/run/ployrix-gateway/admin.sock --gateway-token-file /etc/ployrix-gateway/admin-token)
out=$(in_c systemd-run --quiet --wait --pipe -p User=ployrix-gw-admin -p SupplementaryGroups=ployrix-gateway "${check[@]}") || fail "the panel's account cannot reach the gateway: $out"
grep -q "revision admin-1" <<<"$out" || fail "first configuration not applied: $out"
if in_c systemd-run --quiet --wait --pipe -p User=nobody "${check[@]}" >/dev/null 2>&1; then fail "an unrelated account reached the gateway admin API"; fi
ok "admin API on a 0660 socket only; the panel's account reaches it (revision admin-1), others cannot"

# The panel's public route goes to its socket; only the gateway's account
# (in the panel's group) can connect, so the panel believes its
# X-Forwarded-For, and the TCP listener believes nobody's.
[[ "$(in_c stat -c %U:%G:%a /run/ployrix-gateway-admin/panel.sock)" == ployrix-gw-admin:ployrix-gw-admin:660 ]] || fail "panel socket owner/mode: $(in_c stat -c %U:%G:%a /run/ployrix-gateway-admin/panel.sock)"
[[ "$(in_c stat -c %a /run/ployrix-gateway-admin)" == 750 ]] || fail "panel socket directory mode"
if in_c systemctl show -p ExecStart ployrix-gateway-admin | grep >/dev/null -- "--trusted-proxy"; then fail "the panel still trusts a TCP proxy"; fi
up=""
for _ in $(seq 1 20); do
  up=$(in_c systemd-run --quiet --wait --pipe -p User=ployrix-gw-admin -p SupplementaryGroups=ployrix-gateway "${check[@]}" | grep "^upstream ployrix-admin-panel ") || true
  grep -q "unix:/run/ployrix-gateway-admin/panel.sock healthy" <<<"$up" && break
  sleep 1
done
grep -q "unix:/run/ployrix-gateway-admin/panel.sock healthy" <<<"$up" || fail "the gateway does not reach the panel's socket: $up"
ok "panel route through its 0660 socket; the gateway's health check reaches it"

in_c /usr/local/bin/ployrix-gateway-admin user list --data-dir /var/lib/ployrix-gateway-admin | grep >/dev/null "owner@example.com *owner" || fail "owner account"
[[ "$(in_c stat -c %U /var/lib/ployrix-gateway-admin/admin.db)" == ployrix-gw-admin ]] || fail "recovery command as root changed the database owner"
ok "owner exists; a recovery command as root keeps file ownership"

in_c bash -c '! grep -q "end to end test passphrase" /etc/ployrix-gateway/install.json /etc/systemd/system/ployrix-gateway*.service' || fail "secret in a file"
in_c bash -c '! journalctl --no-pager | grep -q "end to end test passphrase"' || fail "secret in the journal"
ok "no secret in the record, units or journal"

# -- requests have a log of their own; the journal keeps the gateway's word --
logs=/var/log/ployrix-gateway
asked="/asked-by-$RUN"
http 80 "$asked" >/dev/null || fail "gateway not answering on :80"
for _ in $(seq 1 20); do in_c grep -qF "$asked" "$logs/access.log" 2>/dev/null && break; sleep 0.5; done
in_c grep -qF "$asked" "$logs/access.log" || fail "the request is not in $logs/access.log"
if in_c journalctl --no-pager | grep -F >/dev/null "$asked"; then fail "the request is in the journal too"; fi
in_c journalctl --no-pager -u ployrix-gateway | grep >/dev/null "configuration applied" || fail "the journal has nothing of the gateway"
modes=$(in_c stat -c %U:%G:%a "$logs" "$logs/access.log" | xargs)
[[ "$modes" == "ployrix-gateway:ployrix-gateway:750 ployrix-gateway:ployrix-gateway:600" ]] || fail "access log owner/mode: $modes"
ok "requests are in $logs/access.log (0750, 0600), and not in the journal"

# -- the panel crashing leaves traffic alone --
before=$(http 80 / | head -1)
[[ "$before" == HTTP/* ]] || fail "gateway not answering on :80: $before"
in_c systemctl kill -s KILL ployrix-gateway-admin
sleep 1
[[ "$(http 80 / | head -1)" == "$before" ]] || fail "traffic changed after the panel was killed"
for _ in $(seq 1 20); do http 9443 /api/v1/health 2>/dev/null | grep >/dev/null '"ok":true' && break; sleep 1; done
http 9443 /api/v1/health | grep >/dev/null '"ok":true' || fail "the panel did not come back"
ok "killing the panel leaves gateway traffic alone; systemd restarts it"

# -- backup and restore on the server --
D=/var/lib/ployrix-gateway-admin
bk=$(in_c /usr/local/bin/ployrix-gateway-admin backup create --data-dir $D 2>/dev/null) || fail "backup create"
in_c /usr/local/bin/ployrix-gateway-admin backup verify "$bk" --data-dir $D | grep >/dev/null "is sound" || fail "backup verify"
if in_c /usr/local/bin/ployrix-gateway-admin backup restore "$bk" --data-dir $D >/dev/null 2>&1; then
  fail "restore accepted while the panel runs"
fi
in_c systemctl stop ployrix-gateway-admin
in_c /usr/local/bin/ployrix-gateway-admin backup restore "$bk" --data-dir $D | grep >/dev/null "Restored" || fail "restore"
in_c bash -c "[ \"\$(find $D -not -user ployrix-gw-admin | wc -l)\" = 0 ]" || fail "restore left files the panel cannot open: $(in_c find $D -not -user ployrix-gw-admin)"
in_c systemctl start ployrix-gateway-admin
for _ in $(seq 1 20); do http 9443 /api/v1/health 2>/dev/null | grep >/dev/null '"ok":true' && break; sleep 1; done
in_c /usr/local/bin/ployrix-gateway-admin user list --data-dir $D | grep >/dev/null "owner@example.com" || fail "owner after restore"
http 9443 /api/v1/health | grep >/dev/null '"ok":true' || fail "panel after restore"
ok "backup, refused restore while running, restore with the panel stopped"

# -- second install refused --
if install_from /opt/bundle ${UNVERIFIED[@]+"${UNVERIFIED[@]}"} >/dev/null; then
  fail "a second install was accepted"
fi
ok "a second install is refused"

# -- upgrade and repair --
in_c /opt/bundle/ployrix-gateway-installer upgrade --bundle /opt/bundle ${UNVERIFIED[@]+"${UNVERIFIED[@]}"} >/dev/null || fail "upgrade"
ok "upgrade (restart, health)"
# The same programs signed as an older release: refused without --allow-downgrade.
older=$(mktemp -d)
cp "$bundle"/ployrix-gateway* "$older/"; sign_folder "$older" 0.0.1; put_folder "$older" /opt/older; rm -rf "$older"
gw_sum=$(in_c sha256sum /usr/local/bin/ployrix-gateway)
out=$(in_c /opt/bundle/ployrix-gateway-installer upgrade --bundle /opt/older ${UNVERIFIED[@]+"${UNVERIFIED[@]}"} 2>&1) && fail "an older release was installed: $out"
grep -q "downgrades are refused" <<<"$out" && grep -q -- "--allow-downgrade" <<<"$out" || fail "downgrade refusal: $out"
[[ "$(in_c sha256sum /usr/local/bin/ployrix-gateway)" == "$gw_sum" ]] || fail "a refused downgrade changed the gateway"
grep -q "Release $VERSION" <<<"$(in_c /usr/local/bin/ployrix-gateway-installer status)" || fail "a refused downgrade changed the record"
ok "an older release is refused by upgrade"
in_c rm /etc/systemd/system/ployrix-gateway-admin.service
in_c /opt/bundle/ployrix-gateway-installer repair >/dev/null || fail "repair"
[[ "$(in_c systemctl is-active ployrix-gateway-admin)" == active ]] || fail "repair did not bring the panel back"
ok "repair restores a deleted unit"

# -- an upgrade that fails is undone --
# A newer release that verifies but whose panel cannot start: the failure
# comes after the panel was stopped, its database copied aside and the
# programs replaced. The panel of before runs again, with its account.
installed_sums() { in_c sha256sum /usr/local/bin/ployrix-gateway /usr/local/bin/ployrix-gateway-admin /usr/local/bin/ployrix-gateway-installer; }
broken=$(mktemp -d)
cp "$bundle/ployrix-gateway" "$bundle/ployrix-gateway-installer" "$broken/"
printf '\177ELF broken' > "$broken/ployrix-gateway-admin"
sign_folder "$broken" 0.1.1; put_folder "$broken" /opt/broken-panel; rm -rf "$broken"
sums=$(installed_sums)
out=$(in_c /opt/bundle/ployrix-gateway-installer upgrade --bundle /opt/broken-panel ${UNVERIFIED[@]+"${UNVERIFIED[@]}"} 2>&1) && fail "an upgrade to a panel that cannot start succeeded: $out"
grep -q "Putting the admin panel's database back" <<<"$out" && grep -qF "The previous binaries were restored." <<<"$out" || fail "the undone upgrade does not say what it put back: $out"
if grep -q "NOT put back" <<<"$out"; then fail "the panel's database was not put back: $out"; fi
[[ "$(installed_sums)" == "$sums" ]] || fail "the undone upgrade left other programs"
for u in ployrix-gateway ployrix-gateway-admin; do
  [[ "$(in_c systemctl is-active "$u")" == active ]] || fail "$u not active after the undone upgrade: $out"
done
http 9443 /api/v1/health | grep >/dev/null '"ok":true' || fail "panel after the undone upgrade"
in_c /usr/local/bin/ployrix-gateway-admin user list --data-dir $D | grep >/dev/null "owner@example.com *owner" || fail "the owner is gone after the undone upgrade"
left=$(in_c find $D -name 'admin.db*before-upgrade*' -o -name 'admin.db.next*')
[[ -z "$left" ]] || fail "the undone upgrade left copies of the database: $left"
grep -q "Release $VERSION" <<<"$(in_c /usr/local/bin/ployrix-gateway-installer status)" || fail "the undone upgrade changed the record"
ok "an upgrade whose panel cannot start is undone: programs, panel and its account as before, no copy left"

# -- repair over a data directory the panel's account has planted links in --
# A symbolic link to a file of root's, one to a directory of root's, and a
# second name (hard link) of a file of root's. The kernel normally stops an
# unprivileged account from making that hard link (fs.protected_hardlinks);
# root makes it here, which leaves the tree exactly as it would be without
# that protection. Repair gives the tree back to the panel's account and
# must leave all three targets with root.
PD=/var/lib/ployrix-gateway-admin
in_c bash -c 'mkdir /etc/e2e-roots-dir && echo inner > /etc/e2e-roots-dir/inner && echo secret > /etc/e2e-roots-file && chmod 600 /etc/e2e-roots-file'
in_c runuser -u ployrix-gw-admin -- bash -c "ln -s /etc/passwd $PD/planted-file && ln -s /etc/e2e-roots-dir $PD/planted-dir"
in_c ln /etc/e2e-roots-file "$PD/planted-hardlink"
in_c bash -c "echo journal > $PD/made-by-root && mkdir $PD/dir-by-root && echo x > $PD/dir-by-root/file"
out=$(in_c /opt/bundle/ployrix-gateway-installer repair 2>&1) || fail "repair with planted links: $out"
for f in /etc/passwd /etc/e2e-roots-dir /etc/e2e-roots-dir/inner /etc/e2e-roots-file; do
  [[ "$(in_c stat -c %U:%G "$f")" == root:root ]] || fail "repair gave $f to $(in_c stat -c %U:%G "$f")"
done
grep -q "planted-hardlink was not given to ployrix-gw-admin" <<<"$out" || fail "repair does not report the hard link it left alone: $out"
for f in made-by-root dir-by-root dir-by-root/file admin.db; do
  [[ "$(in_c stat -c %U:%G "$PD/$f")" == ployrix-gw-admin:ployrix-gw-admin ]] || fail "repair did not give $f back: $(in_c stat -c %U:%G "$PD/$f")"
done
in_c bash -c "rm -rf $PD/planted-file $PD/planted-dir $PD/planted-hardlink $PD/made-by-root $PD/dir-by-root /etc/e2e-roots-dir /etc/e2e-roots-file"
[[ "$(in_c systemctl is-active ployrix-gateway-admin)" == active ]] || fail "the panel after repair"
ok "repair hands the data directory back without following a link; a file of root's with a second name stays root's and is reported"

# -- host requests from the panel (systemd path unit -> root service) --
[[ "$(in_c systemctl is-enabled ployrix-gateway-host.path)" == enabled ]] || fail "host path unit not enabled"
[[ "$(in_c stat -c %U:%G:%a /var/lib/ployrix-gateway-host)" == root:ployrix-gw-admin:750 ]] || fail "host state dir: $(in_c stat -c %U:%G:%a /var/lib/ployrix-gateway-host)"
[[ "$(in_c stat -c %U:%a /var/lib/ployrix-gateway-admin/host)" == ployrix-gw-admin:700 ]] || fail "panel host dir: $(in_c stat -c %U:%a /var/lib/ployrix-gateway-admin/host)"
ok "host-request service installed (path unit enabled, status dir root:admin 0750)"

# The root service's confinement, as systemd loaded it.
show=$(in_c systemctl show ployrix-gateway-host.service -p CapabilityBoundingSet -p ProtectSystem -p NoNewPrivileges -p ProtectHome -p PrivateTmp -p PrivateDevices -p ProtectKernelModules -p ProtectKernelTunables -p RestrictAddressFamilies -p ReadWritePaths -p SystemCallArchitectures -p MemoryDenyWriteExecute -p RestrictNamespaces)
for want in "CapabilityBoundingSet=cap_chown cap_dac_override" ProtectSystem=strict NoNewPrivileges=yes ProtectHome=yes PrivateTmp=yes PrivateDevices=yes \
  ProtectKernelModules=yes ProtectKernelTunables=yes "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX" SystemCallArchitectures=native RestrictNamespaces=yes \
  "ReadWritePaths=/usr/local/bin /etc/ployrix-gateway /etc/systemd/system /var/lib/ployrix-gateway-host /var/lib/ployrix-gateway-admin"; do
  grep -qxF -- "$want" <<<"$show" || fail "the root service is not confined as written ($want): $show"
done
if in_c bash -c 'command -v systemd-analyze >/dev/null'; then
  for u in ployrix-gateway-host ployrix-gateway ployrix-gateway-admin; do
    line=$(in_c systemd-analyze security --no-pager "$u.service" | tail -1)
    echo "note: $line"
    level=$(sed -n 's/.*: \([0-9][0-9.]*\) .*/\1/p' <<<"$line")
    # 8.9 without the sandbox ("EXPOSED"); a root service that writes
    # programs and units cannot reach the services' own score.
    if [[ "$u" == ployrix-gateway-host ]]; then
      host_level="$level"
      awk -v l="$level" 'BEGIN { exit !(l != "" && l + 0 <= 3.5) }' \
        || fail "the root service's exposure is $level (systemd-analyze security), expected 3.5 or less"
    fi
  done
  ok "the root service runs confined (two capabilities, read-only system but its own paths, loopback only): exposure $host_level by systemd's measure"
else
  ok "the root service's confinement is loaded as written (no systemd-analyze in this image)"
fi

HD=/var/lib/ployrix-gateway-admin/host
as_panel() { in_c runuser -u ployrix-gw-admin -- bash -c "$1"; }
# Stages a release as the panel does ($1 version, $2 "tamper" to change a
# binary after signing) and leaves an upgrade request with id $3.
stage_release() {
  local v="$1" how="$2" id="$3" d part; d=$(mktemp -d)
  for part in gateway gateway-admin gateway-installer; do
    cp "$BIN_DIR/ployrix-$part" "$d/ployrix-$part-linux-$ARCH"
  done
  sign_folder "$d" "$v"
  [[ "$how" == tamper ]] && printf 'x' >> "$d/ployrix-gateway-linux-$ARCH"
  put_folder "$d" /opt/rel
  rm -rf "$d"
  as_panel "rm -rf $HD/staging && mkdir $HD/staging && cp /opt/rel/* $HD/staging/"
  request "$id" "{\"action\":\"upgrade\",\"version\":\"$v\"}"
}
# Leaves a request as the panel does (written aside, renamed in place).
request() {
  as_panel "printf '%s' '{\"id\":\"$1\",\"requested_by\":\"owner@example.com\",\"requested_at\":1,\"request\":$2}' > $HD/.request.json.tmp && mv $HD/.request.json.tmp $HD/request.json"
}
# Waits for root's status of request $1; prints it.
done_status() {
  local st=""
  for _ in $(seq 1 240); do
    st=$(in_c cat /var/lib/ployrix-gateway-host/status.json 2>/dev/null || true)
    grep -qF -- "$1" <<<"$st" && grep -q '"state": "done"' <<<"$st" && { echo "$st"; return 0; }
    sleep 1
  done
  echo "$st"; return 1
}
healthy() {
  for _ in $(seq 1 30); do http 9443 /api/v1/health 2>/dev/null | grep >/dev/null '"ok":true' && return 0; sleep 1; done
  return 1
}

gw_before=$(in_c sha256sum /usr/local/bin/ployrix-gateway | cut -d' ' -f1)
stage_release 0.1.1 ok aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1
st=$(done_status aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1) || fail "upgrade request not done: $st"
grep -q '"ok": true' <<<"$st" || fail "upgrade request failed: $st"
rec=$(in_c /usr/local/bin/ployrix-gateway-installer status)
grep -q "Release 0.1.1" <<<"$rec" || fail "release not recorded: $rec"
healthy || fail "panel after the update"
[[ "$(in_c systemctl is-active ployrix-gateway)" == active ]] || fail "gateway after the update"
in_c bash -c '[ ! -e /var/lib/ployrix-gateway-admin/host/request.json ] && [ ! -e /var/lib/ployrix-gateway-admin/host/staging ] && [ ! -e /var/lib/ployrix-gateway-host/work ]' || fail "request, staging or work copy left behind"
ok "a signed newer release staged by the panel's account is installed by root (0.1.0 -> 0.1.1), services healthy"

stage_release 0.1.2 tamper aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa2
st=$(done_status aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa2) || fail "tampered request not done: $st"
grep -q '"ok": false' <<<"$st" && grep -q 'SHA-256' <<<"$st" || fail "a tampered release was not refused: $st"
rec=$(in_c /usr/local/bin/ployrix-gateway-installer status)
grep -q "Release 0.1.1" <<<"$rec" || fail "a refused release changed the record: $rec"
[[ "$(in_c sha256sum /usr/local/bin/ployrix-gateway | cut -d' ' -f1)" == "$gw_before" ]] || fail "a refused release changed the gateway binary"
stage_release 0.1.0 ok aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa3
st=$(done_status aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa3) || fail "downgrade request not done: $st"
grep -q '"ok": false' <<<"$st" && grep -q 'downgrade' <<<"$st" || fail "a downgrade was not refused: $st"
ok "a tampered release and a downgrade are refused; nothing changes"

as_panel "ln -sf /etc/shadow $HD/request.json"
st=$(done_status unknown) || fail "a linked request was not handled: $st"
grep -q '"ok": false' <<<"$st" || fail "a request linked to /etc/shadow was accepted: $st"
in_c bash -c '! grep -q root: /var/lib/ployrix-gateway-host/status.json' || fail "shadow content in the status"
in_c bash -c '[ ! -e /var/lib/ployrix-gateway-admin/host/request.json ]' || fail "the linked request was not removed"
ok "a request file linked to /etc/shadow is refused unread"

request aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa4 '{"action":"sources","sources":{"kind":"docker","endpoint":"unix:///var/run/docker.sock"}}'
st=$(done_status aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa4) || fail "docker sources request not done: $st"
grep '"ok": false' <<<"$st" >/dev/null && grep 'sudo ployrix-gateway-installer sources' <<<"$st" >/dev/null || fail "the panel turned Docker labels on: $st"
out=$(in_c /usr/local/bin/ployrix-gateway-installer sources --json '{"kind":"docker","endpoint":"unix:///var/run/docker.sock"}' 2>&1) && fail "root turned Docker on without a docker group: $out"
grep 'no docker group' <<<"$out" >/dev/null || fail "root's docker sources: $out"
request aaaaaaaaaaaaaaaaaaaaaaaaaaaaaab4 '{"action":"sources","sources":{"kind":"consul","url":"http://203.0.113.9:80","token_file":"/etc/ployrix-gateway/admin-token"}}'
st=$(done_status aaaaaaaaaaaaaaaaaaaaaaaaaaaaaab4) || fail "consul exfiltration request not done: $st"
grep '"ok": false' <<<"$st" >/dev/null || fail "the panel sent a secret file to a remote catalog: $st"
request aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa5 '{"action":"sources","sources":{"kind":"consul","url":"http://127.0.0.1:8500"}}'
st=$(done_status aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa5) || fail "consul sources request not done: $st"
grep -q '"ok": true' <<<"$st" || fail "consul sources: $st"
exec_start=$(in_c systemctl show -p ExecStart ployrix-gateway)
grep -q -- "--consul http://127.0.0.1:8500" <<<"$exec_start" || fail "the gateway unit has no --consul: $exec_start"
[[ "$(in_c systemctl is-active ployrix-gateway)" == active ]] || fail "gateway after the sources change"
request aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa6 '{"action":"sources","sources":{"kind":"none"}}'
st=$(done_status aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa6) || fail "sources none not done: $st"
grep -q '"ok": true' <<<"$st" || fail "sources none: $st"
exec_start=$(in_c systemctl show -p ExecStart ployrix-gateway)
if grep -q -- "--consul" <<<"$exec_start"; then fail "--consul still in the unit"; fi
ok "route sources: the panel never turns Docker on (root without a docker group refused too), no secret file to a remote catalog; Consul on and off through the gateway's unit"

# A CA file that is not there: the gateway ends at once, again and again.
request aaaaaaaaaaaaaaaaaaaaaaaaaaaaaac5 '{"action":"sources","sources":{"kind":"consul","url":"https://127.0.0.1:8501","tls_ca":"/etc/ployrix-gateway/sources/missing.pem"}}'
st=$(done_status aaaaaaaaaaaaaaaaaaaaaaaaaaaaaac5) || fail "request for sources without their CA file not done: $st"
grep -q '"ok": false' <<<"$st" && grep -q 'the gateway is healthy again' <<<"$st" || fail "sources the gateway does not start with: $st"
[[ "$(in_c systemctl is-active ployrix-gateway)" == active ]] || fail "gateway after sources it does not start with"
exec_start=$(in_c systemctl show -p ExecStart ployrix-gateway)
if grep -q -- "--consul" <<<"$exec_start"; then fail "systemd goes on with the unit that was undone: $exec_start"; fi
http 80 / | grep >/dev/null '^HTTP/' || fail "gateway not answering on :80 after sources that were undone"
ok "route sources the gateway does not start with are undone: it runs as before"

request aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa7 '{"action":"restart-gateway"}'
st=$(done_status aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa7) || fail "restart request not done: $st"
grep -q '"ok": true' <<<"$st" || fail "restart: $st"
ok "the gateway restarts on request and is healthy"

# Without /proc the helper cannot hold the panel's directory by descriptor
# while it reads and removes in it. It must refuse, not go on by path: the
# request stays unread where it is. (The path unit is stopped meanwhile and
# carries the request out afterwards.)
in_c systemctl stop ployrix-gateway-host.path
request aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa8 '{"action":"restart-gateway"}'
if out=$(in_c unshare --mount bash -c 'umount -l /proc && exec /usr/local/bin/ployrix-gateway-installer apply-request' 2>&1); then
  fail "apply-request went on without /proc: $out"
fi
grep -q "/proc" <<<"$out" && grep -q "refused" <<<"$out" || fail "the refusal without /proc does not say why: $out"
in_c test -f "$HD/request.json" || fail "the request was consumed although its directory could not be held"
in_c systemctl start ployrix-gateway-host.path
st=$(done_status aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa8) || fail "the request was not carried out once /proc was back: $st"
grep -q '"ok": true' <<<"$st" || fail "restart after the refused run: $st"
ok "without /proc the root helper refuses a request instead of using plain paths; the request is carried out afterwards"

# An update stops the panel. However the root service ends, systemd starts
# the panel again (here a run without any request).
in_c systemctl stop ployrix-gateway-admin
in_c systemctl start ployrix-gateway-host.service || fail "the root service without a request"
healthy || fail "the panel is not started again when the root service ends"
ok "the panel runs again when the root service has ended"

# -- going back to the release before, and forward again --
# The update to 0.1.1 kept the panel's database as release $VERSION left it.
# An account made since is not in that one, and is there again in the
# database of 0.1.1.
panel_users() { in_c /usr/local/bin/ployrix-gateway-admin user list --data-dir $D; }
in_c /usr/local/bin/ployrix-gateway-admin user create later@example.com --role viewer --data-dir $D >/dev/null || fail "an account made in release 0.1.1"
out=$(in_c /usr/local/bin/ployrix-gateway-installer upgrade --bundle /opt/bundle ${UNVERIFIED[@]+"${UNVERIFIED[@]}"} 2>&1) && fail "went back without --allow-downgrade: $out"
grep -q "with --allow-downgrade it is put back" <<<"$out" || fail "the refusal does not say that the database is kept: $out"
out=$(in_c /usr/local/bin/ployrix-gateway-installer upgrade --bundle /opt/bundle --allow-downgrade ${UNVERIFIED[@]+"${UNVERIFIED[@]}"} 2>&1) || fail "going back to $VERSION: $out"
grep -q "Release $VERSION" <<<"$(in_c /usr/local/bin/ployrix-gateway-installer status)" || fail "going back is not in the record: $out"
healthy || fail "panel after going back"
users=$(panel_users)
grep -q "owner@example.com *owner" <<<"$users" || fail "the owner is gone after going back: $users"
if grep -q "later@example.com" <<<"$users"; then fail "going back left the database of 0.1.1 in use: $users"; fi
newer=$(mktemp -d)
cp "$bundle"/ployrix-gateway* "$newer/"; sign_folder "$newer" 0.1.1; put_folder "$newer" /opt/newer; rm -rf "$newer"
out=$(in_c /usr/local/bin/ployrix-gateway-installer upgrade --bundle /opt/newer --allow-downgrade ${UNVERIFIED[@]+"${UNVERIFIED[@]}"} 2>&1) || fail "going forward again: $out"
healthy || fail "panel after going forward again"
panel_users | grep >/dev/null "later@example.com *viewer" || fail "going forward again did not bring the database of 0.1.1 back: $out"
in_c bash -c "[ \"\$(find $D -not -user ployrix-gw-admin | wc -l)\" = 0 ]" || fail "files the panel cannot open: $(in_c find $D -not -user ployrix-gw-admin)"
ok "going back to the release before gives the panel the database it left, and forward again the newer one"

# -- uninstall --purge --
in_c /opt/bundle/ployrix-gateway-installer uninstall --purge >/dev/null || fail "uninstall"
in_c bash -c '! systemctl is-active --quiet ployrix-gateway && [ ! -e /etc/ployrix-gateway ] && [ ! -e /var/lib/ployrix-gateway-admin ] && [ ! -e /var/log/ployrix-gateway ] && ! id ployrix-gateway 2>/dev/null' \
  || fail "uninstall left something"
in_c bash -c '[ ! -e /var/lib/ployrix-gateway-host ] && [ ! -e /etc/systemd/system/ployrix-gateway-host.path ] && [ ! -e /usr/local/bin/ployrix-gateway-installer ]' \
  || fail "uninstall left the host-request service"
ok "uninstall --purge removes services, files, data and accounts"

# -- a failed install rolls back --
# A release that verifies (signed with the trusted key) but whose gateway
# cannot start: the failure comes after the programs were placed.
broken=$(mktemp -d)
cp "$bundle/ployrix-gateway-admin" "$bundle/ployrix-gateway-installer" "$broken/"
printf '\177ELF broken' > "$broken/ployrix-gateway"
sign_folder "$broken" "$VERSION"; put_folder "$broken" /opt/broken
rm -rf "$broken" "$bundle" "$rel_dir"
if install_from /opt/broken ${UNVERIFIED[@]+"${UNVERIFIED[@]}"} >/tmp/rb.log; then
  fail "a broken gateway binary was installed"
fi
in_c bash -c '[ ! -e /etc/ployrix-gateway ] && [ ! -e /usr/local/bin/ployrix-gateway ] && [ ! -e /etc/systemd/system/ployrix-gateway.service ] && [ ! -e /var/lib/ployrix-gateway-admin ] && [ ! -e /var/log/ployrix-gateway ] && ! id ployrix-gateway 2>/dev/null && ! systemctl is-enabled --quiet ployrix-gateway 2>/dev/null' \
  || fail "the failed install left something behind"
ok "a failed install (gateway never healthy) undoes everything"

echo "all $PASS checks passed ($RUN)"
