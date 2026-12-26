#!/usr/bin/env bash
# Terminal management mode on a real systemd: install (unattended), no TCP
# listener and no stored credential, root's socket (0600 inside a 0750
# directory) answering root with no token, the panel's own account refused
# by the kernel-reported uid, other accounts refused by the file system,
# changes audited as "(root)", the admin service killed and back, traffic
# untouched, repair removing a leftover credential file, uninstall --purge.
#
# Needs Docker with a systemd image (default ployrix-test/ubuntu-systemd:24.04,
# /sbin/init as its command) and Linux binaries of ployrix-gateway,
# ployrix-gateway-admin and ployrix-gateway-installer in $BIN_DIR.
# Only the container this script starts (labelled with its run id) is
# touched and removed.
set -euo pipefail

BIN_DIR="${BIN_DIR:?set BIN_DIR to the directory with the Linux binaries}"
IMAGE="${IMAGE:-ployrix-test/ubuntu-systemd:24.04}"
RUN="installer-terminal-e2e-$$-$RANDOM"
SOCK=/run/ployrix-gateway-admin/root.sock
C=""
PASS=0

cleanup() { [[ -n "$C" ]] && docker rm -f "$C" >/dev/null 2>&1 || true; }
trap cleanup EXIT

ok() { PASS=$((PASS + 1)); echo "ok   $*"; }
fail() { echo "FAIL $*" >&2; docker exec "$C" journalctl -n 60 --no-pager -u ployrix-gateway -u ployrix-gateway-admin >&2 || true; exit 1; }
in_c() { docker exec "$C" "$@"; }

# One HTTP request from inside the container (bash /dev/tcp; no curl needed).
http() {
  in_c bash -c 'exec 3<>/dev/tcp/127.0.0.1/$1; printf "GET %s HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n" "$2" >&3; cat <&3' _ "$1" "$2"
}

# The TCP sockets (any state) a process holds: its socket inodes matched
# against the kernel's TCP tables. Prints one line per socket.
tcp_sockets_of() {
  in_c bash -c '
    pid=$(systemctl show -p MainPID --value "$1")
    [ "$pid" -gt 0 ] || { echo "no pid" >&2; exit 1; }
    inodes=$(ls -l /proc/$pid/fd 2>/dev/null | sed -n "s/.*socket:\[\([0-9]*\)\].*/\1/p")
    for i in $inodes; do awk -v i="$i" "\$10 == i" /proc/net/tcp /proc/net/tcp6; done' _ "$1"
}

C=$(docker run -d --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  --tmpfs /run --tmpfs /run/lock --label "dev.ployrix.test=$RUN" "$IMAGE")
for _ in $(seq 1 60); do
  state=$(in_c systemctl is-system-running 2>/dev/null || true)
  [[ "$state" == running || "$state" == degraded ]] && break
  sleep 1
done
echo "container $C ($state)"

in_c mkdir -p /opt/bundle
for b in ployrix-gateway ployrix-gateway-admin ployrix-gateway-installer; do
  docker cp "$BIN_DIR/$b" "$C:/opt/bundle/$b"
done
in_c chmod 0755 /opt/bundle/ployrix-gateway /opt/bundle/ployrix-gateway-admin /opt/bundle/ployrix-gateway-installer
printf '{"mode": "terminal", "hostname": "e2e-term"}\n' | docker exec -i "$C" bash -c 'cat > /root/answers.json'

# -- install --
out=$(in_c /opt/bundle/ployrix-gateway-installer install --answers /root/answers.json 2>&1) || fail "install: $out"
grep -q "Installed" <<<"$out" || fail "install output: $out"
ok "unattended terminal install (no password asked)"

for u in ployrix-gateway ployrix-gateway-admin; do
  [[ "$(in_c systemctl is-active "$u")" == active ]] || fail "$u not active"
done
ok "both services active"

exec_start=$(in_c systemctl show -p ExecStart ployrix-gateway-admin)
for want in "--listen off" "--root-socket $SOCK" "--no-web"; do
  grep -q -- "$want" <<<"$exec_start" || fail "admin unit lacks '$want': $exec_start"
done
ok "admin service: --listen off, --root-socket, --no-web"
in_c journalctl --no-pager -u ployrix-gateway-admin | grep "listen=off root_socket=$SOCK" >/dev/null || fail "the admin service's start line does not say listen=off"
ok "start line says listen=off and names root's socket"

# -- no port, no credential --
held=$(tcp_sockets_of ployrix-gateway-admin) || fail "admin process sockets"
[[ -z "$held" ]] || fail "the admin process holds TCP sockets: $held"
if http 9443 /api/v1/health >/dev/null 2>&1; then fail "something answers on 127.0.0.1:9443"; fi
ok "the admin process holds no TCP socket; nothing on :9443"

in_c test ! -e /etc/ployrix-gateway/terminal.json || fail "a credential file exists"
in_c bash -c '! grep -rqs "pgw_" /etc/ployrix-gateway /etc/systemd/system/ployrix-gateway*.service' || fail "a token in configuration or units"
ok "no credential file and no token in configuration or units"

[[ "$(in_c stat -c %U:%G:%a "$SOCK")" == ployrix-gw-admin:ployrix-gw-admin:600 ]] || fail "root socket owner/mode: $(in_c stat -c %U:%G:%a "$SOCK")"
[[ "$(in_c stat -c %a /run/ployrix-gateway-admin)" == 750 ]] || fail "root socket directory mode: $(in_c stat -c %a /run/ployrix-gateway-admin)"
ok "root socket 0600 in a 0750 directory"

# -- root: no token, no flags --
out=$(in_c /usr/local/bin/ployrix-gateway status 2>&1) || fail "root status: $out"
ok "root: 'ployrix-gateway status' works with no token and no flags"

tokens=$(in_c /usr/local/bin/ployrix-gateway security tokens --json 2>&1) || fail "root token list: $tokens"
grep -q '"name"' <<<"$tokens" && fail "API tokens exist: $tokens"
ok "no API token exists"

out=$(in_c /usr/local/bin/ployrix-gateway domain add app.e2e.test --tenant e2e --target 127.0.0.1:8081 --no-https 2>&1) || fail "root change: $out"
in_c /usr/local/bin/ployrix-gateway route list 2>&1 | grep "app.e2e.test" >/dev/null || fail "the new route is not listed"
audit=$(in_c /usr/local/bin/ployrix-gateway security audit --json --limit 20 2>&1) || fail "audit: $audit"
grep -q 'terminal@ployrix-gateway.local (root)' <<<"$audit" || fail "change not audited as root: $audit"
ok "root's change applied and audited as 'terminal@ployrix-gateway.local (root)'"

# -- other accounts --
# The panel's own account can open the socket file; the kernel-reported uid
# is not 0, so every request is refused.
set +e
out=$(in_c systemd-run --quiet --wait --pipe -p User=ployrix-gw-admin /usr/local/bin/ployrix-gateway-admin status --url "unix:$SOCK" 2>&1); rc=$?
set -e
[[ $rc -eq 6 ]] || fail "the panel's account was not refused with exit 6 (rc $rc): $out"
ok "the panel's own account is refused (permission denied, exit 6)"

set +e
out=$(in_c systemd-run --quiet --wait --pipe -p User=nobody /usr/local/bin/ployrix-gateway-admin status --url "unix:$SOCK" 2>&1); rc=$?
set -e
[[ $rc -ne 0 ]] || fail "an unrelated account reached the socket: $out"
grep -qi "sudo" <<<"$out" || fail "no hint to use sudo: $out"
ok "an unrelated account cannot reach the socket (told to use sudo)"

set +e
out=$(in_c systemd-run --quiet --wait --pipe -p User=nobody /usr/local/bin/ployrix-gateway status 2>&1); rc=$?
set -e
[[ $rc -ne 0 ]] || fail "an unrelated account managed the gateway without sudo: $out"
ok "without sudo, 'ployrix-gateway status' fails"

# -- the terminal centre starts and quits --
out=$( (sleep 3; printf q) | docker exec -i -e TERM=xterm-256color "$C" script -qfec "stty cols 120 rows 40; /usr/local/bin/ployrix-gateway manage" /dev/null 2>&1 | tr -d '\033' ) || fail "manage: $out"
grep -q "Overview" <<<"$out" || fail "manage did not draw its screen: $(head -c 600 <<<"$out" | cat -v)"
ok "'ployrix-gateway manage' opens over root's socket and quits"

# -- traffic and crash --
before=$(http 80 / | head -1)
[[ "$before" == HTTP/* ]] || fail "gateway not answering on :80: $before"
in_c systemctl kill -s KILL ployrix-gateway-admin
sleep 1
during=$(http 80 / | head -1)
[[ "$during" == HTTP/* ]] || fail "traffic stopped with the admin service: $during"
for _ in $(seq 1 30); do
  in_c /usr/local/bin/ployrix-gateway status >/dev/null 2>&1 && break
  sleep 1
done
in_c /usr/local/bin/ployrix-gateway status >/dev/null 2>&1 || fail "root socket not back after the admin service was killed"
[[ "$(in_c stat -c %a "$SOCK")" == 600 ]] || fail "socket mode after restart"
ok "admin killed: traffic answered, the service and its 0600 socket came back"

in_c /usr/local/bin/ployrix-gateway route list 2>&1 | grep "app.e2e.test" >/dev/null || fail "the route was lost across the restart"
ok "configuration kept across the restart"

# -- repair removes a credential left by an older version --
in_c bash -c 'umask 077; printf "{\"url\":\"http://127.0.0.1:9443\",\"token\":\"pgw_leftover\"}\n" > /etc/ployrix-gateway/terminal.json'
out=$(in_c /opt/bundle/ployrix-gateway-installer repair 2>&1) || fail "repair: $out"
in_c test ! -e /etc/ployrix-gateway/terminal.json || fail "repair left the old credential file"
in_c /usr/local/bin/ployrix-gateway status >/dev/null 2>&1 || fail "root socket after repair"
ok "repair removes the old credential file; root's socket works after it"

in_c bash -c '! journalctl --no-pager | grep -q "pgw_leftover"' || fail "the leftover token reached the journal"
ok "the leftover token is not in the journal"

# -- uninstall --
out=$(in_c /opt/bundle/ployrix-gateway-installer uninstall --purge 2>&1) || fail "uninstall: $out"
for u in ployrix-gateway ployrix-gateway-admin; do
  in_c test ! -e "/etc/systemd/system/$u.service" || fail "$u unit left"
done
in_c test ! -e "$SOCK" || fail "root socket left"
in_c test ! -e /var/lib/ployrix-gateway-admin || fail "admin data left after --purge"
if in_c id ployrix-gw-admin >/dev/null 2>&1; then fail "admin account left after --purge"; fi
ok "uninstall --purge: units, socket, data and accounts removed"

echo "installer-terminal-e2e: $PASS checks passed"
