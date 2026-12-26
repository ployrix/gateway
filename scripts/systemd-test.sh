#!/usr/bin/env bash
# Runs deploy/systemd/ployrix-gateway.service under real systemd (Ubuntu
# 24.04 in a privileged container, its own labelled image and container):
# start, DynamicUser and capabilities, traffic, the log of requests beside the
# journal, reload, a broken reload, a restart with a broken file (last known
# good), drain on stop, and the `systemd-analyze security` exposure score.
#   scripts/systemd-test.sh [linux binary]   (default dist/<arch>/ployrix-gateway)
set -Eeuo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
case "$(uname -m)" in arm64|aarch64) arch=arm64 ;; x86_64|amd64) arch=amd64 ;; *) echo "unsupported arch" >&2; exit 1 ;; esac
bin="${1:-$here/dist/$arch/ployrix-gateway}"
[[ -x "$bin" ]] || { echo "no Linux binary at $bin (scripts/build-image.sh builds it)" >&2; exit 1; }
run="pgw-systemd-$$-$(date +%s)"
label="dev.ployrix.gateway-test=$run"
img="ployrix-gateway-systemd-test:$run"
name="$run"
work="$(mktemp -d)"
fail() { echo "FAIL: $*" >&2; docker exec "$name" journalctl -u ployrix-gateway --no-pager -n 40 >&2 2>/dev/null || true; exit 1; }
cleanup() {
  docker ps -aq --filter "label=$label" | xargs -r docker rm -f >/dev/null 2>&1 || true
  docker image rm -f "$img" >/dev/null 2>&1 || true
  rm -rf -- "$work"
}
trap cleanup EXIT

cat > "$work/Dockerfile" <<'DOCKERFILE'
FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      systemd systemd-sysv dbus curl ca-certificates busybox libcap2-bin >/dev/null \
 && systemctl mask systemd-resolved.service systemd-timesyncd.service getty.target console-getty.service >/dev/null 2>&1 || true
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
DOCKERFILE
echo "== image (ubuntu:24.04 + systemd)"
docker build -q --label "$label" -t "$img" "$work" >/dev/null
docker run -d --name "$name" --label "$label" --privileged --cgroupns=private \
  --tmpfs /run --tmpfs /run/lock "$img" >/dev/null
c() { docker exec "$name" "$@"; }
ci() { docker exec -i "$name" "$@"; }
for _ in $(seq 1 60); do
  s="$(c systemctl is-system-running 2>/dev/null || true)"
  case "$s" in running|degraded) break ;; esac
  sleep 1
done

echo "== install"
docker cp "$bin" "$name:/usr/local/bin/ployrix-gateway"
docker cp "$here/deploy/systemd/ployrix-gateway.service" "$name:/etc/systemd/system/"
c mkdir -p /etc/ployrix-gateway /srv/a /srv/b
c sh -c 'echo backend-a > /srv/a/index.html; echo backend-b > /srv/b/index.html'
c systemd-run --unit backend-a --quiet busybox httpd -f -p 127.0.0.1:8080 -h /srv/a
c systemd-run --unit backend-b --quiet busybox httpd -f -p 127.0.0.1:8081 -h /srv/b
doc() { # revision backend-port
  printf '{"version":1,"revision":"%s","listeners":[{"name":"web","address":"0.0.0.0:80","protocol":"http"}],"upstreams":[{"id":"app","tenant":"me","targets":[{"address":"127.0.0.1:%s"}]}],"routes":[{"id":"site","tenant":"me","listeners":["web"],"hosts":["*"],"action":{"type":"forward","upstream":"app"}}]}' "$1" "$2"
}
doc one 8080 | ci sh -c 'cat > /etc/ployrix-gateway/gateway.json'
c /usr/local/bin/ployrix-gateway --check-config /etc/ployrix-gateway/gateway.json >/dev/null || fail "check-config"
c systemctl daemon-reload
c systemctl enable --now ployrix-gateway >/dev/null 2>&1 || fail "start"
get() { c curl -fsS --max-time 3 http://127.0.0.1/ 2>/dev/null || true; }
wait_for() { for _ in $(seq 1 50); do [[ "$(get)" == "$1" ]] && return 0; sleep 0.2; done; return 1; }
wait_for backend-a || fail "no traffic to backend-a through port 80"
echo "ok: started; port 80 served"

pid="$(c systemctl show -p MainPID --value ployrix-gateway)"
user="$(c ps -o user= -p "$pid" | tr -d ' ')"
[[ "$user" != root ]] || fail "runs as root"
capeff="$(c sh -c "grep CapEff /proc/$pid/status" | awk '{print $2}')"
[[ "$capeff" == "0000000000000400" ]] || fail "effective capabilities $capeff, want only CAP_NET_BIND_SERVICE"
c sh -c "test -d /var/lib/private/ployrix-gateway" || fail "no private state directory"
echo "ok: DynamicUser ($user), CapEff=$capeff (NET_BIND_SERVICE only)"

log=/var/log/ployrix-gateway/access.log
for _ in $(seq 1 20); do c grep -qF '"RequestPath":"/"' "$log" 2>/dev/null && break; sleep 0.5; done
c grep -qF '"RequestPath":"/"' "$log" || fail "no request in $log"
[[ "$(c stat -c %a "$log")" == 600 ]] || fail "$log has mode $(c stat -c %a "$log"), want 600"
if c journalctl -u ployrix-gateway --no-pager | grep -F >/dev/null '"target":"access"'; then fail "requests are in the journal too"; fi
echo "ok: requests are in $log, not in the journal"

doc two 8081 | ci sh -c 'cat > /etc/ployrix-gateway/gateway.json'
c systemctl reload ployrix-gateway
wait_for backend-b || fail "reload did not switch to backend-b"
[[ "$(c systemctl show -p MainPID --value ployrix-gateway)" == "$pid" ]] || fail "reload restarted the process"
echo "ok: reload applied without a restart"

c sh -c 'echo "{ broken" > /etc/ployrix-gateway/gateway.json'
c systemctl reload ployrix-gateway
sleep 1
[[ "$(get)" == backend-b ]] || fail "a broken reload changed traffic"
c systemctl restart ployrix-gateway || fail "restart with a broken file"
wait_for backend-b || fail "restart with a broken file did not serve the last known good document"
echo "ok: broken file kept the running document; restart served the last known good one"

c systemctl stop ployrix-gateway
result="$(c systemctl show -p Result --value ployrix-gateway)"
[[ "$result" == success ]] || fail "stop result $result"
c journalctl -u ployrix-gateway --no-pager | grep draining >/dev/null || fail "no drain on stop"
echo "ok: stop drained, result=$result"

score="$(c systemd-analyze security ployrix-gateway --no-pager 2>/dev/null | tail -1)"
echo "systemd-analyze security: $score"
echo "== passed"
