#!/usr/bin/env bash
# Reproducible HTTP proxy benchmark on one Docker host (docs/BENCHMARKS.md).
#
# Every proxy gets the same job: route Host "bench.test" on :8000 to one
# fixed-response backend by IP, HTTP/1.1 keep-alive upstream, access logs
# off, 2 CPUs. The load generator (4 CPUs) runs closed-loop keep-alive
# connections and validates 200 OK + 13-byte payloads. Proxy start order
# rotates every round so host drift hits every proxy symmetrically.
#
# Usage: scripts/bench.sh [connections] [seconds] [rounds] [proxies...]
#   defaults: 64 15 3  direct ployrix-gateway traefik nginx caddy
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
conns="${1:-64}"; secs="${2:-15}"; rounds="${3:-3}"; shift $(( $# > 3 ? 3 : $# ))
proxies=("${@:-direct ployrix-gateway traefik nginx caddy}")
[ ${#proxies[@]} -eq 1 ] && read -r -a proxies <<<"${proxies[0]}"
TRAEFIK_IMAGE="${TRAEFIK_IMAGE:-traefik:v3.5@sha256:16acb89c6db341182970d6fdafece31303b0a380a8ed7aa51682e225229bf1d2}"
NGINX_IMAGE="${NGINX_IMAGE:-nginx:stable-alpine}"
CADDY_IMAGE="${CADDY_IMAGE:-caddy:2-alpine}"
CG_IMAGE="${CG_IMAGE:-busybox:1.37}"
run="gwbench-$(date +%s)"
label="dev.ployrix.gateway-bench=$run"
work="$(mktemp -d)"
out="$here/bench/results/$(date +%Y-%m-%d)-$run.jsonl"
mkdir -p "$here/bench/results"
. "$here/scripts/bench-record.sh"

cleanup() {
  ids=$(docker ps -aq --filter "label=$label")
  [ -n "$ids" ] && docker rm -f $ids >/dev/null
  docker network rm "$run" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

docker network create --label "$label" "$run" >/dev/null
net_opts=(--ulimit nofile=65535:65535 --sysctl "net.ipv4.ip_local_port_range=10240 65535")
docker run -d --label "$label" --name "$run-backend" --network "$run" --cpus 2 \
  "${net_opts[@]}" ployrix-gateway-bench:dev /bench-backend 0.0.0.0:8080 >/dev/null
backend_ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$run\").IPAddress}}" "$run-backend")

# When the client OS is macOS (Docker VM), read the Linux VM's cgroupv2 tree
# through one passive read-only reader container so CPU and peak RSS are exact.
cg_helper=""
if [ ! -d /sys/fs/cgroup ] && docker image inspect "$CG_IMAGE" >/dev/null 2>&1; then
  if docker run -d --label "$label" --name "$run-cg" -v /sys/fs/cgroup:/cg:ro \
    "$CG_IMAGE" sleep 86400 >/dev/null 2>&1; then
    cg_helper="$run-cg"
  fi
fi

cat >"$work/gateway.json" <<JSON
{"version":1,
 "limits":{"max_connections_per_client":0},
 "listeners":[{"name":"web","address":"0.0.0.0:8000","protocol":"http"}],
 "upstreams":[{"id":"u","tenant":"bench","targets":[{"address":"$backend_ip:8080"}]}],
 "routes":[{"id":"r","tenant":"bench","listeners":["web"],"hosts":["bench.test"],
            "action":{"type":"forward","upstream":"u"}}]}
JSON
cat >"$work/traefik.yml" <<YML
http:
  routers:
    r: {rule: "Host(\`bench.test\`)", entryPoints: [web], service: s}
  services:
    s: {loadBalancer: {servers: [{url: "http://$backend_ip:8080"}]}}
YML
cat >"$work/nginx.conf" <<NGX
worker_processes 2;
worker_rlimit_nofile 65535;
events { worker_connections 8192; }
http {
  access_log off;
  keepalive_requests 1000000;
  upstream backend { server $backend_ip:8080; keepalive 512; }
  server {
    listen 8000 backlog=4096; server_name bench.test;
    location / { proxy_pass http://backend; proxy_http_version 1.1; proxy_set_header Connection ""; }
  }
}
NGX
cat >"$work/Caddyfile" <<CDY
{
  admin off
  auto_https off
}
http://bench.test:8000 {
  reverse_proxy $backend_ip:8080
}
CDY
chmod 0644 "$work"/*

cname() { local n="${1//[:%.]/-}"; echo "$run-$n"; }

start_proxy() {
  local name cpus=2 spec="$1"
  name=$(cname "$1")
  if [[ "$spec" == *%* ]]; then cpus="${spec##*%}"; spec="${spec%\%*}"; fi
  [[ "$cpus" =~ ^[0-9]+(\.[0-9]+)?$ ]] || { echo "bad CPU quota in $1" >&2; exit 1; }
  set -- "$spec"
  case "$1" in
    direct) echo "$backend_ip:8080"; return ;;
    ployrix-gateway|ployrix-gateway:*)
        local img="ployrix-gateway:dev"; [[ "$1" == *:* ]] && img="$1"
        docker run -d --label "$label" --name "$name" --network "$run" --cpus "$cpus" "${net_opts[@]}" \
        -e RUST_LOG=warn -v "$work/gateway.json:/etc/ployrix-gateway/gateway.json:ro" \
        --entrypoint /ployrix-gateway "$img" --config /etc/ployrix-gateway/gateway.json >/dev/null ;;
    traefik) docker run -d --label "$label" --name "$name" --network "$run" --cpus "$cpus" "${net_opts[@]}" \
        -v "$work/traefik.yml:/etc/traefik/dyn.yml:ro" "$TRAEFIK_IMAGE" \
        --entrypoints.web.address=:8000 --providers.file.filename=/etc/traefik/dyn.yml \
        --log.level=ERROR >/dev/null ;;
    nginx) docker run -d --label "$label" --name "$name" --network "$run" --cpus "$cpus" "${net_opts[@]}" \
        -v "$work/nginx.conf:/etc/nginx/nginx.conf:ro" "$NGINX_IMAGE" >/dev/null ;;
    caddy) docker run -d --label "$label" --name "$name" --network "$run" --cpus "$cpus" "${net_opts[@]}" \
        -v "$work/Caddyfile:/etc/caddy/Caddyfile:ro" "$CADDY_IMAGE" >/dev/null ;;
    *) echo "unknown proxy $1" >&2; exit 1 ;;
  esac
  local ip
  ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$run\").IPAddress}}" "$name")
  echo "$ip:8000"
}

cg_read() { # container relpath
  local id f
  id=$(docker inspect -f '{{.Id}}' "$1" 2>/dev/null) || return 0
  if [ -n "$cg_helper" ]; then
    docker exec "$cg_helper" sh -c "for d in /cg/docker/$id /cg/system.slice/docker-$id.scope; do [ -r \"\$d/$2\" ] && { cat \"\$d/$2\"; exit 0; }; done" 2>/dev/null || true
    return 0
  fi
  for f in "/sys/fs/cgroup/system.slice/docker-$id.scope/$2" "/sys/fs/cgroup/docker/$id/$2"; do
    [ -r "$f" ] && { cat "$f"; return 0; }
  done
  return 0
}

cpu_usec() {
  cg_read "$1" cpu.stat | awk '$1 == "usage_usec" {print $2}'
}

mem_mib() { # container file(memory.current|memory.peak)
  cg_read "$1" "$2" | awk '$1 ~ /^[0-9]+$/ {printf "%.2f", $1 / 1048576}'
}

loadgen() { # addr conns secs warmup
  docker run --rm --label "$label" --network "$run" --cpus 4 "${net_opts[@]}" \
    -e LOADGEN_EXPECT_BYTES=13 \
    ployrix-gateway-bench:dev \
    /loadgen "$1" bench.test / "$2" "$3" "$4"
}

np=${#proxies[@]}
for r in $(seq 1 "$rounds"); do
  for step in $(seq 0 $((np - 1))); do
    p="${proxies[$(( (r - 1 + step) % np ))]}"
    addr=$(start_proxy "$p")
    ready=0
    for _ in $(seq 1 50); do
      if loadgen "$addr" 1 1 0 2>/dev/null | grep '"errors":0' >/dev/null; then ready=1; break; fi
      sleep 0.2
    done
    [ "$ready" -eq 1 ] || { echo "$p did not become ready on $addr" >&2; exit 1; }
    c=$(cname "$p")
    stats="$work/stats-${c#"$run-"}-$r"
    : >"$stats"
    idle_mib=null
    if [ "$p" != direct ]; then
      m_idle=$(mem_mib "$c" memory.current)
      [ -n "$m_idle" ] && idle_mib="$m_idle"
      ( while :; do docker stats --no-stream --format '{{.CPUPerc}} {{.MemUsage}}' "$c" >>"$stats" 2>/dev/null || break; done ) &
      sampler=$!
    fi
    before=""; [ "$p" != direct ] && before=$(cpu_usec "$c")
    result=$(loadgen "$addr" "$conns" "$secs" 3)
    cpu_per_req=null
    cg_peak=""
    if [ "$p" != direct ]; then
      after=$(cpu_usec "$c")
      cg_peak=$(mem_mib "$c" memory.peak)
      reqs=$(sed -n 's/.*"requests":\([0-9]*\).*/\1/p' <<<"$result")
      wreqs=$(sed -n 's/.*"warmup_requests":\([0-9]*\).*/\1/p' <<<"$result")
      if [ -n "$before" ] && [ -n "$after" ] && [ -n "$reqs" ]; then
        cpu_per_req=$(awk -v a="$after" -v b="$before" -v n="$((reqs + ${wreqs:-0}))" \
          'BEGIN { if (n > 0) printf "%.2f", (a - b) / n; else print "null" }')
      fi
      kill "$sampler" 2>/dev/null || true; wait "$sampler" 2>/dev/null || true
      docker rm -f "$c" >/dev/null
    fi
    cpu=$(awk '{gsub("%","",$1); if ($1+0 > 5) {s+=$1; n++}} END {printf "%.0f", (n? s/n : 0)}' "$stats")
    if [ -n "$cg_peak" ]; then
      mem="$cg_peak"
    else
      mem=$(awk '{v=$2; u=v; gsub(/[0-9.]/,"",u); gsub(/[A-Za-z]/,"",v);
                 m=(u=="GiB")?v*1024:(u=="KiB")?v/1024:v; if (m>max) max=m} END {printf "%.2f", max}' "$stats")
    fi
    if [ "$p" != direct ] && [ -n "$before" ] && [ -n "$after" ]; then
      cpu=$(awk -v a="$after" -v b="$before" -v t="$((secs + 3))" \
        'BEGIN { printf "%.1f", ((a - b) / (t * 1000000.0)) * 100.0 }')
    fi
    line=$(printf '{"round":%s,"proxy":"%s","cpu_pct":%s,"cpu_us_per_req":%s,"mem_idle_mib":%s,"mem_peak_mib":%s,"result":%s}' \
      "$r" "$p" "${cpu:-0}" "$cpu_per_req" "$idle_mib" "${mem:-0}" "$result")
    echo "$line" | tee -a "$out"
  done
done
record_run "$out" "$work" "$conns $secs $rounds ${proxies[*]}" ployrix-gateway:dev ployrix-gateway-bench:dev "$TRAEFIK_IMAGE" "$NGINX_IMAGE" "$CADDY_IMAGE"
echo "results: $out"
