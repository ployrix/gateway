#!/usr/bin/env bash
# Soak test: steady keep-alive load through the gateway for N minutes while
# the configuration is reloaded (SIGHUP) every 20 seconds. Per minute it
# records throughput, latency, errors and the container's memory, so leaks
# and slow degradation show up as trends (docs/BENCHMARKS.md).
#
# Usage: scripts/soak.sh [minutes] [connections]   (defaults: 30 64)
# SOAK_TARGET_RPS=<n> holds the load at n requests per second over all
# connections: with many connections each one idles between requests, which
# exercises idle parking and resuming all the time.
# SOAK_GATEWAY_ENV=<NAME=value> sets one environment variable for the gateway.
# Images: ployrix-gateway:dev and ployrix-gateway-bench:dev (build-image.sh).
# Resources are labelled with a run id and removed on exit.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
minutes="${1:-30}"; conns="${2:-64}"
run="gwsoak-$(date +%s)"
label="dev.ployrix.gateway-bench=$run"
work="$(mktemp -d)"
out="$here/bench/results/$(date +%Y-%m-%d)-$run.jsonl"
mkdir -p "$here/bench/results"

cleanup() {
  [ -n "${reloader:-}" ] && kill "$reloader" 2>/dev/null || true
  ids=$(docker ps -aq --filter "label=$label")
  [ -n "$ids" ] && docker rm -f $ids >/dev/null
  docker network rm "$run" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

docker network create --label "$label" "$run" >/dev/null
docker run -d --ulimit nofile=65535:65535 --label "$label" --name "$run-backend" --network "$run" --cpus 2 \
  ployrix-gateway-bench:dev /bench-backend 0.0.0.0:8080 >/dev/null
backend_ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$run\").IPAddress}}" "$run-backend")

# Two documents that differ in a limit and a route; the reloader swaps them.
doc() { # max_requests_per_client extra_host
  cat <<JSON
{"version":1,"revision":"soak-$1",
 "limits":{"max_requests_per_client":$1,"max_connections_per_client":0},
 "listeners":[{"name":"web","address":"0.0.0.0:8000","protocol":"http"}],
 "upstreams":[{"id":"u","tenant":"bench","targets":[{"address":"$backend_ip:8080"}],
               "passive_health":{"max_failures":5,"ejection_seconds":5}}],
 "routes":[{"id":"r","tenant":"bench","listeners":["web"],"hosts":["bench.test"],
            "action":{"type":"forward","upstream":"u"}},
           {"id":"x","tenant":"bench","listeners":["web"],"hosts":["$2"],
            "action":{"type":"forward","upstream":"u"}}]}
JSON
}
mkdir -p "$work/cfg"
doc 0 a.test >"$work/cfg/gateway.json"
chmod -R a+rX "$work/cfg"
docker run -d --ulimit nofile=65535:65535 --label "$label" --name "$run-gw" --network "$run" --cpus 2 \
  -e RUST_LOG=warn ${SOAK_GATEWAY_ENV:+-e "$SOAK_GATEWAY_ENV"} -v "$work/cfg:/etc/ployrix-gateway:ro" \
  --entrypoint /ployrix-gateway ployrix-gateway:dev --config /etc/ployrix-gateway/gateway.json >/dev/null
gw_ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$run\").IPAddress}}" "$run-gw")

loadgen() { # conns secs warmup
  docker run --rm --ulimit nofile=65535:65535 --label "$label" --network "$run" --cpus 4 \
    ${SOAK_TARGET_RPS:+-e LOADGEN_TARGET_RPS="$SOAK_TARGET_RPS"} ployrix-gateway-bench:dev \
    /loadgen "$gw_ip:8000" bench.test / "$1" "$2" "$3"
}
for _ in $(seq 1 50); do
  if loadgen 1 1 0 2>/dev/null | grep -q '"errors":0'; then break; fi
  sleep 0.2
done

reloads=0
( n=0; while :; do
    sleep 20
    n=$((n + 1))
    if [ $((n % 2)) -eq 1 ]; then doc 100000 b.test; else doc 0 a.test; fi >"$work/cfg/gateway.json.tmp"
    mv "$work/cfg/gateway.json.tmp" "$work/cfg/gateway.json"
    chmod a+r "$work/cfg/gateway.json"
    docker kill --signal HUP "$run-gw" >/dev/null 2>&1 || break
  done ) &
reloader=$!

for m in $(seq 1 "$minutes"); do
  result=$(loadgen "$conns" 60 0)
  mem=$(docker stats --no-stream --format '{{.MemUsage}}' "$run-gw" | awk '{v=$1; u=v; gsub(/[0-9.]/,"",u); gsub(/[A-Za-z]/,"",v);
        printf "%.1f", (u=="GiB")?v*1024:(u=="KiB")?v/1024:v}')
  running=$(docker inspect -f '{{.State.Running}} {{.RestartCount}}' "$run-gw")
  line=$(printf '{"minute":%s,"mem_mib":%s,"gateway":"%s","result":%s}' "$m" "${mem:-0}" "$running" "$result")
  echo "$line" | tee -a "$out"
done
kill "$reloader" 2>/dev/null || true
docker logs "$run-gw" 2>&1 | { grep -ciE "panic|error" || true; } | sed 's/^/gateway log lines with panic or error: /'
echo "results: $out"
