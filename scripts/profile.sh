#!/usr/bin/env bash
# CPU profile of a proxy under the load of scripts/bench.sh (docs/BENCHMARKS.md).
#
# Same setup as bench.sh: one fixed-response backend (2 CPUs), the proxy
# (2 CPUs) routing Host "bench.test" on :8000 to it, the load generator
# (4 CPUs) with closed-loop keep-alive connections. While the load runs,
# `perf record -F 999 -g` samples the proxy's processes from the host.
#
# Usage: scripts/profile.sh [connections] [seconds] [target]
#   defaults: 64 15 ployrix-gateway
#   target: ployrix-gateway (a build with symbols and frame pointers, made
#   here unless PROFILE_BINARY names one) or nginx (NGINX_IMAGE; its
#   binary is stripped, so the profile shows libraries and the kernel).
# Needs: Linux, Docker, perf, root (or perf_event_paranoid <= 0).
# Writes bench/results/<date>-gwprof-<id>.{top.txt,folded.txt,summary.txt};
# containers and the network are labelled with the run id and removed on
# exit, nothing else is touched.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
conns="${1:-64}"; secs="${2:-15}"; target="${3:-ployrix-gateway}"
NGINX_IMAGE="${NGINX_IMAGE:-nginx:stable-alpine}"
command -v perf >/dev/null || { echo "perf is not installed" >&2; exit 1; }
[[ "$secs" =~ ^[0-9]+$ && "$conns" =~ ^[0-9]+$ ]] || { echo "connections and seconds are numbers" >&2; exit 1; }

case "$(uname -m)" in
  x86_64|amd64) triple=x86_64-unknown-linux-musl ;;
  arm64|aarch64) triple=aarch64-unknown-linux-musl ;;
  *) echo "unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac

if [ "$target" = ployrix-gateway ] && [ -z "${PROFILE_BINARY:-}" ]; then
  # The release profile with symbols (Cargo.toml `profiling`) and frame
  # pointers, in the toolchain of build-image.sh; its own target directory
  # so the release build's cache is kept.
  toolchain="${GATEWAY_TOOLCHAIN_IMAGE:-$(sed -n 's/^ARG RUST_IMAGE=//p' "$here/Dockerfile.source" | head -1)}"
  target_dir="${GATEWAY_PROFILING_TARGET:-$here/target/gateway-linux-profiling}"
  mkdir -p "$target_dir"
  features=""
  IFS=',' read -r -a wanted <<<"${GATEWAY_FEATURES:-}"
  for f in ${wanted[@]+"${wanted[@]}"}; do
    [[ "$f" =~ ^[a-z0-9-]+$ ]] || { echo "GATEWAY_FEATURES: bad feature '$f'" >&2; exit 1; }
    features="${features:+$features,}ployrix-gateway/$f"
  done
  docker run --rm --label dev.ployrix.gateway-build=1 \
    -v "$here":/src -v "$target_dir":/target \
    -v "${CARGO_HOME:-$HOME/.cargo}/registry":/usr/local/cargo/registry \
    -w /src -e CARGO_TARGET_DIR=/target -e CARGO_INCREMENTAL=0 \
    -e RUSTFLAGS="-C force-frame-pointers=yes" \
    "$toolchain" cargo build --profile profiling --locked --target "$triple" \
      -p ployrix-gateway ${features:+--features "$features"}
  PROFILE_BINARY="$target_dir/$triple/profiling/ployrix-gateway"
fi

run="gwprof-$(date +%s)"
label="dev.ployrix.gateway-bench=$run"
work="$(mktemp -d)"
base="$here/bench/results/$(date +%Y-%m-%d)-$run"
mkdir -p "$here/bench/results"
cleanup() {
  ids=$(docker ps -aq --filter "label=$label")
  [ -n "$ids" ] && docker rm -f $ids >/dev/null
  docker network rm "$run" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

docker network create --label "$label" "$run" >/dev/null
docker run -d --label "$label" --name "$run-backend" --network "$run" --cpus 2 \
  ployrix-gateway-bench:dev /bench-backend 0.0.0.0:8080 >/dev/null
ip_of() { docker inspect -f "{{(index .NetworkSettings.Networks \"$run\").IPAddress}}" "$1"; }
backend_ip=$(ip_of "$run-backend")

case "$target" in
  ployrix-gateway)
    cp "$PROFILE_BINARY" "$work/ployrix-gateway"
    chmod 0755 "$work/ployrix-gateway"
    cat >"$work/gateway.json" <<JSON
{"version":1,
 "limits":{"max_connections_per_client":0},
 "listeners":[{"name":"web","address":"0.0.0.0:8000","protocol":"http"}],
 "upstreams":[{"id":"u","tenant":"bench","targets":[{"address":"$backend_ip:8080"}]}],
 "routes":[{"id":"r","tenant":"bench","listeners":["web"],"hosts":["bench.test"],
            "action":{"type":"forward","upstream":"u"}}]}
JSON
    chmod 0644 "$work/gateway.json"
    docker run -d --label "$label" --name "$run-proxy" --network "$run" --cpus 2 \
      -e RUST_LOG=warn -v "$work/gateway.json:/etc/ployrix-gateway/gateway.json:ro" \
      -v "$work/ployrix-gateway:/ployrix-gateway:ro" \
      --entrypoint /ployrix-gateway ployrix-gateway:dev \
      --config /etc/ployrix-gateway/gateway.json >/dev/null ;;
  nginx)
    cat >"$work/nginx.conf" <<NGX
worker_processes 2;
events { worker_connections 4096; }
http {
  access_log off;
  keepalive_requests 1000000;
  upstream backend { server $backend_ip:8080; keepalive 128; }
  server {
    listen 8000; server_name bench.test;
    location / { proxy_pass http://backend; proxy_http_version 1.1; proxy_set_header Connection ""; }
  }
}
NGX
    chmod 0644 "$work/nginx.conf"
    docker run -d --label "$label" --name "$run-proxy" --network "$run" --cpus 2 \
      -v "$work/nginx.conf:/etc/nginx/nginx.conf:ro" "$NGINX_IMAGE" >/dev/null ;;
  *) echo "unknown target $target" >&2; exit 1 ;;
esac
addr="$(ip_of "$run-proxy"):8000"

loadgen() { # conns secs warmup
  docker run --rm --label "$label" --network "$run" --cpus 4 ployrix-gateway-bench:dev \
    /loadgen "$addr" bench.test / "$1" "$2" "$3"
}
for _ in $(seq 1 50); do
  if loadgen 1 1 0 2>/dev/null | grep -q '"errors":0'; then break; fi
  sleep 0.2
done

# Every process of the proxy's container, as host pids.
pids=$(docker top "$run-proxy" -eo pid | awk 'NR > 1 {print $1}' | paste -sd, -)
loadgen "$conns" "$secs" 3 >"$work/load.json" &
load=$!
sleep 4 # warm-up (3 s) and a margin
perf record -q -F 999 -g -p "$pids" -o "$work/perf.data" -- sleep $(( secs > 7 ? secs - 6 : 1 )) 2>/dev/null
# Then 3 s of counters: CPU time, context switches and every system call,
# for per-request figures (divide by the load's rate times 3).
perf stat -x, -e task-clock,context-switches,cpu-migrations -e 'syscalls:sys_enter_*' \
  -p "$pids" -o "$work/stat.csv" -- sleep 3 2>/dev/null || true
wait "$load"

# Reports while the container still runs, so perf finds the binary
# through /proc/<pid>/root. Failures of a report do not stop the others.
set +o pipefail
report() { perf report -i "$work/perf.data" --stdio -g none "$@" 2>/dev/null | grep -v '^#' | grep -v '^$'; }
{
  echo "# self time by symbol (--no-children)"
  report --no-children --sort symbol --percent-limit 0.2 | head -120
  echo
  echo "# time including callees by symbol (--children)"
  report --children --sort symbol --percent-limit 2 | head -120
} >"$base.top.txt"
# Folded stacks (root first), the form flame-graph tools read.
perf script -i "$work/perf.data" -F comm,ip,sym 2>/dev/null | awk '
  function flush() { if (n) { s = f[n]; for (i = n - 1; i >= 1; i--) s = s ";" f[i]; c[s]++ } n = 0 }
  /^[^ \t]/ { flush(); next }
  /^[ \t]*$/ { flush(); next }
  { line = $0; sub(/^[ \t]+[0-9a-f]+ /, "", line); sub(/\+0x[0-9a-f]+$/, "", line)
    gsub(/;/, ":", line); f[++n] = line }
  END { flush(); for (s in c) print c[s] "\t" s }' | sort -rn \
  | awk -F'\t' '{print $2, $1}' >"$base.folded.txt"
{
  echo "target $target, $conns connections, ${secs}s; perf -F 999 -g on pids $pids"
  echo "load $(cat "$work/load.json")"
  rps=$(sed -n 's/.*"rps":\([0-9.]*\).*/\1/p' "$work/load.json")
  echo "# per request over 3 s at ${rps} req/s (perf stat; task-clock in µs)"
  awk -F, -v rps="$rps" '$1 ~ /^[0-9.]+$/ && $1 > 0 && rps > 0 {
      v = $1 / (3 * rps); if ($3 == "task-clock") v = v * 1000
      printf "%10.3f  %s\n", v, $3 }' "$work/stat.csv" | sort -rn | head -25
  echo "# share by binary or library (dso)"
  report --no-children --sort dso | head -20
} >"$base.summary.txt"
[ -n "${KEEP_PERF_DATA:-}" ] && cp "$work/perf.data" "$base.perf.data"
cat "$base.summary.txt"
head -60 "$base.top.txt"
echo "profile: $base.{summary,top,folded}.txt"
