#!/usr/bin/env bash
# Memory shedding against a real cgroup v2 limit (G-PROT-03,
# docs/CONFIGURATION.md "limits.memory_shedding").
#
# Runs the gateway image in a container limited to 64 MiB and checks that
#  1. the sampler reads the cgroup's limit (gateway_memory_limit_bytes is
#     the container's 64 MiB) and serves while use is under the marks;
#  2. with watermarks below the gateway's own working set it sheds: proxied
#     requests get 503 + Retry-After, the admin API still answers.
#
# Usage: scripts/memory-shedding-docker.sh [gateway-image]
#   default image: ployrix-gateway:dev; the backend comes from
#   ployrix-gateway-bench:dev, probes from alpine 3 pinned by digest
#   (the image this was last run with; `docker pull` it by that digest
#   first if it is not present).
# Resources are labelled with a run id and removed on exit.
set -euo pipefail
image="${1:-ployrix-gateway:dev}"
alpine="alpine:3@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc"
run="gwmem-$(date +%s)"
label="dev.ployrix.gateway-test=$run"
work="$(mktemp -d)"
cleanup() {
  ids=$(docker ps -aq --filter "label=$label")
  [ -n "$ids" ] && docker rm -f $ids >/dev/null
  docker network rm "$run" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

docker network create --label "$label" "$run" >/dev/null
docker run -d --label "$label" --name "$run-backend" --network "$run" \
  ployrix-gateway-bench:dev /bench-backend 0.0.0.0:8080 >/dev/null

# A throwaway token: a plain admin listener beyond loopback needs one.
token="$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')"
printf '%s' "$token" >"$work/token"
probe() { # url [host] -> status line or body
  docker run --rm --label "$label" --network "$run" "$alpine" \
    wget -q -S -O - --header "Authorization: Bearer $token" ${2:+--header "Host: $2"} "$1" 2>&1 || true
}

gateway() { # name high low
  cat >"$work/$1.json" <<JSON
{"version":1,
 "limits":{"memory_shedding":{"high_percent":$2,"low_percent":$3,"interval_ms":200}},
 "listeners":[{"name":"web","address":"0.0.0.0:8000","protocol":"http"}],
 "upstreams":[{"id":"u","tenant":"t","targets":[{"address":"$run-backend:8080"}]}],
 "routes":[{"id":"r","tenant":"t","listeners":["web"],"hosts":["mem.test"],
            "action":{"type":"forward","upstream":"u"}}]}
JSON
  chmod 0644 "$work/$1.json" "$work/token"
  docker run -d --label "$label" --name "$run-$1" --network "$run" --memory 64m \
    -v "$work/$1.json:/etc/ployrix-gateway/gateway.json:ro" \
    -v "$work/token:/etc/ployrix-gateway/admin-token:ro" "$image" \
    --config /etc/ployrix-gateway/gateway.json --admin 0.0.0.0:9901 \
    --admin-token-file /etc/ployrix-gateway/admin-token >/dev/null
  for _ in $(seq 1 50); do
    probe "http://$run-$1:9901/healthz" | grep "200" >/dev/null && break
    sleep 0.2
  done
  sleep 1 # a few samples
}

metric() { # container name
  probe "http://$run-$1:9901/metrics" | awk -v m="$2" '$1==m {print $2}'
}

gateway calm 95 90
limit=$(metric calm gateway_memory_limit_bytes)
used=$(metric calm gateway_memory_used_bytes)
[ "$limit" = "67108864" ] || fail "limit read from the cgroup: got '$limit', want 67108864"
[ -n "$used" ] && [ "$used" -gt 0 ] || fail "no memory use reported"
[ "$(metric calm gateway_memory_shedding)" = "0" ] || fail "shedding without pressure"
probe "http://$run-calm:8000/" mem.test | grep "HTTP/1.1 200" >/dev/null || fail "not served while calm"
echo "calm: limit $limit bytes, working set $used bytes, serving"

gateway tight 2 1
[ "$(metric tight gateway_memory_shedding)" = "1" ] || fail "not shedding at $(metric tight gateway_memory_used_bytes) of 64 MiB with a 2 % mark"
# Raw HTTP: busybox wget hides the headers of an error response.
out=$(docker run --rm --label "$label" --network "$run" "$alpine" sh -c \
  "printf 'GET / HTTP/1.1\\r\\nHost: mem.test\\r\\nConnection: close\\r\\n\\r\\n' | nc -w 3 $run-tight 8000" 2>&1 || true)
echo "$out" | grep "HTTP/1.1 503" >/dev/null || fail "request not shed: $out"
echo "$out" | grep -i "Retry-After: 1" >/dev/null || fail "no Retry-After: $out"
probe "http://$run-tight:9901/healthz" | grep "200" >/dev/null || fail "admin API refused while shedding"
echo "tight: shedding, 503 + Retry-After, admin API answers"
echo "PASS"
