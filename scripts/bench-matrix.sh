#!/usr/bin/env bash
# Fair multi-profile benchmark harness comparing Ployrix Gateway, NGINX Open Source,
# and Traefik Proxy under equivalent capabilities and resource budgets.
#
# Profiles & workloads (`--profile <name>`):
#   minimal         Profile A: Minimal HTTP/1.1 reverse proxy (13 B keep-alive)
#   short-lived     Profile A: Short-lived HTTP/1.1 (`Connection: close`, 13 B)
#   body-4k         Profile A: Medium response body (4,096 B keep-alive)
#   body-256k       Profile A: Large response body (262,144 B keep-alive)
#   streaming       Profile A: Chunked streaming response (8 x 1,024 B = 8,192 B)
#   equal-rps       Profile A: Equal-throughput resource efficiency (`--target-rps`)
#   prod            Profile B: Production-equivalent (2 backends RR, access log,
#                              X-Forwarded-*, security headers, explicit timeouts)
#   tls-h1          Profile C: HTTPS TLS 1.3/1.2 -> HTTP/1.1 upstream (HTTP/1.1 client)
#   tls-h2          Profile C: HTTPS TLS 1.3/1.2 -> HTTP/1.1 upstream (HTTP/2 client)
#   tls-h2-256k     Profile C: the same with large answers (262,144 B)
#   tls-short       Profile C: Short-lived HTTPS handshakes (`Connection: close`)
#   security        Profile D: Security-enabled (per-IP rate limiter + security headers
#                              + body size limit + strict path/host validation)
#   cache-hit       Profile E: HTTP response cache HIT (`/cached`, 64 B)
#   websocket       Profile E: RFC 6455 WebSocket upgrade + binary frame echo (`/ws`)
#   dynamic-reload  Profile E: Live configuration reload every 1s under active load
#   slow            Profile A: Slow upstream (`/slow`, 13 B after BENCH_SLOW_MS, default 50 ms)
#
# Upstream concurrency (the plain HTTP profiles: minimal, short-lived, slow and
# the others sharing their configuration): BENCH_GW_PROTECTION sets the
# gateway's `limits.protection` (off|standard|adaptive); BENCH_GW_UPSTREAM_LIMITS
# is a JSON object for the upstream's `limits` (e.g. {"max_connections":512,
# "max_queue":8192,"queue_timeout_ms":10000}); BENCH_NGINX_SERVER_OPTS is
# appended to NGINX's upstream `server` line (e.g. max_conns=512).
#
# Usage:
#   scripts/bench-matrix.sh --profile <name> [--conns N] [--secs S] [--rounds R] \
#     [--warmup W] [--target-rps RATE] [--tag TAG] [proxies...]
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
profile="minimal"
conns=64
secs=10
rounds=3
warmup=2
target_rps=""
run_tag=""
proxies=()

while [ $# -gt 0 ]; do
  case "$1" in
    --profile) profile="$2"; shift 2 ;;
    --conns) conns="$2"; shift 2 ;;
    --secs) secs="$2"; shift 2 ;;
    --rounds) rounds="$2"; shift 2 ;;
    --warmup) warmup="$2"; shift 2 ;;
    --target-rps) target_rps="$2"; shift 2 ;;
    --tag) run_tag="$2"; shift 2 ;;
    *) proxies+=("$1"); shift ;;
  esac
done

if [ ${#proxies[@]} -eq 0 ]; then
  case "$profile" in
    cache-hit) proxies=(ployrix-gateway nginx) ;;
    *) proxies=(ployrix-gateway nginx traefik) ;;
  esac
fi

# What a proxy cannot do without a plugin is not measured.
for p in "${proxies[@]}"; do
  case "$profile/$p" in
    security/caddy) echo "caddy has no rate limiter built in: not part of the security profile" >&2; exit 2 ;;
    cache-hit/caddy | cache-hit/traefik) echo "$p has no response cache built in: not part of the cache-hit profile" >&2; exit 2 ;;
  esac
done

TRAEFIK_IMAGE="${TRAEFIK_IMAGE:-traefik:v3.5@sha256:16acb89c6db341182970d6fdafece31303b0a380a8ed7aa51682e225229bf1d2}"
NGINX_IMAGE="${NGINX_IMAGE:-nginx:stable-alpine}"
CADDY_IMAGE="${CADDY_IMAGE:-caddy:2-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0}"
CG_IMAGE="${CG_IMAGE:-busybox:1.37}"
run="gwmat-${profile}-${conns}c-$(date +%s)"
[ -n "$run_tag" ] && run="gwmat-${run_tag}-${profile}-${conns}c-$(date +%s)"
label="dev.ployrix.gateway-bench=$run"
work="$(mktemp -d)"
out="$here/bench/results/$(date +%Y-%m-%d)-$run.jsonl"
mkdir -p "$here/bench/results" "$work/certs"
. "$here/scripts/bench-record.sh"

# The proxy's CPUs. NGINX gets a worker for each, as its manual has it, and
# so do Traefik and Caddy: Go does not look at a container's limit and would
# start a thread for every CPU of the host.
proxy_workers=2
if [ -n "${BENCH_PROXY_CPUSET:-}" ]; then
  proxy_workers=$(awk -F, '{c=0; for(i=1;i<=NF;i++){split($i,r,"-"); c+= (r[2]==""?1:r[2]-r[1]+1)} print c}' <<<"$BENCH_PROXY_CPUSET")
fi
# The same room for everybody's access log: a full one is no longer written.
tmp_room=128m
[ "$profile" = prod ] && tmp_room=3g

# Extra environment for the gateway container: BENCH_GATEWAY_ENV="A=1 B=2".
gw_env=()
for kv in ${BENCH_GATEWAY_ENV:-}; do gw_env+=(-e "$kv"); done

cleanup() {
  ids=$(docker ps -aq --filter "label=$label")
  [ -n "$ids" ] && docker rm -f $ids >/dev/null 2>&1 || true
  docker network rm "$run" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

# CPU placement: --cpus limits by default; on a dedicated host pin each
# role to its own cores (BENCH_{PROXY,BACKEND,LOADGEN}_CPUSET, e.g. 0 / 1 /
# 2-3) so the roles never share a core.
cpu_opts() { # role default-cpus
  local set_var="BENCH_${1}_CPUSET" cpus_var="BENCH_${1}_CPUS"
  if [ -n "${!set_var:-}" ]; then
    local n; n=$(awk -F, '{c=0; for(i=1;i<=NF;i++){split($i,r,"-"); c+= (r[2]==""?1:r[2]-r[1]+1)} print c}' <<<"${!set_var}")
    printf '%s\n' --cpuset-cpus "${!set_var}" --cpus "$n"
  else
    printf '%s\n' --cpus "${!cpus_var:-$2}"
  fi
}
# No `mapfile`: macOS still ships bash 3.2.
backend_cpu=(); while IFS= read -r o; do backend_cpu+=("$o"); done < <(cpu_opts BACKEND 2)
loadgen_cpu=(); while IFS= read -r o; do loadgen_cpu+=("$o"); done < <(cpu_opts LOADGEN 4)
docker network create --label "$label" "$run" >/dev/null
net_opts=(--ulimit nofile=65535:65535 --sysctl "net.ipv4.ip_local_port_range=10240 65535")
docker run -d --label "$label" --name "$run-backend1" --network "$run" "${backend_cpu[@]}" \
  "${net_opts[@]}" ployrix-gateway-bench:dev /bench-backend 0.0.0.0:8080 >/dev/null
b1_ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$run\").IPAddress}}" "$run-backend1")
b2_ip="$b1_ip"
if [ "$profile" = "prod" ]; then
  docker run -d --label "$label" --name "$run-backend2" --network "$run" "${backend_cpu[@]}" \
    "${net_opts[@]}" ployrix-gateway-bench:dev /bench-backend 0.0.0.0:8080 >/dev/null
  b2_ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$run\").IPAddress}}" "$run-backend2")
fi

# Generate ECDSA P-256 CA + leaf certificate when running TLS profiles.
use_tls=0
case "$profile" in
  tls-h1|tls-h2|tls-h2-256k|tls-short)
    use_tls=1
    # As the invoking user: on a Linux host the folder is not writable by the
    # image's unprivileged account (Docker Desktop hides this).
    docker run --rm --label "$label" --user "$(id -u):$(id -g)" -v "$work/certs:/certs" \
      ployrix-gateway-bench:dev /bench-backend --gen-cert /certs bench.test
    chmod 0644 "$work/certs"/*.pem
    ;;
esac

cg_helper=""
if [ ! -d /sys/fs/cgroup ] && docker image inspect "$CG_IMAGE" >/dev/null 2>&1; then
  if docker run -d --label "$label" --name "$run-cg" -v /sys/fs/cgroup:/cg:ro \
    "$CG_IMAGE" sleep 86400 >/dev/null 2>&1; then
    cg_helper="$run-cg"
  fi
fi

req_path="/"
expect_bytes="13"
lg_proto="h1"
lg_close="0"
lg_ws="0"
proxy_port="8000"
gw_access_flag=""

case "$profile" in
  minimal|short-lived|equal-rps|dynamic-reload)
    req_path="/"; expect_bytes="13"
    [ "$profile" = "short-lived" ] && lg_close="1"
    [ "$profile" = "equal-rps" ] && : "${target_rps:=25000}"
    ;;
  body-4k) req_path="/4k"; expect_bytes="4096" ;;
  body-256k) req_path="/256k"; expect_bytes="262144" ;;
  streaming) req_path="/stream"; expect_bytes="8192" ;;
  prod) req_path="/"; expect_bytes="13"; gw_access_flag="--access-log-file /tmp/access.log" ;;
  tls-h1) req_path="/"; expect_bytes="13"; proxy_port="8443"; lg_proto="h1" ;;
  tls-h2) req_path="/"; expect_bytes="13"; proxy_port="8443"; lg_proto="h2" ;;
  tls-h2-256k) req_path="/256k"; expect_bytes="262144"; proxy_port="8443"; lg_proto="h2" ;;
  tls-short) req_path="/"; expect_bytes="13"; proxy_port="8443"; lg_proto="h1"; lg_close="1" ;;
  security) req_path="/"; expect_bytes="13" ;;
  cache-hit) req_path="/cached"; expect_bytes="64" ;;
  websocket) req_path="/ws"; expect_bytes="16"; lg_ws="1" ;;
  slow) req_path="/slow"; expect_bytes="13" ;;
  *) echo "unknown profile: $profile" >&2; exit 2 ;;
esac

gw_protection="" gw_up_limits="" ngx_server_opts=""
if [ -n "${BENCH_GW_PROTECTION:-}" ]; then
  [[ "$BENCH_GW_PROTECTION" =~ ^(off|standard|adaptive)$ ]] || { echo "BENCH_GW_PROTECTION: off|standard|adaptive" >&2; exit 2; }
  gw_protection=",\"protection\":\"$BENCH_GW_PROTECTION\""
fi
if [ -n "${BENCH_GW_UPSTREAM_LIMITS:-}" ]; then
  [[ "$BENCH_GW_UPSTREAM_LIMITS" =~ ^\{[a-z_0-9\":,\ ]*\}$ ]] || { echo "BENCH_GW_UPSTREAM_LIMITS: a flat JSON object" >&2; exit 2; }
  gw_up_limits=",\"limits\":$BENCH_GW_UPSTREAM_LIMITS"
fi
if [ -n "${BENCH_NGINX_SERVER_OPTS:-}" ]; then
  [[ "$BENCH_NGINX_SERVER_OPTS" =~ ^[a-z_0-9=\ ]+$ ]] || { echo "BENCH_NGINX_SERVER_OPTS: nginx server parameters" >&2; exit 2; }
  ngx_server_opts=" $BENCH_NGINX_SERVER_OPTS"
fi

write_configs() {
  case "$profile" in
    minimal|short-lived|body-4k|body-256k|streaming|equal-rps|websocket|dynamic-reload|slow)
      cat >"$work/gateway.json" <<JSON
{"version":1,"revision":"rev-a",
 "limits":{"max_connections_per_client":0${gw_protection}},
 "listeners":[{"name":"web","address":"0.0.0.0:8000","protocol":"http"}],
 "upstreams":[{"id":"u","tenant":"bench","targets":[{"address":"$b1_ip:8080"}]${gw_up_limits}}],
 "routes":[{"id":"r","tenant":"bench","listeners":["web"],"hosts":["bench.test"],
            "action":{"type":"forward","upstream":"u"}}]}
JSON
      cat >"$work/gateway-alt.json" <<JSON
{"version":1,"revision":"rev-b",
 "limits":{"max_connections_per_client":0},
 "listeners":[{"name":"web","address":"0.0.0.0:8000","protocol":"http"}],
 "upstreams":[{"id":"u","tenant":"bench","targets":[{"address":"$b1_ip:8080"}]}],
 "routes":[{"id":"r","tenant":"bench","listeners":["web"],"hosts":["bench.test"],
            "action":{"type":"forward","upstream":"u"}},
           {"id":"canary","tenant":"bench","listeners":["web"],"hosts":["canary.bench.test"],
            "action":{"type":"respond","status":204}}]}
JSON
      cat >"$work/nginx.conf" <<NGX
worker_processes $proxy_workers;
worker_rlimit_nofile 65535;
events { worker_connections 8192; }
http {
  access_log off;
  keepalive_requests 1000000;
  map \$http_upgrade \$connection_upgrade { default upgrade; '' ''; }
  upstream backend { server $b1_ip:8080${ngx_server_opts}; keepalive 512; }
  server {
    listen 8000 backlog=4096; server_name bench.test;
    location / {
      proxy_pass http://backend;
      proxy_http_version 1.1;
      proxy_set_header Upgrade \$http_upgrade;
      proxy_set_header Connection \$connection_upgrade;
    }
  }
}
NGX
      cat >"$work/traefik.yml" <<YML
http:
  routers:
    r: {rule: "Host(\`bench.test\`)", entryPoints: [web], service: s}
  services:
    s: {loadBalancer: {servers: [{url: "http://$b1_ip:8080"}]}}
YML
      cat >"$work/traefik-alt.yml" <<YML
http:
  routers:
    r: {rule: "Host(\`bench.test\`)", entryPoints: [web], service: s}
    r2: {rule: "Host(\`canary.bench.test\`)", entryPoints: [web], service: s}
  services:
    s: {loadBalancer: {servers: [{url: "http://$b1_ip:8080"}]}}
YML
      cat >"$work/Caddyfile" <<CAD
{
  auto_https off
  admin off
  log {
    level ERROR
  }
}
http://bench.test:8000 {
  reverse_proxy $b1_ip:8080 {
    transport http {
      keepalive_idle_conns_per_host 512
    }
  }
}
CAD
      cat >"$work/Caddyfile-alt" <<CAD
{
  auto_https off
  admin 127.0.0.1:2019
  log {
    level ERROR
  }
}
http://bench.test:8000 {
  reverse_proxy $b1_ip:8080 {
    transport http {
      keepalive_idle_conns_per_host 512
    }
  }
}
http://canary.bench.test:8000 {
  reverse_proxy $b1_ip:8080 {
    transport http {
      keepalive_idle_conns_per_host 512
    }
  }
}
CAD
      if [ "$profile" = "dynamic-reload" ]; then
        cat >"$work/Caddyfile" <<CAD
{
  auto_https off
  admin 127.0.0.1:2019
  log {
    level ERROR
  }
}
http://bench.test:8000 {
  reverse_proxy $b1_ip:8080 {
    transport http {
      keepalive_idle_conns_per_host 512
    }
  }
}
CAD
      fi
      ;;
    prod)
      cat >"$work/gateway.json" <<JSON
{"version":1,
 "limits":{"max_connections_per_client":0},
 "listeners":[{"name":"web","address":"0.0.0.0:8000","protocol":"http"}],
 "upstreams":[{"id":"u","tenant":"bench","balancing":"round_robin",
               "timeouts":{"connect_ms":5000,"response_header_ms":30000},
               "targets":[{"address":"$b1_ip:8080"},{"address":"$b2_ip:8080"}]}],
 "routes":[{"id":"r","tenant":"bench","listeners":["web"],"hosts":["bench.test"],
            "middlewares":{"security_headers":{"profile":"custom","content_type_options":true,"frame_options":"deny","referrer_policy":"strict-origin-when-cross-origin"}},
            "action":{"type":"forward","upstream":"u"}}]}
JSON
      cat >"$work/nginx.conf" <<NGX
worker_processes $proxy_workers;
worker_rlimit_nofile 65535;
events { worker_connections 8192; }
http {
  access_log /tmp/access.log combined buffer=256k flush=1s;
  keepalive_requests 1000000;
  upstream backend {
    server $b1_ip:8080;
    server $b2_ip:8080;
    keepalive 512;
  }
  server {
    listen 8000 backlog=4096; server_name bench.test;
    proxy_connect_timeout 5s;
    proxy_read_timeout 30s;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    location / {
      proxy_pass http://backend;
      proxy_http_version 1.1;
      proxy_set_header Connection "";
      proxy_set_header Host \$host;
      proxy_set_header X-Real-IP \$remote_addr;
      proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
      proxy_set_header X-Forwarded-Proto \$scheme;
      proxy_set_header X-Forwarded-Host \$host;
    }
  }
}
NGX
      cat >"$work/traefik.yml" <<YML
http:
  middlewares:
    sec:
      headers:
        contentTypeNosniff: true
        frameDeny: true
        referrerPolicy: "strict-origin-when-cross-origin"
  routers:
    r: {rule: "Host(\`bench.test\`)", entryPoints: [web], middlewares: [sec], service: s}
  services:
    s:
      loadBalancer:
        servers:
          - {url: "http://$b1_ip:8080"}
          - {url: "http://$b2_ip:8080"}
YML
      cat >"$work/Caddyfile" <<CAD
{
  auto_https off
  admin off
  log {
    level ERROR
  }
}
http://bench.test:8000 {
  log {
    output file /tmp/access.log {
      roll_disabled
    }
    format json
  }
  header {
    X-Content-Type-Options "nosniff"
    X-Frame-Options "DENY"
    Referrer-Policy "strict-origin-when-cross-origin"
  }
  reverse_proxy $b1_ip:8080 $b2_ip:8080 {
    lb_policy round_robin
    transport http {
      keepalive_idle_conns_per_host 512
    }
  }
}
CAD
      ;;
    tls-h1|tls-h2|tls-h2-256k|tls-short)
      cat >"$work/gateway.json" <<JSON
{"version":1,
 "limits":{"max_connections_per_client":0},
 "certificates":[{"name":"bench","hosts":["bench.test"],"cert_path":"/certs/cert.pem","key_path":"/certs/key.pem","default":true}],
 "listeners":[{"name":"tls","address":"0.0.0.0:8443","protocol":"https"}],
 "upstreams":[{"id":"u","tenant":"bench","targets":[{"address":"$b1_ip:8080"}]}],
 "routes":[{"id":"r","tenant":"bench","listeners":["tls"],"hosts":["bench.test"],
            "action":{"type":"forward","upstream":"u"}}]}
JSON
      cat >"$work/nginx.conf" <<NGX
worker_processes $proxy_workers;
worker_rlimit_nofile 65535;
events { worker_connections 8192; }
http {
  access_log off;
  keepalive_requests 1000000;
  ssl_protocols TLSv1.2 TLSv1.3;
  ssl_session_cache shared:SSL:10m;
  ssl_session_timeout 10m;
  upstream backend { server $b1_ip:8080; keepalive 512; }
  server {
    listen 8443 ssl backlog=4096;
    http2 on;
    server_name bench.test;
    ssl_certificate /certs/cert.pem;
    ssl_certificate_key /certs/key.pem;
    location / { proxy_pass http://backend; proxy_http_version 1.1; proxy_set_header Connection ""; }
  }
}
NGX
      cat >"$work/traefik.yml" <<YML
tls:
  certificates:
    - certFile: /certs/cert.pem
      keyFile: /certs/key.pem
  stores:
    default:
      defaultCertificate:
        certFile: /certs/cert.pem
        keyFile: /certs/key.pem
http:
  routers:
    r: {rule: "Host(\`bench.test\`)", entryPoints: [websecure], tls: {}, service: s}
  services:
    s: {loadBalancer: {servers: [{url: "http://$b1_ip:8080"}]}}
YML
      cat >"$work/Caddyfile" <<CAD
{
  auto_https off
  admin off
  log {
    level ERROR
  }
}
https://bench.test:8443 {
  tls /certs/cert.pem /certs/key.pem
  reverse_proxy $b1_ip:8080 {
    transport http {
      keepalive_idle_conns_per_host 512
    }
  }
}
CAD
      ;;
    security)
      cat >"$work/gateway.json" <<JSON
{"version":1,
 "limits":{"max_connections_per_client":0,"max_request_body_bytes":1048576},
 "listeners":[{"name":"web","address":"0.0.0.0:8000","protocol":"http"}],
 "upstreams":[{"id":"u","tenant":"bench","targets":[{"address":"$b1_ip:8080"}]}],
 "routes":[{"id":"r","tenant":"bench","listeners":["web"],"hosts":["bench.test"],
            "middlewares":{
              "rate_limit":{"average":500000,"burst":500000,"period_seconds":1},
              "security_headers":{"profile":"standard"}
            },
            "action":{"type":"forward","upstream":"u"}}]}
JSON
      cat >"$work/nginx.conf" <<NGX
worker_processes $proxy_workers;
worker_rlimit_nofile 65535;
events { worker_connections 8192; }
http {
  access_log off;
  keepalive_requests 1000000;
  client_max_body_size 1m;
  limit_req_zone \$binary_remote_addr zone=ip:10m rate=500000r/s;
  upstream backend { server $b1_ip:8080; keepalive 512; }
  server {
    listen 8000 backlog=4096; server_name bench.test;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    add_header Permissions-Policy "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()" always;
    location / {
      limit_req zone=ip burst=500000 nodelay;
      proxy_pass http://backend;
      proxy_http_version 1.1;
      proxy_set_header Connection "";
    }
  }
}
NGX
      cat >"$work/traefik.yml" <<YML
http:
  middlewares:
    rl:
      rateLimit:
        average: 500000
        burst: 500000
    buf:
      buffering:
        maxRequestBodyBytes: 1048576
    sec:
      headers:
        contentTypeNosniff: true
        customFrameOptionsValue: "SAMEORIGIN"
        referrerPolicy: "strict-origin-when-cross-origin"
        permissionsPolicy: "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()"
  routers:
    r: {rule: "Host(\`bench.test\`)", entryPoints: [web], middlewares: [rl, buf, sec], service: s}
  services:
    s: {loadBalancer: {servers: [{url: "http://$b1_ip:8080"}]}}
YML
      ;;
    cache-hit)
      cat >"$work/gateway.json" <<JSON
{"version":1,
 "limits":{"max_connections_per_client":0},
 "cache":{"memory_bytes":67108864},
 "listeners":[{"name":"web","address":"0.0.0.0:8000","protocol":"http"}],
 "upstreams":[{"id":"u","tenant":"bench","targets":[{"address":"$b1_ip:8080"}]}],
 "routes":[{"id":"r","tenant":"bench","listeners":["web"],"hosts":["bench.test"],
            "middlewares":{"cache":{"default_ttl_seconds":300}},
            "action":{"type":"forward","upstream":"u"}}]}
JSON
      cat >"$work/nginx.conf" <<NGX
worker_processes $proxy_workers;
worker_rlimit_nofile 65535;
events { worker_connections 8192; }
http {
  access_log off;
  keepalive_requests 1000000;
  proxy_cache_path /tmp/ngxcache levels=1:2 keys_zone=STATIC:16m max_size=64m inactive=10m use_temp_path=off;
  upstream backend { server $b1_ip:8080; keepalive 512; }
  server {
    listen 8000 backlog=4096; server_name bench.test;
    location / {
      proxy_cache STATIC;
      proxy_cache_valid 200 5m;
      add_header X-Cache-Status \$upstream_cache_status;
      proxy_pass http://backend;
      proxy_http_version 1.1;
      proxy_set_header Connection "";
    }
  }
}
NGX
      ;;
  esac
  chmod 0644 "$work"/*.json "$work"/*.conf "$work"/*.yml "$work"/Caddyfile* 2>/dev/null || true
}

write_configs

# Pre-validate Gateway config before starting any container.
if [ -f "$work/gateway.json" ]; then
  cert_mount=()
  [ "$use_tls" -eq 1 ] && cert_mount=(-v "$work/certs:/certs:ro")
  docker run --rm --label "$label" \
    -v "$work/gateway.json:/etc/ployrix-gateway/gateway.json:ro" \
    ${cert_mount[@]+"${cert_mount[@]}"} \
    --entrypoint /ployrix-gateway ployrix-gateway:dev \
    --check-config /etc/ployrix-gateway/gateway.json >/dev/null
fi

cname() { local n="${1//[:%.]/-}"; echo "$run-$n"; }

start_proxy() {
  local name cpus=2 spec="$1"
  name=$(cname "$1")
  if [[ "$spec" == *%* ]]; then cpus="${spec##*%}"; spec="${spec%\%*}"; fi
  set -- "$spec"
  local pin=()
  [ -n "${BENCH_PROXY_CPUSET:-}" ] && pin=(--cpuset-cpus "$BENCH_PROXY_CPUSET")
  local cert_mount=()
  [ "$use_tls" -eq 1 ] && cert_mount=(-v "$work/certs:/certs:ro")
  local cfg_mount_mode="ro"
  [ "$profile" = "dynamic-reload" ] && cfg_mount_mode="rw"
  cp "$work/gateway.json" "$work/live-gateway.json" 2>/dev/null || true
  cp "$work/traefik.yml" "$work/live-traefik.yml" 2>/dev/null || true
  cp "$work/nginx.conf" "$work/live-nginx.conf" 2>/dev/null || true
  cp "$work/Caddyfile" "$work/live-Caddyfile" 2>/dev/null || true
  chmod 0644 "$work"/live-* 2>/dev/null || true

  case "$1" in
    direct) echo "$b1_ip:8080"; return ;;
    ployrix-gateway|ployrix-gateway:*)
      local img="ployrix-gateway:dev"; [[ "$1" == *:* ]] && img="$1"
      # shellcheck disable=SC2086
      docker run -d --label "$label" --name "$name" --network "$run" --cpus "$cpus" ${pin[@]+"${pin[@]}"} \
        "${net_opts[@]}" \
        -e RUST_LOG=warn ${gw_env[@]+"${gw_env[@]}"} \
        -v "$work/live-gateway.json:/etc/ployrix-gateway/gateway.json:$cfg_mount_mode" \
        --tmpfs "/tmp:rw,size=$tmp_room" \
        ${cert_mount[@]+"${cert_mount[@]}"} \
        --entrypoint /ployrix-gateway "$img" \
        --config /etc/ployrix-gateway/gateway.json $gw_access_flag >/dev/null ;;
    nginx)
      docker run -d --label "$label" --name "$name" --network "$run" --cpus "$cpus" ${pin[@]+"${pin[@]}"} \
        "${net_opts[@]}" \
        -v "$work/live-nginx.conf:/etc/nginx/nginx.conf:$cfg_mount_mode" \
        --tmpfs "/tmp:rw,size=$tmp_room" \
        ${cert_mount[@]+"${cert_mount[@]}"} \
        "$NGINX_IMAGE" >/dev/null ;;
    traefik)
      local ep_flag="--entrypoints.web.address=:8000"
      [ "$use_tls" -eq 1 ] && ep_flag="--entrypoints.websecure.address=:8443"
      local tr_access=()
      if [ "$profile" = "prod" ]; then
        tr_access=(--accesslog=true --accesslog.filepath=/tmp/access.log --accesslog.format=json --accesslog.bufferingsize=1000)
      fi
      docker run -d --label "$label" --name "$name" --network "$run" --cpus "$cpus" ${pin[@]+"${pin[@]}"} \
        "${net_opts[@]}" -e "GOMAXPROCS=$proxy_workers" \
        -v "$work/live-traefik.yml:/etc/traefik/dyn.yml:$cfg_mount_mode" \
        --tmpfs "/tmp:rw,size=$tmp_room" \
        ${cert_mount[@]+"${cert_mount[@]}"} \
        "$TRAEFIK_IMAGE" \
        "$ep_flag" --providers.file.filename=/etc/traefik/dyn.yml \
        --providers.file.watch=true --serverstransport.maxidleconnsperhost=512 \
        ${tr_access[@]+"${tr_access[@]}"} \
        --log.level=ERROR >/dev/null ;;
    caddy)
      docker run -d --label "$label" --name "$name" --network "$run" --cpus "$cpus" ${pin[@]+"${pin[@]}"} \
        "${net_opts[@]}" -e "GOMAXPROCS=$proxy_workers" \
        -v "$work/live-Caddyfile:/etc/caddy/Caddyfile:$cfg_mount_mode" \
        --tmpfs "/tmp:rw,size=$tmp_room" \
        ${cert_mount[@]+"${cert_mount[@]}"} \
        "$CADDY_IMAGE" caddy run --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null ;;
    ceiling|ceiling-tokio)
      local ceiling_mode=""; [ "$1" = ceiling-tokio ] && ceiling_mode=tokio
      # Measurement only: the gateway's HTTP/1 parsers on a bare Mio loop
      # (tools/bench/src/bin/h1-ceiling.rs). Plain HTTP, no policy.
      docker run -d --label "$label" --name "$name" --network "$run" --cpus "$cpus" ${pin[@]+"${pin[@]}"} \
        "${net_opts[@]}" \
        ployrix-gateway-bench:dev /h1-ceiling "0.0.0.0:$proxy_port" "$b1_ip:8080" $ceiling_mode >/dev/null ;;
    *) echo "unknown proxy $1" >&2; exit 1 ;;
  esac
  local ip
  ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$run\").IPAddress}}" "$name")
  echo "$ip:$proxy_port"
}

cg_read() {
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

cpu_field() { # container field(usage_usec|user_usec|system_usec)
  cg_read "$1" cpu.stat | awk -v k="$2" '$1 == k {print $2}'
}

mem_mib() {
  cg_read "$1" "$2" | awk '$1 ~ /^[0-9]+$/ {printf "%.2f", $1 / 1048576}'
}

anon_mib() {
  cg_read "$1" memory.stat | awk '$1 == "anon" {printf "%.2f", $2 / 1048576}'
}

# BENCH_REQ_PATH=<path> replaces the profile's request path (a long query
# string makes a large request head).
req_path="${BENCH_REQ_PATH:-$req_path}"
run_loadgen() { # addr conns secs warm
  local cert_env=()
  if [ "$use_tls" -eq 1 ]; then
    cert_env=(
      -v "$work/certs:/certs:ro"
      -e LOADGEN_TLS_CA=/certs/ca.pem
      -e "LOADGEN_TLS_PROVIDER=${LOADGEN_TLS_PROVIDER:-aws-lc}"
      -e "LOADGEN_TLS_RESUME=${LOADGEN_TLS_RESUME:-}"
    )
  fi
  docker run --rm --label "$label" --network "$run" "${loadgen_cpu[@]}" \
    "${net_opts[@]}" \
    -e "LOADGEN_PROTO=$lg_proto" \
    -e "LOADGEN_CLOSE=$lg_close" \
    -e "LOADGEN_WS=$lg_ws" \
    -e "LOADGEN_EXPECT_BYTES=$expect_bytes" \
    -e "LOADGEN_TARGET_RPS=$target_rps" \
    ${cert_env[@]+"${cert_env[@]}"} \
    ployrix-gateway-bench:dev \
    /loadgen "$1" bench.test "$req_path" "$2" "$3" "$4"
}

np=${#proxies[@]}
for r in $(seq 1 "$rounds"); do
  for step in $(seq 0 $((np - 1))); do
    p="${proxies[$(( (r - 1 + step) % np ))]}"
    addr=$(start_proxy "$p")
    ready=0
    for _ in $(seq 1 50); do
      if run_loadgen "$addr" 1 1 0 2>/dev/null | grep '"errors":0' >/dev/null; then ready=1; break; fi
      sleep 0.2
    done
    [ "$ready" -eq 1 ] || { echo "$p ($profile) did not become ready on $addr" >&2; exit 1; }
    c=$(cname "$p")
    idle_mib=null; idle_cur_mib=null; active_anon_mib=null; active_cur_mib=null; active_file_mib=null; cg_pk_mib=null
    u_before=""; usr_before=""; sys_before=""
    reloader=""; mem_sampler=""; mem_sample_file="$work/mem-sample.txt"
    rm -f "$mem_sample_file"
    if [ "$p" != direct ]; then
      m_idle=$(anon_mib "$c")
      m_cur_idle=$(mem_mib "$c" memory.current)
      [ -z "$m_idle" ] && m_idle="$m_cur_idle"
      [ -n "$m_idle" ] && idle_mib="$m_idle"
      [ -n "$m_cur_idle" ] && idle_cur_mib="$m_cur_idle"
      u_before=$(cpu_field "$c" usage_usec)
      usr_before=$(cpu_field "$c" user_usec)
      sys_before=$(cpu_field "$c" system_usec)
      (
        # Sample cgroup memory mid-run while client & upstream sockets are actively open.
        sample_delay=$(( warmup + secs / 2 ))
        [ "$sample_delay" -lt 1 ] && sample_delay=1
        sleep "$sample_delay" || exit 0
        m_a=$(anon_mib "$c")
        m_c=$(mem_mib "$c" memory.current)
        m_f=$(cg_read "$c" memory.stat | awk '$1 == "file" {printf "%.2f", $2 / 1048576}')
        printf '%s %s %s\n' "${m_a:-null}" "${m_c:-null}" "${m_f:-null}" >"$mem_sample_file"
      ) &
      mem_sampler=$!
      if [ "$profile" = "dynamic-reload" ]; then
        (
          flip=0
          while :; do
            sleep 1 || break
            flip=$((1 - flip))
            case "$p" in
              ployrix-gateway*)
                if [ "$flip" -eq 1 ]; then cp "$work/gateway-alt.json" "$work/live-gateway.json"; else cp "$work/gateway.json" "$work/live-gateway.json"; fi
                docker kill --signal=HUP "$c" >/dev/null 2>&1 || break ;;
              nginx)
                docker exec "$c" nginx -s reload >/dev/null 2>&1 || break ;;
              traefik)
                if [ "$flip" -eq 1 ]; then cp "$work/traefik-alt.yml" "$work/live-traefik.yml"; else cp "$work/traefik.yml" "$work/live-traefik.yml"; fi ;;
              caddy)
                if [ "$flip" -eq 1 ]; then cp "$work/Caddyfile-alt" "$work/live-Caddyfile"; else cp "$work/Caddyfile" "$work/live-Caddyfile"; fi
                docker exec "$c" caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null 2>&1 || break ;;
            esac
          done
        ) &
        reloader=$!
      fi
    fi

    result=$(run_loadgen "$addr" "$conns" "$secs" "$warmup")

    # Did the proxy survive the round? A proxy that exited, was restarted or
    # was killed for memory is recorded, with its last log lines kept.
    proxy_diag='null'
    if [ "$p" != direct ]; then
      st=$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}} {{.RestartCount}}' "$c" 2>/dev/null || echo "missing -1 false 0")
      read -r st_status st_exit st_oom st_restarts <<<"$st"
      oomk=$(cg_read "$c" memory.events 2>/dev/null | awk '$1 == "oom_kill" {print $2}')
      thr=$(cg_read "$c" cpu.stat 2>/dev/null | awk '$1 == "throttled_usec" {print $2}')
      # Time the proxy's tasks were runnable but waited for a CPU, since the
      # container started: large when something else held its CPU.
      cpuwait=$(cg_read "$c" cpu.pressure 2>/dev/null | awk '$1 == "some" {sub(/.*total=/, ""); print}')
      proxy_diag=$(printf '{"status":"%s","exit_code":%s,"oom_killed":%s,"restarts":%s,"cgroup_oom_kills":%s,"cpu_throttled_us":%s,"cpu_wait_us":%s}' \
        "$st_status" "${st_exit:--1}" "${st_oom:-false}" "${st_restarts:-0}" "${oomk:-null}" "${thr:-null}" "${cpuwait:-null}")
      if [ "$st_status" != running ]; then
        echo "round $r: $p is '$st_status' (exit $st_exit, oom $st_oom) after the load" >&2
        docker logs --tail 200 "$c" >"${out%.jsonl}.proxy-exit-round$r.log" 2>&1 || true
      fi
      # A round with failed requests keeps what tells a proxy fault from a
      # host one: the proxy's last log lines, the TCP listen and retransmit
      # counters of its network namespace, and the host's CPU pressure.
      case "$result" in
        *'"errors":0,'*) ;;
        *)
          {
            echo "== proxy log"; docker logs --tail 100 "$c" 2>&1 || true
            pid=$(docker inspect -f '{{.State.Pid}}' "$c" 2>/dev/null || echo 0)
            echo "== netstat (proxy namespace)"
            grep -h -E '^(TcpExt|Tcp):' "/proc/$pid/net/netstat" "/proc/$pid/net/snmp" 2>/dev/null || echo "not readable"
            echo "== host"; cat /proc/loadavg /proc/pressure/cpu 2>/dev/null || true
          } >"${out%.jsonl}.anomaly-round$r.txt" 2>&1 || true
          echo "round $r: $p had failed requests; see ${out%.jsonl}.anomaly-round$r.txt" >&2
          ;;
      esac
    fi

    [ -n "$reloader" ] && { kill "$reloader" 2>/dev/null || true; wait "$reloader" 2>/dev/null || true; }
    [ -n "$mem_sampler" ] && { kill "$mem_sampler" 2>/dev/null || true; wait "$mem_sampler" 2>/dev/null || true; }

    cpu_pct=0; cpu_per_req=null; usr_per_req=null; sys_per_req=null; peak_mib=0; mem_per_conn_kib=null
    if [ "$p" != direct ]; then
      u_after=$(cpu_field "$c" usage_usec)
      usr_after=$(cpu_field "$c" user_usec)
      sys_after=$(cpu_field "$c" system_usec)
      post_anon=$(anon_mib "$c")
      cg_pk=$(mem_mib "$c" memory.peak)
      [ -n "$cg_pk" ] && cg_pk_mib="$cg_pk"
      if [ -f "$mem_sample_file" ]; then
        read -r active_anon_mib active_cur_mib active_file_mib <"$mem_sample_file" || true
      fi
      # mem_peak_mib = max(mid-run active anon, post-run anon, idle anon) so proxies that
      # immediately free pools on socket close (e.g. NGINX) are not under-reported.
      peak_mib="${post_anon:-0}"
      if [ "$active_anon_mib" != "null" ] && [ -n "$active_anon_mib" ]; then
        peak_mib=$(awk -v a="$active_anon_mib" -v p="$peak_mib" 'BEGIN { printf "%.2f", (a > p ? a : p) }')
      fi
      if [ "$idle_mib" != "null" ]; then
        peak_mib=$(awk -v a="$peak_mib" -v i="$idle_mib" 'BEGIN { printf "%.2f", (a > i ? a : i) }')
      fi
      : "${peak_mib:=0}"
      reqs=$(sed -n 's/.*"requests":\([0-9]*\).*/\1/p' <<<"$result")
      wreqs=$(sed -n 's/.*"warmup_requests":\([0-9]*\).*/\1/p' <<<"$result")
      tot_reqs=$(( ${reqs:-0} + ${wreqs:-0} ))
      if [ -n "$u_before" ] && [ -n "$u_after" ] && [ "$tot_reqs" -gt 0 ]; then
        cpu_per_req=$(awk -v a="$u_after" -v b="$u_before" -v n="$tot_reqs" 'BEGIN {printf "%.2f", (a - b) / n}')
        cpu_pct=$(awk -v a="$u_after" -v b="$u_before" -v t="$((secs + warmup))" 'BEGIN {printf "%.1f", ((a - b) / (t * 1000000.0)) * 100.0}')
      fi
      if [ -n "$usr_before" ] && [ -n "$usr_after" ] && [ "$tot_reqs" -gt 0 ]; then
        usr_per_req=$(awk -v a="$usr_after" -v b="$usr_before" -v n="$tot_reqs" 'BEGIN {printf "%.2f", (a - b) / n}')
      fi
      if [ -n "$sys_before" ] && [ -n "$sys_after" ] && [ "$tot_reqs" -gt 0 ]; then
        sys_per_req=$(awk -v a="$sys_after" -v b="$sys_before" -v n="$tot_reqs" 'BEGIN {printf "%.2f", (a - b) / n}')
      fi
      if [ "$idle_mib" != "null" ] && [ "$conns" -gt 0 ]; then
        mem_per_conn_kib=$(awk -v pk="$peak_mib" -v id="$idle_mib" -v c="$conns" \
          'BEGIN { d = (pk - id) * 1024.0 / c; printf "%.2f", (d > 0 ? d : 0) }')
      fi
      if [ "$profile" = prod ]; then
        # Every answer has to be in the log, else the rows are not equal work.
        sleep 1.5
        logged=$(docker run --rm --label "$label" --privileged --pid "container:$c" "$CG_IMAGE" \
          sh -c 'wc -l < /proc/1/root/tmp/access.log' 2>/dev/null || echo 0)
        [ "$logged" -ge "$tot_reqs" ] ||
          echo "round $r: $p logged $logged of $tot_reqs requests; this row is not comparable" >&2
        proxy_diag="${proxy_diag%\}},\"log_lines\":$logged}"
      fi
      docker rm -f "$c" >/dev/null 2>&1 || true
    fi

    line=$(printf '{"profile":"%s","round":%s,"proxy":"%s","cpu_pct":%s,"cpu_us_per_req":%s,"cpu_user_us_per_req":%s,"cpu_sys_us_per_req":%s,"mem_idle_mib":%s,"mem_peak_mib":%s,"mem_anon_active_mib":%s,"mem_current_idle_mib":%s,"mem_current_active_mib":%s,"mem_cg_peak_mib":%s,"mem_file_mib":%s,"mem_per_conn_kib":%s,"result":%s}' \
      "$profile" "$r" "$p" "$cpu_pct" "$cpu_per_req" "$usr_per_req" "$sys_per_req" "$idle_mib" "$peak_mib" "$active_anon_mib" "$idle_cur_mib" "$active_cur_mib" "$cg_pk_mib" "$active_file_mib" "$mem_per_conn_kib" "$result")
    line="${line%\}},\"proxy_state\":$proxy_diag}"
    echo "$line" | tee -a "$out"
  done
done

record_run "$out" "$work" "--profile $profile --conns $conns --secs $secs --rounds $rounds ${proxies[*]}" \
  ployrix-gateway:dev ployrix-gateway-bench:dev "$TRAEFIK_IMAGE" "$NGINX_IMAGE" "$CADDY_IMAGE"
echo "results: $out"
