#!/usr/bin/env bash
# PHP hosting benchmark on one Docker host (docs/BENCHMARKS.md, "PHP").
#
# Servers:
#   ployrix-gateway  php route -> php:8.4-fpm (FastCGI over TCP)
#   nginx            fastcgi_pass -> the same php:8.4-fpm image and pool
#   openlitespeed    its own lsphp 8.4 over LSAPI (one container)
# Gateway and Nginx get 2 CPUs, their FPM another 2; OpenLiteSpeed gets 4
# (server and PHP share the container). FPM: pm static, 10 children, no
# access log; lsphp: 10 children (the image's default). Opcache on in
# both PHPs (their defaults); access logs off everywhere. Connections to
# PHP are kept open by all three (gateway: max_connections 10; Nginx:
# keepalive 16 with fastcgi_keep_conn; LSAPI: persistConn).
#
# Scenarios (path, Host):
#   php     /hello.php   bench.test   a small dynamic page, never cached
#   static  /page.html   bench.test   a 1 KiB file from the same site
#   cached  /cached.php  cache.test   Cache-Control: public, max-age=300;
#           gateway: middlewares.cache; nginx: fastcgi_cache;
#           OpenLiteSpeed: its cache module, switched on per response by
#           X-LiteSpeed-Cache-Control.
# Before measuring, a request is made twice and "hit_on_repeat" records
# whether the second answer came from a cache: it must be true for
# "cached" and false for the others, or the row does not measure what it
# says.
#
# Usage: scripts/bench-php.sh [connections] [seconds] [rounds] [servers...]
#   defaults: 64 15 3  ployrix-gateway nginx openlitespeed
# Images: ployrix-gateway:dev, ployrix-gateway-bench:dev (build-image.sh),
# PHP_IMAGE, NGINX_IMAGE, OLS_IMAGE. Resources carry a run label and are
# removed on exit; nothing else is touched.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
conns="${1:-64}"; secs="${2:-15}"; rounds="${3:-3}"; shift $(( $# > 3 ? 3 : $# ))
servers=("${@:-ployrix-gateway nginx openlitespeed}")
[ ${#servers[@]} -eq 1 ] && read -r -a servers <<<"${servers[0]}"
PHP_IMAGE="${PHP_IMAGE:-php:8.4-fpm-alpine}"
NGINX_IMAGE="${NGINX_IMAGE:-nginx:stable-alpine}"
OLS_IMAGE="${OLS_IMAGE:-litespeedtech/openlitespeed:1.8.4-lsphp84}"
run="phpbench-$(date +%s)"
label="dev.ployrix.gateway-bench=$run"
work="$(mktemp -d)"
out="$here/bench/results/$(date +%Y-%m-%d)-$run.jsonl"
mkdir -p "$here/bench/results"
. "$here/scripts/bench-record.sh"
bench_args="$conns $secs $rounds $*"

cleanup() {
  ids=$(docker ps -aq --filter "label=$label")
  [ -n "$ids" ] && docker rm -f $ids >/dev/null
  docker network rm "$run" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
chmod 0755 "$work"

# The site.
mkdir -p "$work/www"
cat >"$work/www/hello.php" <<'PHP'
<?php
$s = 0;
for ($i = 0; $i < 1000; $i++) { $s += $i; }
header('Content-Type: text/html; charset=utf-8');
echo "<!doctype html><title>bench</title><p>sum $s</p>\n";
PHP
cat >"$work/www/cached.php" <<'PHP'
<?php
header('Cache-Control: public, max-age=300');
header('X-LiteSpeed-Cache-Control: public,max-age=300');
header('Content-Type: text/html; charset=utf-8');
$s = 0;
for ($i = 0; $i < 1000; $i++) { $s += $i; }
echo "<!doctype html><title>cached</title><p>sum $s</p>\n";
PHP
head -c 1024 /dev/zero | tr '\0' 'x' >"$work/www/page.html"
chmod 0755 "$work/www"; chmod 0644 "$work/www"/*

# PHP-FPM: one static pool of 10, no per-request log.
cat >"$work/docker.conf" <<'FPM'
[global]
error_log = /proc/self/fd/2
log_limit = 8192
[www]
catch_workers_output = yes
decorate_workers_output = no
FPM
cat >"$work/zz-bench.conf" <<'FPM'
[global]
daemonize = no
[www]
listen = 9000
pm = static
pm.max_children = 10
FPM

docker network create --label "$label" "$run" >/dev/null
ip_of() { docker inspect -f "{{(index .NetworkSettings.Networks \"$run\").IPAddress}}" "$1"; }

start_fpm() {
  docker run -d --label "$label" --name "$run-fpm" --network "$run" --cpus 2 \
    -v "$work/www:/var/www/html:ro" \
    -v "$work/docker.conf:/usr/local/etc/php-fpm.d/docker.conf:ro" \
    -v "$work/zz-bench.conf:/usr/local/etc/php-fpm.d/zz-docker.conf:ro" \
    "$PHP_IMAGE" >/dev/null
  fpm_ip=$(ip_of "$run-fpm")
}

write_configs() {
  cat >"$work/gateway.json" <<JSON
{"version":1,
 "limits":{"max_connections_per_client":0},
 "cache":{"memory_bytes":67108864},
 "listeners":[{"name":"web","address":"0.0.0.0:8000","protocol":"http"}],
 "routes":[
  {"id":"site","tenant":"bench","listeners":["web"],"hosts":["bench.test"],
   "action":{"type":"php","root":"/srv/www","fpm":"$fpm_ip:9000","fpm_root":"/var/www/html","max_connections":10}},
  {"id":"cached","tenant":"bench","listeners":["web"],"hosts":["cache.test"],
   "middlewares":{"cache":{}},
   "action":{"type":"php","root":"/srv/www","fpm":"$fpm_ip:9000","fpm_root":"/var/www/html","max_connections":10}}]}
JSON
  cat >"$work/nginx.conf" <<NGX
worker_processes 2;
events { worker_connections 4096; }
http {
  include /etc/nginx/mime.types;
  access_log off;
  keepalive_requests 1000000;
  upstream php { server $fpm_ip:9000; keepalive 16; }
  fastcgi_cache_path /tmp/fcache levels=1:2 keys_zone=fc:16m max_size=256m inactive=10m;
  server {
    listen 8000; server_name bench.test; root /var/www/html; index index.php;
    location / { try_files \$uri \$uri/ /index.php?\$args; }
    location ~ \.php\$ {
      try_files \$uri =404;
      include fastcgi_params;
      fastcgi_param SCRIPT_FILENAME \$document_root\$fastcgi_script_name;
      fastcgi_pass php; fastcgi_keep_conn on;
    }
  }
  server {
    listen 8000; server_name cache.test; root /var/www/html;
    location ~ \.php\$ {
      try_files \$uri =404;
      include fastcgi_params;
      fastcgi_param SCRIPT_FILENAME \$document_root\$fastcgi_script_name;
      fastcgi_pass php; fastcgi_keep_conn on;
      fastcgi_cache fc; fastcgi_cache_key \$scheme\$host\$request_uri;
      fastcgi_cache_lock on;
      add_header X-Cache \$upstream_cache_status;
    }
  }
}
NGX
  chmod 0644 "$work/gateway.json" "$work/nginx.conf"
}

# OpenLiteSpeed: the image's configuration with logging reduced to
# errors and access logs off.
docker run --rm --entrypoint cat "$OLS_IMAGE" /usr/local/lsws/conf/httpd_config.conf >"$work/ols-httpd.conf"
docker run --rm --entrypoint cat "$OLS_IMAGE" /usr/local/lsws/conf/templates/docker.conf >"$work/ols-docker.conf"
perl -0pi -e 's/logLevel\s+DEBUG/logLevel             ERROR/; s/accessLog logs\/access\.log \{.*?\n\}\n//s' "$work/ols-httpd.conf"
perl -0pi -e 's/(accesslog \$SERVER_ROOT[^\n]*\{\n\s*useServer\s+)0/${1}2/' "$work/ols-docker.conf"
grep -q 'logLevel             ERROR' "$work/ols-httpd.conf" || { echo "OpenLiteSpeed log level not found" >&2; exit 1; }
chmod 0644 "$work"/ols-*.conf

start_server() {
  local name="$run-$1"
  case "$1" in
    ployrix-gateway) docker run -d --label "$label" --name "$name" --network "$run" --cpus 2 \
        -e RUST_LOG=warn -v "$work/gateway.json:/etc/ployrix-gateway/gateway.json:ro" \
        -v "$work/www:/srv/www:ro" \
        --entrypoint /ployrix-gateway ployrix-gateway:dev --config /etc/ployrix-gateway/gateway.json >/dev/null
        echo "$(ip_of "$name"):8000" ;;
    nginx) docker run -d --label "$label" --name "$name" --network "$run" --cpus 2 \
        -v "$work/nginx.conf:/etc/nginx/nginx.conf:ro" -v "$work/www:/var/www/html:ro" \
        "$NGINX_IMAGE" >/dev/null
        echo "$(ip_of "$name"):8000" ;;
    openlitespeed) docker run -d --label "$label" --name "$name" --network "$run" --cpus 4 \
        -v "$work/ols-httpd.conf:/usr/local/lsws/conf/httpd_config.conf:ro" \
        -v "$work/ols-docker.conf:/usr/local/lsws/conf/templates/docker.conf:ro" \
        -v "$work/www:/var/www/vhosts/localhost/html:ro" \
        "$OLS_IMAGE" >/dev/null
        echo "$(ip_of "$name"):80" ;;
    *) echo "unknown server $1" >&2; exit 1 ;;
  esac
}

loadgen() { # addr host path conns secs warmup
  docker run --rm --label "$label" --network "$run" --cpus 4 ployrix-gateway-bench:dev \
    /loadgen "$1" "$2" "$3" "$4" "$5" "$6"
}

# Response headers of one request, fetched from the FPM container.
headers_of() { # addr host path
  docker exec "$run-fpm" wget -S -q -O /dev/null --header "Host: $2" "http://$1$3" 2>&1 || true
}

sample() { # container file
  # Its output must not hold the caller's command substitution open.
  ( while :; do docker stats --no-stream --format '{{.CPUPerc}} {{.MemUsage}}' "$1" >>"$2" 2>/dev/null || break; done ) >/dev/null 2>&1 &
  echo $!
}
cpu_of() { awk '{gsub("%","",$1); if ($1+0 > 5) {s+=$1; n++}} END {printf "%.0f", (n? s/n : 0)}' "$1"; }
mem_of() { awk '{v=$2; u=v; gsub(/[0-9.]/,"",u); gsub(/[A-Za-z]/,"",v);
           m=(u=="GiB")?v*1024:(u=="KiB")?v/1024:v; if (m>max) max=m} END {printf "%.1f", max}' "$1"; }

for r in $(seq 1 "$rounds"); do
  for s in "${servers[@]}"; do
    # A fresh FPM per run, so no server inherits another's warm pool.
    start_fpm
    write_configs
    addr=$(start_server "$s")
    for _ in $(seq 1 100); do
      if loadgen "$addr" bench.test /hello.php 1 1 0 2>/dev/null | grep '"errors":0' >/dev/null; then break; fi
      sleep 0.2
    done
    for sc in php static cached; do
      case "$sc" in
        php) host=bench.test; path=/hello.php ;;
        static) host=bench.test; path=/page.html ;;
        cached) host=cache.test; path=/cached.php ;;
      esac
      headers_of "$addr" "$host" "$path" >/dev/null
      h=$(headers_of "$addr" "$host" "$path")
      if echo "$h" | grep -iE 'x-cache: *hit|x-litespeed-cache: *hit' >/dev/null; then repeat=true; else repeat=false; fi
      st="$work/stats-$s-$sc-$r"; fst="$work/fpm-$s-$sc-$r"; : >"$st"; : >"$fst"
      p1=$(sample "$run-$s" "$st")
      p2=""
      [ "$s" != openlitespeed ] && p2=$(sample "$run-fpm" "$fst")
      result=$(loadgen "$addr" "$host" "$path" "$conns" "$secs" 3)
      kill $p1 $p2 2>/dev/null || true; wait $p1 $p2 2>/dev/null || true
      line=$(printf '{"round":%s,"server":"%s","scenario":"%s","hit_on_repeat":%s,"cpu_pct":%s,"mem_peak_mib":%s,"fpm_cpu_pct":%s,"fpm_mem_peak_mib":%s,"result":%s}' \
        "$r" "$s" "$sc" "$repeat" "$(cpu_of "$st")" "$(mem_of "$st")" "$(cpu_of "$fst")" "$(mem_of "$fst")" "$result")
      echo "$line" | tee -a "$out"
    done
    docker rm -f "$run-$s" "$run-fpm" >/dev/null
  done
done
record_run "$out" "$work" "$bench_args" ployrix-gateway:dev ployrix-gateway-bench:dev "$PHP_IMAGE" "$NGINX_IMAGE" "$OLS_IMAGE"
echo "results: $out"
