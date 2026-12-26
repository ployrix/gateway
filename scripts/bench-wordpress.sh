#!/usr/bin/env bash
# WordPress page-cache benchmark on one Docker host (docs/BENCHMARKS.md,
# "WordPress").
#
# One WordPress site (the official image, 30 published posts, the default
# theme, plain permalinks) is served by four stacks:
#   traefik-apache   Traefik -> wordpress:php8.3-apache (no page cache)
#   gateway-apache   Ployrix Gateway (cache: preset wordpress, compress,
#                    private) -> the same Apache WordPress, with the
#                    gateway's test must-use plugin
#                    (tests/fixtures/wordpress/gateway-cache-fixture.php:
#                    tags, purges, and the per-user private cache of
#                    logged-in pages, as docs/CONFIGURATION.md documents)
#   gateway-fpm      Ployrix Gateway (same cache) -> wordpress:php8.3-fpm
#                    over FastCGI on a Unix socket (pm static, kept
#                    connections)
#   openlitespeed    OpenLiteSpeed + its lsphp 8.3 + the LSCache plugin
#                    (its own copy of the site: same files, own database
#                    with the same content)
# CPU: every stack runs on the same cores (STACK_CPUS, default 0-5): front
# and PHP containers share them, as OpenLiteSpeed's front and lsphp share
# its one container. Fronts (Traefik, gateway) are capped at 2 CPUs; for
# "hit", where only the front works, OpenLiteSpeed is capped at 2 as well
# (docker update). MariaDB runs on DB_CPUS (6-7), the load generator on
# LOAD_CPUS (8-11). Needs a host with 12 CPUs, or set the three.
# PHP: the same settings for every PHP (php-bench.ini: OPcache without
# timestamp checks, JIT, a larger realpath cache) and PHP_CHILDREN (12)
# workers: FPM pm static, lsphp PHP_LSAPI_CHILDREN, Apache's prefork as is.
#
# Scenarios (Host wp.test, Accept-Encoding "br, gzip" like a browser):
#   hit      /                 anonymous home page, answered from the cache
#   miss     /?u=<unique>      anonymous, never in a cache (PHP every time)
#   logged   /                 signed in (wp-login.php): the shared cache is
#                              bypassed; a per-user private cache may answer
# Before measuring, each scenario is checked: "hit" must be a cache hit
# on repeat, "miss" and "logged" must not, and "logged" must show the
# admin bar (a real session). The row records it; a row that fails its
# check does not measure what it says.
#
# Usage: scripts/bench-wordpress.sh [seconds] [rounds] [stacks...]
#   defaults: 15 3  traefik-apache gateway-apache gateway-fpm openlitespeed
# Images: ployrix-gateway:dev, ployrix-gateway-bench:dev (build-image.sh),
# WP_APACHE_IMAGE, WP_FPM_IMAGE, WP_CLI_IMAGE, DB_IMAGE, OLS_IMAGE,
# TRAEFIK_IMAGE. Resources carry a run label and are removed on exit.
# Needs network access once per run: wp-cli downloads the LSCache plugin.
# The main site gets the gateway's test must-use plugin from this
# repository (tests/fixtures/wordpress/gateway-cache-fixture.php).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mu="$here/tests/fixtures/wordpress/gateway-cache-fixture.php"
[ -f "$mu" ] || { echo "${0##*/}: missing $mu" >&2; exit 2; }
secs="${1:-15}"; rounds="${2:-3}"; shift $(( $# > 2 ? 2 : $# ))
stacks=("${@:-traefik-apache gateway-apache gateway-fpm openlitespeed}")
[ ${#stacks[@]} -eq 1 ] && read -r -a stacks <<<"${stacks[0]}"
WP_APACHE_IMAGE="${WP_APACHE_IMAGE:-wordpress:php8.3-apache}"
WP_FPM_IMAGE="${WP_FPM_IMAGE:-wordpress:php8.3-fpm}"
WP_CLI_IMAGE="${WP_CLI_IMAGE:-wordpress:cli-php8.3}"
DB_IMAGE="${DB_IMAGE:-mariadb:11.4}"
OLS_IMAGE="${OLS_IMAGE:-litespeedtech/openlitespeed:1.8.3-lsphp83}"
TRAEFIK_IMAGE="${TRAEFIK_IMAGE:-traefik:v3.5@sha256:16acb89c6db341182970d6fdafece31303b0a380a8ed7aa51682e225229bf1d2}"
GATEWAY_IMAGE="${GATEWAY_IMAGE:-ployrix-gateway:dev}"
HIT_CONNS="${HIT_CONNS:-64}"; PHP_CONNS="${PHP_CONNS:-16}"
STACK_CPUS="${STACK_CPUS:-0-5}"; DB_CPUS="${DB_CPUS:-6-7}"; LOAD_CPUS="${LOAD_CPUS:-8-11}"
PHP_CHILDREN="${PHP_CHILDREN:-12}"
run="wpbench-$(date +%s)"
label="dev.ployrix.gateway-bench=$run"
work="$(mktemp -d)"
out="$here/bench/results/$(date +%Y-%m-%d)-$run.jsonl"
mkdir -p "$here/bench/results"
. "$here/scripts/bench-record.sh"
bench_args="$secs $rounds $*"

cleanup() {
  ids=$(docker ps -aq --filter "label=$label")
  [ -n "$ids" ] && docker rm -f $ids >/dev/null
  vols=$(docker volume ls -q --filter "label=$label")
  [ -n "$vols" ] && docker volume rm $vols >/dev/null
  docker network rm "$run" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
chmod 0755 "$work"

# Generated for this run only (never a fixed credential).
db_pass=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
wp_pass=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
cat >"$work/php-bench.ini" <<'INI'
opcache.enable=1
opcache.memory_consumption=256
opcache.interned_strings_buffer=16
opcache.max_accelerated_files=20000
opcache.validate_timestamps=0
opcache.jit=tracing
opcache.jit_buffer_size=64M
realpath_cache_size=4096K
realpath_cache_ttl=600
INI
chmod 0644 "$work/php-bench.ini"

docker network create --label "$label" "$run" >/dev/null
docker volume create --label "$label" "$run-wp" >/dev/null
docker volume create --label "$label" "$run-ols" >/dev/null
ip_of() { docker inspect -f "{{(index .NetworkSettings.Networks \"$run\").IPAddress}}" "$1"; }
wait_for() { # tries command...
  local n=$1; shift
  for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done
  echo "timed out: $*" >&2; return 1
}

echo "== database"
docker run -d --label "$label" --name "$run-db" --network "$run" --cpuset-cpus "$DB_CPUS" \
  -e MARIADB_ROOT_PASSWORD="$db_pass" "$DB_IMAGE" >/dev/null
# The image restarts the server once after initializing: retried, and
# idempotent.
wait_for 120 docker exec "$run-db" mariadb -uroot -p"$db_pass" -e "
  create database if not exists wp_main; create database if not exists wp_ols;
  create user if not exists 'wp'@'%' identified by '$db_pass';
  grant all on wp_main.* to 'wp'@'%'; grant all on wp_ols.* to 'wp'@'%';"
sleep 3
wait_for 60 docker exec "$run-db" mariadb -uwp -p"$db_pass" -e 'select 1' wp_main

wp_env=(-e WORDPRESS_DB_HOST="$run-db" -e WORDPRESS_DB_USER=wp -e WORDPRESS_DB_PASSWORD="$db_pass" -e WORDPRESS_DB_NAME=wp_main)

start_apache() {
  docker run -d --label "$label" --name "$run-apache" --network "$run" --cpuset-cpus "$STACK_CPUS" \
    -v "$work/php-bench.ini:/usr/local/etc/php/conf.d/zz-bench.ini:ro" \
    "${wp_env[@]}" -v "$run-wp:/var/www/html" "$WP_APACHE_IMAGE" >/dev/null
  wait_for 60 docker exec "$run-apache" test -f /var/www/html/wp-config.php
  wait_for 60 docker exec "$run-apache" curl -fs -o /dev/null http://127.0.0.1/wp-includes/version.php
}
cli() { # volume args...
  local vol=$1; shift
  docker run --rm --label "$label" --network "$run" --user 33:33 "${wp_env[@]}" \
    -e HOME=/tmp -v "$vol:/var/www/html" "$WP_CLI_IMAGE" wp "$@"
}

echo "== WordPress files and the main site"
start_apache
text=$(printf 'Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ut labore et dolore magna aliqua. %.0s' $(seq 1 25))
install_site() { # volume
  cli "$1" core install --url=http://wp.test --title="Bench" --admin_user=bench \
    --admin_password="$wp_pass" --admin_email=bench@example.test --skip-email >/dev/null
  cli "$1" option update permalink_structure '' >/dev/null
  for i in $(seq 1 30); do
    cli "$1" post create --post_status=publish --post_title="Post $i" \
      --post_content="<p>$text</p><p>$text</p>" >/dev/null
  done
}
install_site "$run-wp"
docker run --rm --label "$label" --user 0 --entrypoint sh -v "$run-wp:/w" -v "$mu:/mu.php:ro" "$WP_CLI_IMAGE" \
  -c 'mkdir -p /w/wp-content/mu-plugins && cp /mu.php /w/wp-content/mu-plugins/gateway-cache-fixture.php &&
      chown -R 33:33 /w/wp-content/mu-plugins && chmod 0644 /w/wp-content/mu-plugins/gateway-cache-fixture.php'
docker rm -f "$run-apache" >/dev/null

echo "== OpenLiteSpeed site (own database, same content) and LSCache"
docker run --rm --label "$label" --user 0 --entrypoint sh -v "$run-wp:/a:ro" -v "$run-ols:/b" "$WP_CLI_IMAGE" \
  -c 'cp -a /a/. /b/ && rm -f /b/wp-config.php' >/dev/null
docker run --rm --label "$label" --user 0 --entrypoint chown -v "$run-ols:/b" "$WP_CLI_IMAGE" -R 33:33 /b
cli "$run-ols" config create --dbname=wp_ols --dbuser=wp --dbpass="$db_pass" --dbhost="$run-db" \
  --skip-salts --skip-check >/dev/null
for k in AUTH_KEY SECURE_AUTH_KEY LOGGED_IN_KEY NONCE_KEY AUTH_SALT SECURE_AUTH_SALT LOGGED_IN_SALT NONCE_SALT; do
  cli "$run-ols" config set "$k" "$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" >/dev/null
done
install_site "$run-ols"
cli "$run-ols" plugin install litespeed-cache --activate >/dev/null
lscache_version=$(cli "$run-ols" plugin get litespeed-cache --field=version)
wp_version=$(cli "$run-wp" core version)

# OpenLiteSpeed: the image's configuration with logging reduced to errors
# and access logs off (as in bench-php.sh).
docker run --rm --entrypoint cat "$OLS_IMAGE" /usr/local/lsws/conf/httpd_config.conf >"$work/ols-httpd.conf"
docker run --rm --entrypoint cat "$OLS_IMAGE" /usr/local/lsws/conf/templates/docker.conf >"$work/ols-docker.conf"
perl -0pi -e 's/logLevel\s+DEBUG/logLevel             ERROR/; s/accessLog logs\/access\.log \{.*?\n\}\n//s' "$work/ols-httpd.conf"
perl -0pi -e 's/(accesslog \$SERVER_ROOT[^\n]*\{\n\s*useServer\s+)0/${1}2/' "$work/ols-docker.conf"
PHP_CHILDREN=$PHP_CHILDREN perl -0pi -e 's/PHP_LSAPI_CHILDREN=\d+/PHP_LSAPI_CHILDREN=$ENV{PHP_CHILDREN}/; s/(extProcessor lsphp\{[^}]*?maxConns\s+)\d+/${1}$ENV{PHP_CHILDREN}/s' "$work/ols-httpd.conf"
grep -q "PHP_LSAPI_CHILDREN=$PHP_CHILDREN" "$work/ols-httpd.conf" || { echo "OpenLiteSpeed PHP children not set" >&2; exit 1; }
grep -q 'logLevel             ERROR' "$work/ols-httpd.conf" || { echo "OpenLiteSpeed log level not found" >&2; exit 1; }

cat >"$work/zz-bench.conf" <<FPM
[global]
daemonize = no
[www]
listen = /run/fpm/php.sock
listen.mode = 0666
pm = static
pm.max_children = $PHP_CHILDREN
FPM
chmod 0644 "$work"/*.conf

gateway_config() { # action-json (one file per stack: Docker Desktop file sharing
  # can serve a rewritten file at its old length)
  cat >"$work/gateway-$gw_name.json" <<JSON
{"version":1,
 "limits":{"max_connections_per_client":0},
 "cache":{"memory_bytes":268435456},
 "listeners":[{"name":"web","address":"0.0.0.0:8000","protocol":"http"}],
 "upstreams":[{"id":"wp","tenant":"bench","targets":[{"address":"${apache_ip:-127.0.0.1}:80"}]}],
 "routes":[{"id":"wp","tenant":"bench","listeners":["web"],"hosts":["wp.test"],
   "middlewares":{"compress":true,
     "cache":{"preset":"wordpress","default_ttl_seconds":3600,"stale_while_revalidate_seconds":60,"private":true}},
   "action":$1}]}
JSON
  chmod 0644 "$work/gateway-$gw_name.json"
}
start_stack() { # name -> sets addr, origin, front
  gw_name=$1
  case "$1" in
    traefik-apache|gateway-apache)
      start_apache; apache_ip=$(ip_of "$run-apache"); origin="$run-apache"
      if [ "$1" = traefik-apache ]; then
        printf 'http:\n  routers:\n    r: {rule: "Host(`wp.test`)", entryPoints: [web], service: s}\n  services:\n    s: {loadBalancer: {servers: [{url: "http://%s:80"}]}}\n' "$apache_ip" >"$work/traefik-$1.yml"
        chmod 0644 "$work/traefik-$1.yml"
        docker run -d --label "$label" --name "$run-front" --network "$run" --cpuset-cpus "$STACK_CPUS" --cpus 2 \
          -v "$work/traefik-$1.yml:/etc/traefik/dyn.yml:ro" "$TRAEFIK_IMAGE" \
          --entrypoints.web.address=:8000 --providers.file.filename=/etc/traefik/dyn.yml \
          --log.level=ERROR >/dev/null
      else
        gateway_config '{"type":"forward","upstream":"wp"}'
        docker run -d --label "$label" --name "$run-front" --network "$run" --cpuset-cpus "$STACK_CPUS" --cpus 2 \
          -e RUST_LOG=warn -v "$work/gateway-$gw_name.json:/etc/ployrix-gateway/gateway.json:ro" \
          --entrypoint /ployrix-gateway "$GATEWAY_IMAGE" --config /etc/ployrix-gateway/gateway.json >/dev/null
      fi
      front="$run-front"; addr="$(ip_of "$run-front"):8000" ;;
    gateway-fpm)
      docker volume create --label "$label" "$run-sock" >/dev/null
      docker run -d --label "$label" --name "$run-fpm" --network "$run" --cpuset-cpus "$STACK_CPUS" \
        "${wp_env[@]}" -v "$run-wp:/var/www/html" -v "$run-sock:/run/fpm" \
        -v "$work/php-bench.ini:/usr/local/etc/php/conf.d/zz-bench.ini:ro" \
        -v "$work/zz-bench.conf:/usr/local/etc/php-fpm.d/zz-docker.conf:ro" "$WP_FPM_IMAGE" >/dev/null
      sleep 2
      gateway_config "{\"type\":\"php\",\"root\":\"/srv/www\",\"fpm\":\"unix:/run/fpm/php.sock\",\"fpm_root\":\"/var/www/html\",\"front_controller\":\"/index.php\",\"max_connections\":$PHP_CHILDREN}"
      docker run -d --label "$label" --name "$run-front" --network "$run" --cpuset-cpus "$STACK_CPUS" --cpus 2 \
        -e RUST_LOG=warn -v "$work/gateway-$gw_name.json:/etc/ployrix-gateway/gateway.json:ro" \
        -v "$run-wp:/srv/www:ro" -v "$run-sock:/run/fpm" \
        --entrypoint /ployrix-gateway "$GATEWAY_IMAGE" --config /etc/ployrix-gateway/gateway.json >/dev/null
      origin="$run-fpm"; front="$run-front"; addr="$(ip_of "$run-front"):8000" ;;
    openlitespeed)
      docker run -d --label "$label" --name "$run-front" --network "$run" --cpuset-cpus "$STACK_CPUS" --cpus 6 \
        -v "$work/php-bench.ini:/usr/local/lsws/lsphp83/etc/php/8.3/mods-available/zz-bench.ini:ro" \
        -v "$work/ols-httpd.conf:/usr/local/lsws/conf/httpd_config.conf:ro" \
        -v "$work/ols-docker.conf:/usr/local/lsws/conf/templates/docker.conf:ro" \
        -v "$run-ols:/var/www/vhosts/localhost/html" "$OLS_IMAGE" >/dev/null
      origin=""; front="$run-front"; addr="$(ip_of "$run-front"):80" ;;
    *) echo "unknown stack $1" >&2; exit 1 ;;
  esac
}
stop_stack() { docker rm -f "$run-front" "$run-apache" "$run-fpm" >/dev/null 2>&1 || true; }

loadgen() { # addr path conns secs warmup [env...]
  local a=$1 p=$2 c=$3 s=$4 w=$5; shift 5
  docker run --rm --label "$label" --network "$run" --cpuset-cpus "$LOAD_CPUS" "$@" ployrix-gateway-bench:dev \
    /loadgen "$a" wp.test "$p" "$c" "$s" "$w"
}
# A real sign-in through the stack's front (wp-login.php), so every cookie
# a browser would hold afterwards is sent (LSCache's _lscache_vary too).
# Only cookies for path "/" are kept, as a browser sends on the front end.
login_cookie() { # addr
  printf 'log=bench&pwd=%s&wp-submit=Log+In&testcookie=1&redirect_to=http%%3A%%2F%%2Fwp.test%%2Fwp-admin%%2F' "$wp_pass" |
  docker run --rm -i --label "$label" --network "$run" --entrypoint sh "$WP_CLI_IMAGE" -c \
    'curl -s -o /dev/null -c /tmp/j -b "wordpress_test_cookie=WP%20Cookie%20check" -H "Host: wp.test" --data-binary @- "http://$1/wp-login.php" &&
     awk -F"\t" "{sub(/^#HttpOnly_/, \"\")} !/^#/ && NF>=7 && \$3==\"/\" && \$6!=\"wordpress_test_cookie\" {printf \"%s%s=%s\", (n++?\"; \":\"\"), \$6, \$7}" /tmp/j' sh "$1"
}

# One request's status line, headers and body, from inside the network.
probe() { # addr path [cookie]
  docker run --rm --label "$label" --network "$run" --entrypoint sh "$WP_CLI_IMAGE" -c \
    'curl -s -D - -o /dev/null -H "Host: wp.test" -H "Accept-Encoding: br, gzip" ${3:+-H "Cookie: $3"} "http://$1$2"; curl -s -H "Host: wp.test" ${3:+-H "Cookie: $3"} "http://$1$2" | grep -c "id=\"wpadminbar\"" || true' \
    sh "$1" "$2" "${3:-}"
}
is_hit() { grep -qiE '^(x-cache: *(hit|stale)|x-litespeed-cache: *hit)'; }
# For "logged", a per-user private cache hit is a hit too (both servers
# have one); the row records the header.

sample() { # container file
  ( while :; do docker stats --no-stream --format '{{.CPUPerc}} {{.MemUsage}}' "$1" >>"$2" 2>/dev/null || break; done ) >/dev/null 2>&1 &
  echo $!
}
cpu_of() { awk '{gsub("%","",$1); if ($1+0 > 5) {s+=$1; n++}} END {printf "%.0f", (n? s/n : 0)}' "$1"; }

for r in $(seq 1 "$rounds"); do
  for st in "${stacks[@]}"; do
    start_stack "$st"
    wait_for 60 sh -c "docker run --rm --network $run --entrypoint curl $WP_CLI_IMAGE -fs -o /dev/null -H 'Host: wp.test' http://$addr/"
    cookie=$(login_cookie "$addr")
    echo "$cookie" | grep 'wordpress_logged_in_' >/dev/null || { echo "sign-in on $st failed" >&2; exit 1; }
    for sc in hit miss logged; do
      path=/; envs=(-e "LOADGEN_HEADERS=Accept-Encoding: br, gzip"); conns=$PHP_CONNS; ck=""
      case "$sc" in
        hit) conns=$HIT_CONNS ;;
        miss) envs+=(-e LOADGEN_UNIQUE=1); path='/?bench=1' ;;
        logged) ck=$cookie; envs=(-e "LOADGEN_HEADERS=Accept-Encoding: br, gzip
Cookie: $cookie") ;;
      esac
      [ "$st" = openlitespeed ] && docker update --cpus "$([ "$sc" = hit ] && echo 2 || echo 6)" "$run-front" >/dev/null
      pp=$path; [ "$sc" = miss ] && pp="$path&u=probe-$RANDOM$RANDOM"
      probe "$addr" "$pp" "$ck" >/dev/null
      [ "$sc" = miss ] && pp="$path&u=probe-$RANDOM$RANDOM"
      h=$(probe "$addr" "$pp" "$ck")
      hit=false; echo "$h" | is_hit && hit=true
      admin_bar=$(echo "$h" | tail -1 | awk '{print ($1+0>0) ? "true" : "false"}')
      cache_hdr=$(echo "$h" | awk -F': *' 'tolower($1)=="x-cache" || tolower($1)=="x-litespeed-cache" {gsub("\r",""); print $2}' | head -1)
      enc=$(echo "$h" | awk -F': *' 'tolower($1)=="content-encoding" {gsub("\r",""); print $2}')
      check=false
      case "$sc" in
        hit) [ "$hit" = true ] && check=true ;;
        miss) [ "$hit" = false ] && check=true ;;
        logged) [ "$admin_bar" = true ] && check=true ;;
      esac
      # traefik-apache has no cache: its "hit" row is the uncached page.
      [ "$st" = traefik-apache ] && [ "$sc" = hit ] && check=true
      fs="$work/f-$st-$sc-$r"; os="$work/o-$st-$sc-$r"; : >"$fs"; : >"$os"
      p1=$(sample "$front" "$fs"); p2=""
      [ -n "$origin" ] && p2=$(sample "$origin" "$os")
      result=$(loadgen "$addr" "$path" "$conns" "$secs" 3 "${envs[@]}")
      kill $p1 $p2 2>/dev/null || true; wait $p1 $p2 2>/dev/null || true
      line=$(printf '{"round":%s,"stack":"%s","scenario":"%s","check":%s,"cache_hit":%s,"admin_bar":%s,"cache_header":"%s","encoding":"%s","front_cpu_pct":%s,"origin_cpu_pct":%s,"result":%s}' \
        "$r" "$st" "$sc" "$check" "$hit" "$admin_bar" "${cache_hdr:-}" "${enc:-identity}" "$(cpu_of "$fs")" "$(cpu_of "$os")" "$result")
      echo "$line" | tee -a "$out"
    done
    stop_stack
  done
done
echo "{\"wordpress\":\"$wp_version\",\"lscache\":\"$lscache_version\"}" | tee -a "$out"
record_run "$out" "$work" "$bench_args" "$GATEWAY_IMAGE" ployrix-gateway-bench:dev "$WP_APACHE_IMAGE" "$WP_FPM_IMAGE" "$DB_IMAGE" "$OLS_IMAGE" "$TRAEFIK_IMAGE"
echo "results: $out"
