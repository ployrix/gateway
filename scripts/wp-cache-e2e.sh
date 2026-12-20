#!/usr/bin/env bash
# End-to-end check of the gateway in front of a real WordPress (official
# images), with the gateway's own test must-use plugin
# (tests/fixtures/wordpress/gateway-cache-fixture.php), which speaks only the
# documented cache protocol (docs/CONFIGURATION.md, route `cache`: tags,
# purges, private copies). Needs nothing outside this repository.
#
# The gateway serves HTTP on :80 and HTTPS on :443 (a self-signed test
# certificate made for the run) with these routes:
#   wp.test        document route (tenant e2e), cache preset `wordpress`,
#                  private tier on; plain HTTP redirects to HTTPS (301)
#   www.wp.test    document route: redirect to https://wp.test (301)
#   shop.test      document route (tenant shop) to the same WordPress, cache
#                  preset `woocommerce`, no warm-up; HTTP redirects (308)
#   dock.wp.test   no route in the document: the Docker provider finds the
#                  WordPress container by its ployrix.gateway.* labels
#
# Checks, each printed as ok/FAIL:
#   warm-up      a post nobody asked for is a cache HIT (sitemap warm-up)
#   https        plain HTTP redirects to HTTPS (301, path and query kept);
#                pages are served over TLS with the test certificate
#   www          www.wp.test redirects to https://wp.test (301), over HTTP
#                and HTTPS, path and query kept
#   docker       the labelled container is reported by GET /providers and
#                served on dock.wp.test (HTTPS, HTTP redirects to it)
#   exclusions   wp-admin, wp-login.php, wp-json, xmlrpc.php, previews,
#                searches and the preset's cookies (wordpress_no_cache,
#                comment_author_, wp-postpass_) are never answered from the
#                cache, while the same page without them is; cart-like
#                requests (/cart/, /checkout/, ?add-to-cart=, the
#                woocommerce_items_in_cart cookie) on the woocommerce route
#   tags hidden  X-Ployrix-Cache-Tags never reaches the client
#   isolation    two hosts of two tenants keep separate copies of the same
#                path; a purge of one tenant (admin API) or by one site's
#                application leaves the other's copies alone
#   edit         a post edited through the REST API (through the gateway)
#                is served with the new title within seconds, on the post
#                and on the home page; the purge header never reaches the
#                client
#   trash        a trashed post is gone (404) within seconds
#   private      two signed-in users each get their own cached page
#                (HIT-PRIVATE), never the other's; X-Ployrix-Cache-Control
#                never reaches the client
#   logout       after signing out, the old cookie gets no private copy
#   anonymous    the anonymous home page never shows a signed-in user
#   admin        an administrator signs in through the gateway; /wp-admin/
#                and /wp-login.php work and are never cached; an anonymous
#                /wp-admin/ right after is sent to the login page
#
# Usage: scripts/wp-cache-e2e.sh
# Images (only local ones are used, nothing is pulled): GATEWAY_IMAGE
# (default ployrix-gateway:dev; built with the `docker` feature, as the
# release binaries are; build-image.sh or the Dockerfile with release
# binaries), WP_APACHE_IMAGE (wordpress:php8.3-apache), WP_CLI_IMAGE
# (wordpress:cli-php8.3, also the client and openssl), DB_IMAGE
# (mariadb:11.4). DOCKER_SOCKET (default /var/run/docker.sock, as the Docker
# daemon sees it) is mounted into the gateway's container for the Docker
# provider, which only reads (GET /containers/json, /events); the gateway
# runs as its own user with the socket's group added. Every container,
# volume and network carries the run's label and is removed on exit.
set -Eeuo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fixture="$here/tests/fixtures/wordpress/gateway-cache-fixture.php"
WP_IMAGE="${WP_APACHE_IMAGE:-wordpress:php8.3-apache}"
CLI_IMAGE="${WP_CLI_IMAGE:-wordpress:cli-php8.3}"
DB_IMAGE="${DB_IMAGE:-mariadb:11.4}"
GATEWAY_IMAGE="${GATEWAY_IMAGE:-ployrix-gateway:dev}"
DOCKER_SOCKET="${DOCKER_SOCKET:-/var/run/docker.sock}"

die() { printf '%s: %s\n' "${0##*/}" "$*" >&2; exit 2; }
command -v docker >/dev/null || die "docker is required"
[[ -f "$fixture" ]] || die "missing $fixture"
for image in "$WP_IMAGE" "$CLI_IMAGE" "$DB_IMAGE" "$GATEWAY_IMAGE"; do
  docker image inspect "$image" >/dev/null 2>&1 || die "image $image is not present locally (nothing is pulled)"
done

run="wpe2e-$(date +%s)-$$"
label="dev.ployrix.gateway-e2e=$run"
work="$(mktemp -d)"
cleanup() {
  local ids vols
  # Word splitting of the id lists is intended (ids and names have no spaces).
  ids=$(docker ps -aq --filter "label=$label" || true)
  # shellcheck disable=SC2086
  [[ -n "$ids" ]] && docker rm -f -v $ids >/dev/null || true
  vols=$(docker volume ls -q --filter "label=$label" || true)
  # shellcheck disable=SC2086
  [[ -n "$vols" ]] && docker volume rm $vols >/dev/null || true
  docker network ls -q --filter "label=$label" | while read -r n; do docker network rm "$n" >/dev/null || true; done
  rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
chmod 0755 "$work"
fails=0
ok() { printf 'ok    %s\n' "$*"; }
bad() { printf 'FAIL  %s\n' "$*"; fails=$((fails + 1)); }
# docker run for this run's containers: labelled, never pulls.
drun() { docker run --pull never --label "$label" "$@"; }

docker network create --label "$label" "$run" >/dev/null
docker volume create --label "$label" "$run-wp" >/dev/null
docker volume create --label "$label" "$run-secrets" >/dev/null
wait_for() { local n=$1; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; printf 'timed out: %s\n' "$*" >&2; return 1; }
ip_of() { docker inspect -f "{{(index .NetworkSettings.Networks \"$run\").IPAddress}}" "$1"; }

echo "== test certificate and admin token"
# Made inside the run's volume: the key never touches the host. Owned by the
# gateway's user (65532), the key and token 0400.
drun --rm --user 0 --entrypoint sh -v "$run-secrets:/s" "$CLI_IMAGE" -c '
  set -eu; cd /s
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
    -subj "/CN=wp.test" -addext "subjectAltName=DNS:wp.test,DNS:www.wp.test,DNS:shop.test,DNS:dock.wp.test" \
    -keyout tls.key -out tls.crt 2>/dev/null
  token=$(od -An -tx1 -N32 /dev/urandom | tr -d " \n")
  printf "%s" "$token" > admin-token
  printf "Authorization: Bearer %s\n" "$token" > admin-auth
  chown 65532:65532 tls.key tls.crt admin-token
  chmod 0400 tls.key admin-token admin-auth; chmod 0444 tls.crt'

# Generated for this run only.
db_pass=$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n')
wp_pass=$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n')
user_pass=$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n')

echo "== database and WordPress"
drun -d --name "$run-db" --network "$run" -e MARIADB_ROOT_PASSWORD="$db_pass" "$DB_IMAGE" >/dev/null
wait_for 120 docker exec "$run-db" mariadb -uroot -p"$db_pass" -e "
  create database if not exists wp; create user if not exists 'wp'@'%' identified by '$db_pass';
  grant all on wp.* to 'wp'@'%';"
sleep 3
wait_for 60 docker exec "$run-db" mariadb -uwp -p"$db_pass" -e 'select 1' wp
# HTTPS ends at the gateway: WordPress believes X-Forwarded-Proto, which the
# gateway sets itself (it drops a client's).
wp_env=(-e WORDPRESS_DB_HOST="$run-db" -e WORDPRESS_DB_USER=wp -e WORDPRESS_DB_PASSWORD="$db_pass" -e WORDPRESS_DB_NAME=wp
        -e "WORDPRESS_CONFIG_EXTRA=define('WP_ENVIRONMENT_TYPE','local');
if (isset(\$_SERVER['HTTP_X_FORWARDED_PROTO']) && \$_SERVER['HTTP_X_FORWARDED_PROTO'] === 'https') { \$_SERVER['HTTPS'] = 'on'; }")
# The container asks the Docker provider for a route of its own.
drun -d --name "$run-apache" --network "$run" "${wp_env[@]}" -v "$run-wp:/var/www/html" \
  --label ployrix.gateway.enable=true --label ployrix.gateway.hosts=dock.wp.test \
  --label ployrix.gateway.port=80 --label ployrix.gateway.tls=file --label "ployrix.gateway.network=$run" \
  "$WP_IMAGE" >/dev/null
wait_for 60 docker exec "$run-apache" test -f /var/www/html/wp-config.php
cli() { drun --rm --network "$run" --user 33:33 "${wp_env[@]}" -e HOME=/tmp -v "$run-wp:/var/www/html" "$CLI_IMAGE" wp "$@"; }
cli core install --url=https://wp.test --title=E2E --admin_user=admin --admin_password="$wp_pass" \
  --admin_email=admin@example.test --skip-email >/dev/null
cli option update permalink_structure '/%postname%/' >/dev/null
docker exec "$run-apache" sh -c 'cat > /var/www/html/.htaccess <<HT
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteBase /
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
HT
chown www-data /var/www/html/.htaccess'
for i in $(seq 1 10); do cli post create --post_status=publish --post_title="Post $i" --post_content="<p>Body $i</p>" >/dev/null; done
target_id=$(cli post list --post_type=post --title="Post 7" --field=ID)
trash_id=$(cli post list --post_type=post --title="Post 3" --field=ID)
cli user create alice alice@example.test --role=subscriber --display_name=AliceVisitor --user_pass="$user_pass" >/dev/null
cli user create bob bob@example.test --role=subscriber --display_name=BobVisitor --user_pass="$user_pass" >/dev/null
app_pass=$(cli user application-password create admin e2e --porcelain)

drun --rm --user 0 --entrypoint sh -v "$run-wp:/w" -v "$fixture:/fixture.php:ro" "$CLI_IMAGE" \
  -c 'mkdir -p /w/wp-content/mu-plugins && cp /fixture.php /w/wp-content/mu-plugins/gateway-cache-fixture.php &&
      chown -R 33:33 /w/wp-content/mu-plugins && chmod 0644 /w/wp-content/mu-plugins/gateway-cache-fixture.php &&
      php -l /w/wp-content/mu-plugins/gateway-cache-fixture.php >/dev/null'

echo "== gateway"
wp_ip=$(ip_of "$run-apache")
cat >"$work/gateway.json" <<JSON
{"version":1,
 "cache":{"memory_bytes":134217728},
 "listeners":[{"name":"web","address":"0.0.0.0:80","protocol":"http"},
              {"name":"websecure","address":"0.0.0.0:443","protocol":"https"}],
 "certificates":[{"name":"e2e","hosts":["wp.test","www.wp.test","shop.test","dock.wp.test"],
   "cert_path":"/secrets/tls.crt","key_path":"/secrets/tls.key"}],
 "upstreams":[{"id":"wp","tenant":"e2e","targets":[{"address":"$wp_ip:80"}]},
              {"id":"shop","tenant":"shop","targets":[{"address":"$wp_ip:80"}]}],
 "routes":[
  {"id":"wp-http","tenant":"e2e","listeners":["web"],"hosts":["wp.test"],
   "action":{"type":"redirect_https","status":301}},
  {"id":"wp-www","tenant":"e2e","listeners":["web","websecure"],"hosts":["www.wp.test"],
   "middlewares":{"redirect":{"to":"https://wp.test","status":301}},
   "action":{"type":"forward","upstream":"wp"}},
  {"id":"wp","tenant":"e2e","listeners":["websecure"],"hosts":["wp.test"],
   "middlewares":{"cache":{"preset":"wordpress","default_ttl_seconds":3600,"private":true}},
   "action":{"type":"forward","upstream":"wp"}},
  {"id":"shop-http","tenant":"shop","listeners":["web"],"hosts":["shop.test"],
   "action":{"type":"redirect_https"}},
  {"id":"shop","tenant":"shop","listeners":["websecure"],"hosts":["shop.test"],
   "middlewares":{"cache":{"preset":"woocommerce","default_ttl_seconds":3600,"private":true,"warm":{"paths":[]}}},
   "action":{"type":"forward","upstream":"shop"}}]}
JSON
chmod 0644 "$work/gateway.json"
sock_gid=$(drun --rm --user 0 --entrypoint stat -v "$DOCKER_SOCKET:/docker.sock:ro" "$CLI_IMAGE" -c %g /docker.sock) ||
  die "cannot read the Docker socket $DOCKER_SOCKET from a container (set DOCKER_SOCKET)"
drun -d --name "$run-gw" --network "$run" -e RUST_LOG=warn \
  --group-add "$sock_gid" --sysctl net.ipv4.ip_unprivileged_port_start=0 \
  -v "$work/gateway.json:/etc/ployrix-gateway/gateway.json:ro" -v "$run-secrets:/secrets:ro" \
  -v "$DOCKER_SOCKET:/var/run/docker.sock" \
  "$GATEWAY_IMAGE" --config /etc/ployrix-gateway/gateway.json --state-dir /var/lib/ployrix-gateway \
  --admin 0.0.0.0:9901 --admin-token-file /secrets/admin-token \
  --docker unix:///var/run/docker.sock --docker-network "$run" --docker-constraint "$label" \
  --docker-allow-host dock.wp.test >/dev/null
gwip=$(ip_of "$run-gw")
admin="http://$gwip:9901"
drun -d --name "$run-client" --network "$run" --user 0 -v "$run-secrets:/secrets:ro" --entrypoint sleep "$CLI_IMAGE" infinity >/dev/null
resolve=()
for h in wp.test www.wp.test shop.test dock.wp.test; do resolve+=(--resolve "$h:80:$gwip" --resolve "$h:443:$gwip"); done
# fetch <url> [curl args...]: status line, headers and body, to stdout.
# A failed request prints nothing; the check that reads it fails.
fetch() { local u=$1; shift; docker exec "$run-client" curl -sS -D - --cacert /secrets/tls.crt "${resolve[@]}" "$@" "$u" 2>/dev/null || true; }
get() { local p=$1; shift; fetch "https://wp.test$p" "$@"; }
shop() { local p=$1; shift; fetch "https://shop.test$p" "$@"; }
admin_api() { local p=$1; shift; docker exec "$run-client" curl -sS -H @/secrets/admin-auth "$@" "$admin$p" 2>/dev/null || true; }
# header <lower-case name>: the first such header's value (all of it, colons
# included), from the response on stdin.
header() { awk -v h="$1" '{ i = index($0, ":"); if (i > 1 && tolower(substr($0, 1, i - 1)) == h) {
  v = substr($0, i + 1); sub(/^[ \t]+/, "", v); gsub("\r", "", v); print v; exit } }'; }
status() { awk 'NR==1 {print $2; exit}'; }
xc() { header x-cache <<<"$1"; }
st() { status <<<"$1"; }
has() { grep -qE -- "$2" <<<"$1"; }
wait_for 30 docker exec "$run-client" curl -fs -o /dev/null --cacert /secrets/tls.crt "${resolve[@]}" https://wp.test/ ||
  { docker logs "$run-gw" 2>&1 | tail -20 >&2; die "the gateway did not serve https://wp.test/"; }

echo "== checks"
# The warm-up (home page and /wp-sitemap.xml) fills the posts without a
# visitor. Wait until it is done (its counter on the private network's admin
# API stops moving) before asking for any post: a post requested earlier
# would be filled by that request, not by the warm-up.
warmed_count() {
  docker exec "$run-client" curl -s "$admin/metrics" |
    awk '$1 == "gateway_cache_warm_total{result=\"warmed\"}" {print $2}'
}
prev="" still=0
for _ in $(seq 1 90); do
  n=$(warmed_count || true)
  if [[ -n "$n" && "$n" == "$prev" ]]; then
    still=$((still + 1)); [[ "$still" -ge 3 ]] && break
  else
    still=0
  fi
  prev=$n; sleep 1
done
[[ "$still" -ge 3 ]] || bad "warm-up: still running after 90 s (${prev:-no} pages)"
for p in /post-9/ /post-7/; do
  first=$(xc "$(get "$p")")
  [[ "$first" == HIT ]] && ok "warm-up: $p was cached before anyone asked (X-Cache $first, $prev pages warmed)" \
    || bad "warm-up: $p first request was X-Cache '${first:-none}', expected HIT ($prev pages warmed)"
done

# HTTPS: plain HTTP is redirected, pages come over TLS with the test
# certificate (curl verifies it against the run's certificate).
r=$(fetch "http://wp.test/post-9/?a=1")
loc=$(header location <<<"$r")
[[ "$(st "$r")" == 301 && "$loc" == "https://wp.test/post-9/?a=1" ]] \
  && ok "https: http://wp.test/post-9/?a=1 answers 301 to $loc" \
  || bad "https: http://wp.test/post-9/?a=1 answered $(st "$r") to '${loc:-none}'"
v=$(docker exec "$run-client" curl -s -o /dev/null --cacert /secrets/tls.crt "${resolve[@]}" \
      -w '%{http_code} %{http_version} %{ssl_verify_result}' https://wp.test/post-9/ || true)
[[ "$v" == "200 2 0" ]] && ok "https: https://wp.test/post-9/ answers 200 over HTTP/2 with the verified test certificate" \
  || bad "https: https://wp.test/post-9/ gave '$v' (code, HTTP version, verify result), expected '200 2 0'"
b=$(get /post-9/)
has "$b" 'href="https://wp.test/' && ok "https: WordPress renders https:// links behind the gateway" \
  || bad "https: the page has no https://wp.test/ links"
r=$(fetch "http://shop.test/")
[[ "$(st "$r")" == 308 ]] && ok "https: http://shop.test/ answers 308 (the action's default)" || bad "https: http://shop.test/ answered $(st "$r")"

# www: one hop to the canonical host, from either scheme.
for u in "http://www.wp.test/post-9/?x=1" "https://www.wp.test/post-9/?x=1"; do
  r=$(fetch "$u"); loc=$(header location <<<"$r")
  [[ "$(st "$r")" == 301 && "$loc" == "https://wp.test/post-9/?x=1" ]] \
    && ok "www: $u answers 301 to $loc" || bad "www: $u answered $(st "$r") to '${loc:-none}'"
done

# Docker: the WordPress container is routed by its labels alone.
routed=""
for _ in $(seq 1 30); do
  p=$(admin_api /providers)
  if has "$p" "$run-apache" && [[ "$(st "$(fetch https://dock.wp.test/)")" == 200 ]]; then routed=yes; break; fi
  sleep 1
done
if [[ -n "$routed" ]]; then
  ok "docker: GET /providers reports $run-apache"
  r=$(fetch https://dock.wp.test/)
  has "$r" "gateway-fixture-host: dock.wp.test" && [[ -z "$(xc "$r")" ]] \
    && ok "docker: https://dock.wp.test/ is served by WordPress through the label route (200, no cache on it)" \
    || bad "docker: https://dock.wp.test/ did not come from WordPress or was cached ($(st "$r"), X-Cache '$(xc "$r")')"
  r=$(fetch http://dock.wp.test/)
  [[ "$(st "$r")" =~ ^30[178]$ && "$(header location <<<"$r")" == "https://dock.wp.test/" ]] \
    && ok "docker: http://dock.wp.test/ redirects to HTTPS ($(st "$r"))" \
    || bad "docker: http://dock.wp.test/ answered $(st "$r") to '$(header location <<<"$r")'"
else
  bad "docker: the labelled container was not routed within 30 s: $(admin_api /providers | head -c 600)"
fi
[[ "$(st "$(get /)")" == 200 ]] && ok "docker: the document's own route for wp.test (no labels) still serves" \
  || bad "docker: the document's route for wp.test stopped serving"

# Exclusions: each request twice; the second must still not come from the
# cache. The plain page is cached first, so a cookie that should bypass is
# seen to bypass a copy that exists.
get / >/dev/null; [[ "$(xc "$(get /)")" == HIT ]] || bad "exclusions: / itself is not cached, the checks below prove nothing"
never_cached() { # name, fetcher, path, [curl args...]
  local name=$1 fn=$2 p=$3 r c; shift 3
  "$fn" "$p" "$@" >/dev/null
  r=$("$fn" "$p" "$@"); c=$(xc "$r")
  if [[ "$c" == BYPASS || "$c" == MISS ]] && [[ -n "$(st "$r")" ]]; then
    ok "exclusions: $name not cached (status $(st "$r"), X-Cache $c)"
  else bad "exclusions: $name answered $(st "$r") with X-Cache '${c:-none}' on the second request"; fi
}
never_cached "/wp-admin/" get /wp-admin/
never_cached "/wp-login.php" get /wp-login.php
never_cached "/wp-json/wp/v2/posts" get /wp-json/wp/v2/posts
never_cached "/xmlrpc.php" get /xmlrpc.php
never_cached "preview /?p=$target_id&preview=true" get "/?p=$target_id&preview=true"
never_cached "search /?s=Post" get "/?s=Post"
never_cached "cookie wordpress_no_cache" get / -H "Cookie: wordpress_no_cache=1"
never_cached "cookie comment_author_" get / -H "Cookie: comment_author_e2e=Visitor"
never_cached "cookie wp-postpass_" get / -H "Cookie: wp-postpass_e2e=x"
shop / >/dev/null
[[ "$(xc "$(shop /)")" == HIT ]] || bad "exclusions: shop.test / itself is not cached, the cart checks prove nothing"
never_cached "shop /cart/" shop /cart/
never_cached "shop /checkout/" shop /checkout/
never_cached "shop /?add-to-cart=$target_id" shop "/?add-to-cart=$target_id"
never_cached "shop cookie woocommerce_items_in_cart" shop / -H "Cookie: woocommerce_items_in_cart=1"

h=$(get /post-7/)
if has "$h" '^[Xx]-[Pp]loyrix-[Cc]ache-[Tt]ags:' || has "$h" '^[Xx]-[Cc]ache-[Tt]ags:'; then bad "tags hidden: a cache tag header reached the client"
else ok "tags hidden: no X-Ployrix-Cache-Tags header"; fi

# Isolation between tenants: the same path on two hosts of two tenants.
a=$(get /post-9/); s1=$(shop /post-9/); s2=$(shop /post-9/)
if [[ "$(xc "$a")" == HIT && "$(xc "$s1")" == MISS && "$(xc "$s2")" == HIT ]] &&
   has "$s1" "gateway-fixture-host: shop.test" && ! has "$s1" "gateway-fixture-host: wp.test" &&
   has "$s2" "gateway-fixture-host: shop.test" && has "$a" "gateway-fixture-host: wp.test"; then
  ok "isolation: /post-9/ cached on wp.test (tenant e2e) is a MISS on shop.test (tenant shop), each keeps its own copy"
else bad "isolation: wp.test $(xc "$a"), shop.test $(xc "$s1") then $(xc "$s2"); a host saw another's copy or nothing was cached"; fi
shop /post-7/ >/dev/null
r=$(admin_api /cache/purge -X POST -H 'Content-Type: application/json' --data '{"tenant":"shop"}')
a=$(get /post-9/); s=$(shop /post-9/)
if grep -q '"purged": *[1-9]' <<<"$r" && [[ "$(xc "$a")" == HIT && "$(xc "$s")" == MISS ]]; then
  ok "isolation: an admin purge of tenant shop ($r) left wp.test's copy (HIT), removed shop.test's (MISS)"
else bad "isolation: purge of tenant shop answered '$r'; then wp.test $(xc "$a"), shop.test $(xc "$s")"; fi
shop /post-7/ >/dev/null; shop /post-7/ >/dev/null

# Edit through the gateway (REST, application password): the plugin answers
# with X-Ployrix-Cache-Purge, which the gateway must act on and strip.
r=$(get "/wp-json/wp/v2/posts/$target_id" -u "admin:$app_pass" -X POST --data-urlencode "title=Edited Title E2E")
[[ "$(st "$r")" == 200 ]] || bad "edit: REST update answered $(st "$r")"
if has "$r" '^[Xx]-[Pp]loyrix-[Cc]ache-[Pp]urge:'; then bad "edit: purge header reached the client"
else ok "edit: purge header not passed to the client"; fi
seen_stale=""; fresh=""
for i in $(seq 1 20); do
  b=$(get /post-7/)
  [[ "$(xc "$b")" == STALE ]] && seen_stale=yes
  if has "$b" "Edited Title E2E"; then fresh="$i s ($(xc "$b"))"; break; fi
  sleep 1
done
[[ -n "$fresh" ]] && ok "edit: post shows the new title after $fresh${seen_stale:+, old copy served STALE meanwhile}" \
  || bad "edit: post still shows the old title after 20 s"
home=""
for i in $(seq 1 20); do has "$(get /)" "Edited Title E2E" && { home="$i s"; break; }; sleep 1; done
[[ -n "$home" ]] && ok "edit: home page shows the new title after $home" || bad "edit: home page still old after 20 s"
s=$(shop /post-7/)
[[ "$(xc "$s")" == HIT ]] && ! has "$s" "Edited Title E2E" \
  && ok "isolation: wp.test's purge did not reach shop.test's copy of /post-7/ (still HIT, old title)" \
  || bad "isolation: shop.test /post-7/ after wp.test's purge: X-Cache $(xc "$s")"

# Trash through the gateway: the page must go away, not stay cached.
get /post-3/ >/dev/null; get /post-3/ >/dev/null
r=$(get "/wp-json/wp/v2/posts/$trash_id" -u "admin:$app_pass" -X DELETE)
[[ "$(st "$r")" == 200 ]] || bad "trash: REST delete answered $(st "$r")"
gone=""
for i in $(seq 1 30); do [[ "$(st "$(get /post-3/)")" == 404 ]] && { gone="$i s"; break; }; sleep 1; done
[[ -n "$gone" ]] && ok "trash: /post-3/ answers 404 after $gone" || bad "trash: /post-3/ still served after 30 s"

# Signed-in visitors: a real sign-in through the gateway (HTTPS, secure
# cookies); each user gets their own private copy, never the other's.
login() { # user password -> the cookie jar /tmp/j.<user> in the client; prints the path-/ cookies as a header value
  docker exec "$run-client" sh -c 'curl -s -o /dev/null --cacert /secrets/tls.crt --resolve "wp.test:443:$3" \
      -c /tmp/j.$1 -b "wordpress_test_cookie=WP%20Cookie%20check" \
      --data-urlencode "log=$1" --data-urlencode "pwd=$2" -d "wp-submit=Log+In&testcookie=1" "https://wp.test/wp-login.php" &&
    awk -F"\t" "{sub(/^#HttpOnly_/, \"\")} !/^#/ && NF>=7 && \$3==\"/\" && \$6!=\"wordpress_test_cookie\" {printf \"%s%s=%s\", (n++?\"; \":\"\"), \$6, \$7}" /tmp/j.$1' \
    sh "$1" "$2" "$gwip" || true
}
ca=$(login alice "$user_pass"); cb=$(login bob "$user_pass")
has "$ca" wordpress_logged_in_ && has "$cb" wordpress_logged_in_ || bad "private: sign-in failed"
get / -H "Cookie: $ca" >/dev/null; get / -H "Cookie: $cb" >/dev/null
a=$(get / -H "Cookie: $ca"); b=$(get / -H "Cookie: $cb")
[[ "$(xc "$a")" == HIT-PRIVATE && "$(xc "$b")" == HIT-PRIVATE ]] \
  && ok "private: both users answered from their own private copy (HIT-PRIVATE)" \
  || bad "private: expected HIT-PRIVATE for both, got '$(xc "$a")' and '$(xc "$b")'"
if has "$a" AliceVisitor && ! has "$a" BobVisitor && has "$b" BobVisitor && ! has "$b" AliceVisitor; then
  ok "private: each user sees only their own name"
else bad "private: a user's page shows the wrong user"; fi
if has "$a" '^[Xx]-[Pp]loyrix-[Cc]ache-[Cc]ontrol:'; then bad "private: X-Ployrix-Cache-Control reached the client"
else ok "private: X-Ployrix-Cache-Control not passed to the client"; fi

# Sign out with the nonce from Alice's own page; her old cookie must then get
# no private copy.
logout=$(grep -o -E 'wp-login\.php\?action=logout(&amp;|&#038;|&)_wpnonce=[0-9a-f]+' <<<"$a" | head -1 | sed -E 's/&amp;|&#038;/\&/' || true)
[[ -n "$logout" ]] || bad "logout: no logout link on Alice's page"
get "/$logout" -H "Cookie: $ca" >/dev/null
a2=$(get / -H "Cookie: $ca")
if [[ "$(xc "$a2")" != HIT-PRIVATE ]] && ! has "$a2" AliceVisitor; then
  ok "logout: the old cookie gets no private copy ($(xc "$a2"))"
else bad "logout: Alice's private page still served after sign-out"; fi
b2=$(get / -H "Cookie: $cb")
[[ "$(xc "$b2")" == HIT-PRIVATE ]] && has "$b2" BobVisitor \
  && ok "logout: Bob's private copy is untouched by Alice's sign-out (HIT-PRIVATE)" \
  || bad "logout: Bob's page after Alice's sign-out: X-Cache '$(xc "$b2")'"

anon=$(get /)
if has "$anon" 'AliceVisitor|BobVisitor|wpadminbar'; then bad "anonymous: home page shows a signed-in user"
else ok "anonymous: home page shows no signed-in user ($(xc "$anon"))"; fi

# Administrative routes through the gateway.
r1=$(get /wp-login.php); r2=$(get /wp-login.php)
[[ "$(st "$r2")" == 200 ]] && has "$r2" 'id="loginform"' && [[ "$(xc "$r1")" == BYPASS && "$(xc "$r2")" == BYPASS ]] \
  && ok "admin: /wp-login.php shows the login form, never cached (BYPASS, BYPASS)" \
  || bad "admin: /wp-login.php answered $(st "$r2"), X-Cache '$(xc "$r1")', '$(xc "$r2")'"
login admin "$wp_pass" >/dev/null
d1=$(get /wp-admin/ -b /tmp/j.admin); d2=$(get /wp-admin/ -b /tmp/j.admin)
[[ "$(st "$d1")" == 200 && "$(st "$d2")" == 200 ]] && has "$d2" 'id="wpadminbar"' && has "$d2" 'wp-admin/edit.php' \
  && [[ "$(xc "$d1")" == BYPASS && "$(xc "$d2")" == BYPASS ]] \
  && ok "admin: the dashboard works for the administrator through the gateway, never cached (BYPASS, BYPASS)" \
  || bad "admin: /wp-admin/ answered $(st "$d1"), $(st "$d2") with X-Cache '$(xc "$d1")', '$(xc "$d2")'"
e=$(get /wp-admin/edit.php -b /tmp/j.admin)
[[ "$(st "$e")" == 200 ]] && has "$e" "Edited Title E2E" && [[ "$(xc "$e")" == BYPASS ]] \
  && ok "admin: /wp-admin/edit.php lists the edited post (BYPASS)" \
  || bad "admin: /wp-admin/edit.php answered $(st "$e") with X-Cache '$(xc "$e")'"
n=$(get /wp-admin/)
[[ "$(st "$n")" == 302 ]] && has "$(header location <<<"$n")" "wp-login.php" && ! has "$n" 'id="wpadminbar"' \
  && ok "admin: an anonymous /wp-admin/ right after is sent to the login page ($(st "$n"))" \
  || bad "admin: an anonymous /wp-admin/ answered $(st "$n") (X-Cache '$(xc "$n")')"

echo "== $fails failure(s)"
[[ "$fails" -eq 0 ]]
