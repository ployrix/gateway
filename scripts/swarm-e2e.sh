#!/usr/bin/env bash
# Swarm mode end to end, inside a disposable Docker-in-Docker engine (the
# host's Docker is never put into Swarm mode):
#   - a one-node swarm, an attachable overlay network, an nginx service
#     with ployrix.gateway.* labels under deploy.labels;
#   - the gateway (image built with the docker feature) on that network
#     with --docker-swarm, reached through a published port;
#   - the service answers through the gateway at its virtual IP, a label
#     change moves the route, removing the service removes it.
#
# Usage: scripts/swarm-e2e.sh <gateway-image>   (GATEWAY_FEATURES=docker scripts/build-image.sh <tag>)
set -Eeuo pipefail

image=${1:?usage: $0 <gateway-image built with the docker feature>}
dind=docker:29-dind
app=nginx:alpine
run="swarm-e2e-$(date +%s)-$$"
name="ployrix-test-$run"

cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker volume rm "$name-certs" >/dev/null 2>&1 || true
}
trap cleanup EXIT

for i in "$dind" "$app" "$image"; do
  docker image inspect "$i" >/dev/null 2>&1 || { echo "missing image: $i" >&2; exit 1; }
done

inner() { docker exec "$name" "$@"; }

echo "== Docker-in-Docker $dind ($name)"
# The inner engine's TCP API stays on its default TLS port, unpublished.
docker run -d --privileged --name "$name" --label "ployrix.test.run=$run" "$dind" >/dev/null
for _ in $(seq 1 60); do inner docker info >/dev/null 2>&1 && break; sleep 1; done
inner docker info >/dev/null

echo "== images into the inner engine"
platform="linux/$(docker version -f '{{.Server.Arch}}')"
for i in "$image" "$app"; do
  docker save --platform "$platform" "$i" | docker exec -i "$name" docker load >/dev/null
done

echo "== swarm, network, service"
inner docker swarm init --advertise-addr 127.0.0.1 >/dev/null
inner docker network create -d overlay --attachable web >/dev/null
inner docker service create -d --name shop --network web \
  --label ployrix.gateway.enable=true \
  --label ployrix.gateway.hosts=shop.test \
  --label ployrix.gateway.port=80 \
  --label ployrix.gateway.tls=off \
  "$app" >/dev/null
# A service without labels is not routed.
inner docker service create -d --name hidden --network web "$app" >/dev/null

echo "== gateway with --docker-swarm"
inner docker run -d --name gw --network web -p 18080:80 \
  -v /var/run/docker.sock:/var/run/docker.sock:ro --user 0 \
  "$image" --docker unix:///var/run/docker.sock --docker-swarm --docker-network web \
  --state-dir /var/lib/ployrix-gateway >/dev/null

get() { inner wget -q -T 3 -O - --header "Host: $1" http://127.0.0.1:18080/ 2>/dev/null; }
status() { inner wget -q -T 3 -S -O /dev/null --header "Host: $1" http://127.0.0.1:18080/ 2>&1 | awk '/HTTP\//{print $2; exit}'; }

wait_for() { # host want
  for _ in $(seq 1 60); do
    [[ "$(status "$1")" == "$2" ]] && return 0
    sleep 1
  done
  echo "FAIL: $1 did not answer $2 (last: $(status "$1"))" >&2
  inner docker logs gw 2>&1 | tail -20 >&2
  exit 1
}

wait_for shop.test 200
get shop.test | grep -q "Welcome to nginx" || { echo "FAIL: not nginx's page" >&2; exit 1; }
echo "ok: shop.test served through the service's virtual IP"

[[ "$(status hidden.test)" == "404" ]] || { echo "FAIL: an unlabelled service answered" >&2; exit 1; }
echo "ok: an unlabelled service is not routed"

inner docker service update -d --label-add ployrix.gateway.hosts=store.test shop >/dev/null
wait_for store.test 200
wait_for shop.test 404
echo "ok: a label change moves the route"

inner docker service rm shop >/dev/null
# With no labelled service left the provider's :80 listener closes too.
gone=""
for _ in $(seq 1 60); do
  st=$(status store.test || true)
  if [[ "$st" == "404" || -z "$st" ]]; then gone=1; break; fi
  sleep 1
done
[[ -n "$gone" ]] || { echo "FAIL: store.test still answered after the service was removed" >&2; exit 1; }
echo "ok: a removed service is no longer routed"

echo "swarm-e2e: all checks passed"
