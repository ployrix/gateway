#!/usr/bin/env bash
# Gateway API controller against a real cluster: a disposable K3s in
# Docker (the image Ployrix's own Kubernetes tests pin), the Gateway API
# CRDs bundled in that image, and a backend container. The experimental
# kinds (TCPRoute, TLSRoute, BackendTLSPolicy) are tested after that, with the experimental
# CRDs of the same Gateway API release: a pinned download checked by its
# SHA-256, or a copy named by PGW_GATEWAY_API_EXPERIMENTAL.
#
#   scripts/k8s-e2e.sh            # controller in this process (cargo test)
#   scripts/k8s-e2e.sh --in-cluster <image>
#                                 # also deploy deploy/kubernetes/ployrix-gateway.yaml
#                                 # with <image> (built with GATEWAY_FEATURES=release,kubernetes)
#   scripts/k8s-e2e.sh --in-cluster <image> --nodes 3
#                                 # the same on a cluster of 3 K3s nodes: two gateway
#                                 # replicas on different nodes, backends across
#                                 # nodes, status written once, a replica removed
#                                 # while requests run
#
# Only containers labelled with this run's id are created and removed.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
k3s_image="rancher/k3s:v1.33.4-k3s1"
backend_image="nginx:alpine"
run="pgw-e2e-$$-$(date +%s)"
label="dev.ployrix.gateway-test=${run}"
work="$(mktemp -d "${TMPDIR:-/tmp}/${run}.XXXXXX")"
kubeconfig="${work}/kubeconfig"
image=""
gwapi_version="v1.2.1"
gwapi_url="https://github.com/kubernetes-sigs/gateway-api/releases/download/${gwapi_version}/experimental-install.yaml"
gwapi_sha256="d3aa6723a3306770cffb601ee22af3d35da43acfa1ca547fc0d3bce08dad66e7"

nodes=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --in-cluster) image="${2:?--in-cluster needs an image}"; shift 2 ;;
    --nodes) nodes="${2:?--nodes needs a number}"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ "${nodes}" =~ ^[1-9]$ ]] || { echo "--nodes must be 1 to 9" >&2; exit 2; }
if [[ "${nodes}" -gt 1 && -z "${image}" ]]; then
  echo "--nodes needs --in-cluster" >&2
  exit 2
fi
net="${run}-net"
token="$(openssl rand -hex 24)"

cleanup() {
  # A privileged K3s container can refuse removal while it is still being
  # killed: retry until none of this run's containers is left.
  local left
  for _ in 1 2 3 4 5; do
    left="$(docker ps -aq --filter "label=${label}")"
    [[ -z "${left}" ]] && break
    xargs -r docker rm -f <<<"${left}" >/dev/null 2>&1 || true
    sleep 2
  done
  [[ -z "$(docker ps -aq --filter "label=${label}")" ]] \
    || echo "warning: containers labelled ${label} are left; remove them with: docker rm -f \$(docker ps -aq --filter label=${label})" >&2
  docker network ls -q --filter "label=${label}" | xargs -r docker network rm >/dev/null 2>&1 || true
  rm -rf -- "${work}"
}
trap cleanup EXIT

kc() { KUBECONFIG="${kubeconfig}" kubectl "$@"; }

# Several nodes: where the replicas run, requests across nodes, status
# written once, and a replica removed while requests run.
multi_node() {
  echo "== multi-node (${nodes} nodes)"
  local sel=app.kubernetes.io/name=ployrix-gateway
  kc -n ployrix-gateway wait --for=condition=Ready pod -l "${sel}" --timeout=120s >/dev/null
  local gw_nodes
  gw_nodes="$(kc -n ployrix-gateway get pod -l "${sel}" -o jsonpath='{range .items[*]}{.spec.nodeName}{"\n"}{end}' | sort -u | grep -c .)"
  [[ "${gw_nodes}" -eq 2 ]] || { kc -n ployrix-gateway get pod -o wide >&2; echo "gateway replicas share a node" >&2; exit 1; }
  echo "gateway replicas on 2 different nodes"

  # Every replica reaches backends on other nodes than its own.
  # bash 3.2 has no associative arrays: "pod node" lines in a file.
  kc -n demo get pod -l app=web -o jsonpath='{range .items[*]}{.metadata.name} {.spec.nodeName}{"\n"}{end}' >"${work}/web-pods"
  local gp gip gnode seen body served snode cross
  while read -r gp gip gnode; do
    seen=""
    cross=0
    for _ in $(seq 1 40); do
      body="$(docker exec "${run}-k3s" wget -qO- -T 3 --header 'Host: web.demo.test' "http://${gip}/" 2>/dev/null || true)"
      served="${body#nginx pod=}"
      snode="$(awk -v p="${served}" '$1 == p { print $2 }' "${work}/web-pods")"
      [[ -n "${served}" && -n "${snode}" ]] || continue
      [[ " ${seen} " == *" ${served} "* ]] || seen="${seen} ${served}"
      [[ "${snode}" != "${gnode}" ]] && cross=1
    done
    echo "replica ${gp} on ${gnode}: backends${seen}"
    [[ "$(wc -w <<<"${seen}")" -eq "${nodes}" && "${cross}" -eq 1 ]] \
      || { echo "replica ${gp} did not reach every backend across nodes" >&2; exit 1; }
  done < <(kc -n ployrix-gateway get pod -l "${sel}" -o jsonpath='{range .items[*]}{.metadata.name} {.status.podIP} {.spec.nodeName}{"\n"}{end}')

  # Two replicas compute the same status: it is written once, not flipped.
  local rv1 rv2 grv1 grv2
  rv1="$(kc -n demo get httproute web -o jsonpath='{.metadata.resourceVersion}')"
  grv1="$(kc -n demo get gateway public -o jsonpath='{.metadata.resourceVersion}')"
  sleep 20
  rv2="$(kc -n demo get httproute web -o jsonpath='{.metadata.resourceVersion}')"
  grv2="$(kc -n demo get gateway public -o jsonpath='{.metadata.resourceVersion}')"
  [[ "${rv1}" == "${rv2}" && "${grv1}" == "${grv2}" ]] \
    || { echo "status keeps changing: route ${rv1}->${rv2}, gateway ${grv1}->${grv2}" >&2; exit 1; }
  echo "status stable for 20 s with 2 replicas"

  # Replicas removed one after the other while requests run through the
  # Service (the window where nodes still send to a terminating pod).
  local svc victim ok fail total_fail=0 round
  svc="$(kc -n ployrix-gateway get service ployrix-gateway -o jsonpath='{.spec.clusterIP}')"
  for round in 1 2; do
    victim="$(kc -n ployrix-gateway get pod -l "${sel}" --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}')"
    docker exec "${run}-k3s" sh -c "ok=0; fail=0; end=\$((\$(date +%s) + 30)); while [ \$(date +%s) -lt \$end ]; do if wget -qO- -T 3 --header 'Host: web.demo.test' http://${svc}/ >/dev/null 2>&1; then ok=\$((ok+1)); else fail=\$((fail+1)); fi; done; echo \$ok \$fail" >"${work}/failover" &
    local loop=$!
    sleep 5
    kc -n ployrix-gateway delete pod "${victim}" --wait=false >/dev/null
    wait "${loop}"
    read -r ok fail <"${work}/failover"
    echo "round ${round}: replica ${victim} removed during 30 s of requests: ${ok} answered, ${fail} failed"
    [[ "${ok}" -gt 0 ]] || { echo "no request answered" >&2; exit 1; }
    total_fail=$((total_fail + fail))
    kc -n ployrix-gateway rollout status deployment/ployrix-gateway --timeout=180s >/dev/null
    kc -n ployrix-gateway wait --for=delete pod "${victim}" --timeout=120s >/dev/null 2>&1 || true
  done
  [[ "${total_fail}" -eq 0 ]] || { echo "requests failed while replicas were removed" >&2; exit 1; }
}

# A Gateway and the classes are deleted and made anew, as `kubectl replace
# --force` does: no request fails, and who waits for the hosts gets none.
made_anew() {
  echo "== a Gateway and the classes made anew"
  local svc ok fail host said i
  kc create namespace waits >/dev/null
  kc apply -f - >/dev/null <<'YAML'
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: waits, namespace: waits }
spec:
  ingressClassName: ployrix
  rules:
    - { host: web.demo.test, http: { paths: [{ path: /, pathType: Prefix, backend: { service: { name: none, port: { number: 80 } } } }] } }
    - { host: closed.demo.test, http: { paths: [{ path: /, pathType: Prefix, backend: { service: { name: none, port: { number: 80 } } } }] } }
YAML
  sleep 3
  svc="$(kc -n ployrix-gateway get service ployrix-gateway -o jsonpath='{.spec.clusterIP}')"
  # One host of a route, one of an Ingress.
  docker exec "${run}-k3s" sh -c "ok=0; fail=0; end=\$((\$(date +%s) + 45)); while [ \$(date +%s) -lt \$end ]; do for h in web closed; do if wget -qO- -T 3 --header \"Host: \$h.demo.test\" http://${svc}/ >/dev/null 2>&1; then ok=\$((ok+1)); else fail=\$((fail+1)); fi; done; done; echo \$ok \$fail" >"${work}/anew" &
  local loop=$!
  sleep 3
  kc -n demo get gateway public -o jsonpath='{.metadata.uid}' >"${work}/uid"
  kc -n demo delete gateway public >/dev/null
  kc delete ingressclass ployrix >/dev/null
  sleep 4
  kc apply -f - >/dev/null <<'YAML'
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: { name: public, namespace: demo }
spec:
  gatewayClassName: ployrix
  listeners:
    - { name: http, port: 80, protocol: HTTP }
---
apiVersion: networking.k8s.io/v1
kind: IngressClass
metadata: { name: ployrix }
spec: { controller: ployrix.dev/gateway }
YAML
  sleep 8
  kc delete gatewayclass ployrix >/dev/null
  sleep 4
  kc apply -f - >/dev/null <<'YAML'
apiVersion: gateway.networking.k8s.io/v1
kind: GatewayClass
metadata: { name: ployrix }
spec: { controllerName: ployrix.dev/gateway }
YAML
  wait "${loop}"
  read -r ok fail <"${work}/anew"
  echo "Gateway, GatewayClass and IngressClass deleted for 4 s each: ${ok} answered, ${fail} failed"
  [[ "${ok}" -gt 0 && "${fail}" -eq 0 ]] || { echo "requests failed while they were made anew" >&2; exit 1; }
  [[ "$(kc -n demo get gateway public -o jsonpath='{.metadata.uid}')" != "$(cat "${work}/uid")" ]] \
    || { echo "the Gateway is still the old one" >&2; exit 1; }
  # One that stays away is over after ten seconds.
  kc -n demo delete gateway public >/dev/null
  for i in $(seq 1 30); do
    said="$(docker exec "${run}-k3s" wget -S -O /dev/null -T 3 --header 'Host: web.demo.test' "http://${svc}/" 2>&1 || true)"
    grep -q 'HTTP/1.1 503' <<<"${said}" && break
    sleep 1
  done
  [[ "${i}" -ge 6 && "${i}" -lt 30 ]] \
    || { echo "the deleted Gateway was gone after ${i} s: ${said}" >&2; exit 1; }
  echo "a Gateway that stays away: its host is free after ${i} s"
  kc delete namespace waits >/dev/null
  kc apply -f - >/dev/null <<'YAML'
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: { name: public, namespace: demo }
spec:
  gatewayClassName: ployrix
  listeners:
    - { name: http, port: 80, protocol: HTTP }
YAML
  for host in web closed; do
    for i in $(seq 1 60); do
      docker exec "${run}-k3s" wget -qO- -T 3 --header "Host: ${host}.demo.test" "http://${svc}/" 2>/dev/null | grep 'nginx pod=' >/dev/null && break
      sleep 1
    done
    [[ "${i}" -lt 60 ]] || { echo "${host}.demo.test is not served again" >&2; exit 1; }
  done
}

# A route without host names answers for no name of another namespace, on no
# port, and neither for one whose route cannot be served for the moment.
names_stay() {
  echo "== a route for every host in another namespace"
  local sel=app.kubernetes.io/name=ployrix-gateway ip host want got i
  kc create namespace anybody >/dev/null
  kc apply -f - >/dev/null <<'YAML'
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: { name: any, namespace: anybody }
spec:
  gatewayClassName: ployrix
  listeners:
    - { name: any, port: 8092, protocol: HTTP }
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: { name: any, namespace: anybody }
spec:
  parentRefs: [{ name: any }]
  rules: [{ filters: [{ type: RequestRedirect, requestRedirect: { hostname: anybody.demo.test, statusCode: 302 } }] }]
YAML
  kc -n late patch httproute late --type=json \
    -p '[{"op":"add","path":"/spec/rules/0/filters/-","value":{"type":"ExtensionRef","extensionRef":{"group":"example.test","kind":"Unknown","name":"x"}}}]' >/dev/null
  while read -r ip; do
    while read -r host want; do
      for i in $(seq 1 30); do
        got="$(docker exec "${run}-k3s" wget -S -O /dev/null -T 3 --header "Host: ${host}" "http://${ip}:8092/" 2>&1 || true)"
        grep -qi "${want}" <<<"${got}" && break
        sleep 1
      done
      grep -qi "${want}" <<<"${got}" || { echo "${host}: expected '${want}', got: ${got}" >&2; exit 1; }
    done <<'HOSTS'
free.demo.test location:.*anybody.demo.test
web.demo.test HTTP/1.1.404
late.demo.test HTTP/1.1.404
HOSTS
  done < <(kc -n ployrix-gateway get pod -l "${sel}" --field-selector=status.phase=Running -o jsonpath='{range .items[*]}{.status.podIP}{"\n"}{end}')
  got="$(kc -n late get httproute late -o jsonpath='{.status.parents[0].conditions[?(@.type=="ployrix.dev/Serves")].reason}')"
  [[ "${got}" == "Kept" ]] || { echo "the waiting route's name is not kept: ${got}" >&2; exit 1; }
  echo "in-cluster: names of other namespaces, served or waiting, stay out of a route for every host"
}

# For a failure: what the gateway wrote into the statuses, and its log.
told() {
  kc get gateways,httproutes -A -o jsonpath='{range .items[*]}{.kind} {.metadata.namespace}/{.metadata.name} {.metadata.creationTimestamp} {.status}{"\n"}{end}' >&2 || true
  kc -n ployrix-gateway get pod -o wide >&2 || true
  kc -n ployrix-gateway logs -l app.kubernetes.io/name=ployrix-gateway --prefix --tail=60 >&2 || true
}

# What is served stays when an older Gateway and route ask for it later, also
# after every replica was replaced (they start without files).
served_stays() {
  echo "== an older Gateway and route changed later"
  local sel=app.kubernetes.io/name=ployrix-gateway programmed="" ip got i
  kc create namespace late >/dev/null
  kc apply -f - >/dev/null <<'YAML'
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: { name: late, namespace: late }
spec:
  gatewayClassName: ployrix
  listeners:
    - { name: own, port: 8090, protocol: HTTP, hostname: late.demo.test }
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: { name: late, namespace: late }
spec:
  parentRefs: [{ name: late }]
  hostnames: [late.demo.test]
  rules: [{ filters: [{ type: RequestRedirect, requestRedirect: { hostname: moved.demo.test, statusCode: 302 } }] }]
YAML
  local own='{.status.listeners[0].conditions[?(@.type=="Programmed")]'
  for i in $(seq 1 60); do
    programmed="$(kc -n late get gateway late -o jsonpath="${own}.status}")"
    [[ "${programmed}" == "True" ]] && break
    sleep 1
  done
  [[ "${programmed}" == "True" ]] || { echo "the newer Gateway is not served" >&2; exit 1; }
  # The route may be seen after its Gateway, and has its name from then on.
  local route='{.status.parents[0].conditions[?(@.type=="ployrix.dev/Serves")].status}'
  for i in $(seq 1 60); do
    got="$(kc -n late get httproute late -o jsonpath="${route}")"
    [[ "${got}" == "True" ]] && break
    sleep 1
  done
  [[ "${got}" == "True" ]] || { echo "the newer route is not served" >&2; told; exit 1; }
  kc -n demo patch gateway public --type=json \
    -p '[{"op":"add","path":"/spec/listeners/-","value":{"name":"grab","port":8090,"protocol":"TCP"}},{"op":"add","path":"/spec/listeners/-","value":{"name":"same","port":8090,"protocol":"HTTP","hostname":"late.demo.test"}}]' >/dev/null
  kc -n demo patch httproute web --type=json \
    -p '[{"op":"add","path":"/spec/hostnames/-","value":"late.demo.test"}]' >/dev/null
  sleep 5
  kc -n ployrix-gateway delete pod -l "${sel}" --wait=true >/dev/null
  kc -n ployrix-gateway rollout status deployment/ployrix-gateway --timeout=180s >/dev/null
  sleep 5
  while read -r ip; do
    got="$(docker exec "${run}-k3s" wget -S -O /dev/null -T 3 --header 'Host: late.demo.test' "http://${ip}:8090/" 2>&1 || true)"
    grep -qi 'location: http://moved.demo.test' <<<"${got}" \
      || { echo "the older route or Gateway took what was served: ${got}" >&2; told; exit 1; }
  done < <(kc -n ployrix-gateway get pod -l "${sel}" --field-selector=status.phase=Running -o jsonpath='{range .items[*]}{.status.podIP}{"\n"}{end}')
  # What is served is remembered in the statuses.
  local serves='.conditions[?(@.type=="ployrix.dev/Serves")]' said
  said="$(kc -n late get gateway late -o jsonpath="{.status.listeners[0]${serves}.status} {.status.listeners[0]${serves}.message}")"
  [[ "${said}" == "True HTTP on port 8090 for late.demo.test (ployrix.dev/gateway)" ]] \
    || { echo "the newer listener's status says: ${said}" >&2; exit 1; }
  said="$(kc -n late get httproute late -o jsonpath="{.status.parents[0]${serves}.status} {.status.parents[0]${serves}.message}")"
  # (On this port by the leave of its own Gateway.)
  [[ "${said}" == "True late.demo.test:8090@late" ]] \
    || { echo "the newer route's status says: ${said}" >&2; exit 1; }
  echo "older route: $(kc -n demo get httproute web -o jsonpath="{.status.parents[0]${serves}.message}")"
  echo "older Gateway: $(kc -n demo get gateway public -o jsonpath='{range .status.listeners[*]}{.name}={.conditions[?(@.type=="Accepted")].reason} {end}')"
}

# deploy/kubernetes/ployrix-gateway.yaml with the image under test.
manifest() {
  sed "s#image: ghcr.io/ployrix/gateway:.*#image: ${image}#" "${here}/deploy/kubernetes/ployrix-gateway.yaml" \
    | sed "s#replicas: 2#replicas: ${replicas}#"
}

# The gateway from the manifest on a cluster without the Gateway API.
deploy() {
  echo "== in-cluster (${image}), without the Gateway API"
  docker save "${image}" "${backend_image}" >"${work}/images.tar"
  for n in "${run}-k3s" ${agents[@]+"${agents[@]}"}; do
    docker exec -i "${n}" ctr images import - <"${work}/images.tar" >/dev/null
  done
  local said
  said="$(manifest | kc apply -f - 2>&1 >/dev/null || true)"
  [[ "${said}" == *'no matches for kind "GatewayClass"'* && "$(grep -c . <<<"${said}")" -le 2 ]] \
    || { echo "the manifest was not applied as expected: ${said}" >&2; exit 1; }
  kc create namespace demo >/dev/null
  # Each backend answers with its pod name, so a test can see which node served.
  kc apply -f - >/dev/null <<YAML
apiVersion: apps/v1
kind: Deployment
metadata: { name: web, namespace: demo }
spec:
  replicas: ${nodes}
  selector: { matchLabels: { app: web } }
  template:
    metadata: { labels: { app: web } }
    spec:
      topologySpreadConstraints:
        - { maxSkew: 1, topologyKey: kubernetes.io/hostname, whenUnsatisfiable: DoNotSchedule, labelSelector: { matchLabels: { app: web } } }
      containers:
        - name: web
          image: ${backend_image}
          command: [sh, -c, 'echo "nginx pod=\$HOSTNAME" > /usr/share/nginx/html/index.html && exec nginx -g "daemon off;"']
          ports: [{ containerPort: 80 }]
YAML
  kc -n demo expose deployment web --port=80 >/dev/null
  kc -n ployrix-gateway rollout status deployment/ployrix-gateway --timeout=180s
  kc -n demo rollout status deployment/web --timeout=180s
}

# Ingresses, asked for through the gateway's Service from here.
ingresses() {
  echo "== Ingress"
  local sel=app.kubernetes.io/name=ployrix-gateway i got want address held
  openssl req -newkey rsa:2048 -nodes -subj "/CN=shop.demo.test" \
    -keyout "${work}/shop.key" -out "${work}/shop.csr" 2>/dev/null
  printf 'subjectAltName=DNS:shop.demo.test\nbasicConstraints=CA:FALSE\n' >"${work}/shop.ext"
  openssl x509 -req -days 1 -in "${work}/shop.csr" -CA "${work}/ca.crt" -CAkey "${work}/ca.key" \
    -CAcreateserial -extfile "${work}/shop.ext" -out "${work}/shop.crt" 2>/dev/null
  kc create namespace old >/dev/null
  # Made first, and wants a host of its own for now.
  kc apply -f - >/dev/null <<'YAML'
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: old, namespace: old }
spec:
  ingressClassName: ployrix
  rules: [{ host: old.demo.test, http: { paths: [{ path: /, pathType: Prefix, backend: { service: { name: none, port: { number: 80 } } } }] } }]
YAML
  sleep 2
  kc -n demo create secret tls shop --cert="${work}/shop.crt" --key="${work}/shop.key" >/dev/null
  kc apply -f - >/dev/null <<'YAML'
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop
  namespace: demo
  annotations:
    nginx.ingress.kubernetes.io/rewrite-target: /$2
    nginx.ingress.kubernetes.io/proxy-body-size: 1k
spec:
  ingressClassName: ployrix
  tls: [{ hosts: [shop.demo.test], secretName: shop }]
  rules:
    - host: shop.demo.test
      http:
        paths:
          - { path: "/shop(/|$)(.*)", pathType: ImplementationSpecific, backend: { service: { name: web, port: { number: 80 } } } }
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: closed
  namespace: demo
  annotations: { nginx.ingress.kubernetes.io/auth-url: "https://sign-in.demo.test/" }
spec:
  ingressClassName: ployrix
  rules: [{ host: closed.demo.test, http: { paths: [{ path: /admin, pathType: Prefix, backend: { service: { name: web, port: { number: 80 } } } }] } }]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: beside, namespace: demo }
spec:
  ingressClassName: ployrix
  rules: [{ host: closed.demo.test, http: { paths: [{ path: /, pathType: Prefix, backend: { service: { name: web, port: { number: 80 } } } }] } }]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: theirs, namespace: demo }
spec:
  ingressClassName: another
  rules: [{ host: theirs.demo.test, http: { paths: [{ path: /, pathType: Prefix, backend: { service: { name: web, port: { number: 80 } } } }] } }]
YAML
  served_ingresses() {
    # Through every replica: name, path, options, what the answer has.
    local pod
    for pod in $(kc -n ployrix-gateway get pod -l "${sel}" --field-selector=status.phase=Running -o name); do
      kc -n ployrix-gateway port-forward "${pod}" 0:80 0:443 >"${work}/forward" 2>&1 &
      local forward=$! plain="" tls=""
      for i in $(seq 1 50); do
        plain="$(sed -n 's/^Forwarding from 127.0.0.1:\([0-9]*\) -> 80$/\1/p' "${work}/forward")"
        tls="$(sed -n 's/^Forwarding from 127.0.0.1:\([0-9]*\) -> 443$/\1/p' "${work}/forward")"
        [[ -n "${plain}" && -n "${tls}" ]] && break
        sleep 0.2
      done
      ask() { # url, what is expected, curl options
        local url="$1" want="$2"
        shift 2
        for i in $(seq 1 30); do
          got="$(curl -sS -i -m 5 --cacert "${work}/ca.crt" \
            --connect-to "::127.0.0.1:$([[ "${url}" == https:* ]] && echo "${tls}" || echo "${plain}")" "$@" "${url}" 2>&1 || true)"
          grep -qi -- "${want}" <<<"${got}" && return
          sleep 1
        done
        kill "${forward}" 2>/dev/null || true
        echo "${pod}: ${url}: expected '${want}', got: ${got}" >&2
        kc -n ployrix-gateway logs "${pod}" | tail -30 >&2
        exit 1
      }
      ask https://shop.demo.test/shop/index.html 'nginx pod='
      ask http://shop.demo.test/shop/x '^location: https://shop.demo.test/shop/x'
      ask https://shop.demo.test/shop/ '^HTTP/[0-9.]* 413' --data-binary "$(printf '%2000s' x)"
      ask https://shop.demo.test/other '^HTTP/[0-9.]* 404'
      # What an Ingress that is not served was to protect goes to no other.
      ask http://closed.demo.test/admin/x '^HTTP/1.1 503'
      ask http://closed.demo.test/ '^HTTP/1.1 200'
      ask http://theirs.demo.test/ '^HTTP/1.1 404'
      ask http://old.demo.test/ '^HTTP/1.1 503'
      kill "${forward}" 2>/dev/null || true
      wait "${forward}" 2>/dev/null || true
    done
  }
  served_ingresses

  for i in $(seq 1 90); do
    address="$(kc -n demo get ingress shop -o jsonpath='{.status.loadBalancer.ingress[0].ip}')"
    want="$(kc -n ployrix-gateway get service ployrix-gateway -o jsonpath='{.status.loadBalancer.ingress[*].ip}')"
    [[ -n "${address}" && " ${want} " == *" ${address} "* ]] && break
    sleep 1
  done
  [[ -n "${address}" && " ${want} " == *" ${address} "* ]] \
    || { echo "the Ingress has the address '${address}', the Service '${want}'" >&2; exit 1; }
  got="$(kc -n demo get ingress closed theirs -o jsonpath='{.items[*].status.loadBalancer.ingress}')"
  [[ -z "${got}" ]] || { echo "an Ingress that is not served has an address: ${got}" >&2; exit 1; }
  got="$(kc -n demo get events --field-selector involvedObject.kind=Ingress,involvedObject.name=closed -o jsonpath='{range .items[*]}{.type} {.reason} {.message}{"\n"}{end}')"
  [[ "$(grep -c . <<<"${got}")" -eq 1 && "${got}" == "Warning NotServed "*auth-url* ]] \
    || { echo "expected one Event about auth-url, got: ${got}" >&2; exit 1; }
  echo "Ingress: HTTPS, redirect, rewrite and body limit on every replica; address ${address}; ${got}"

  # The older one asks for the host that is served, and every replica starts
  # anew: what is served stays.
  kc -n old patch ingress old --type=json \
    -p '[{"op":"replace","path":"/spec/rules/0/host","value":"shop.demo.test"}]' >/dev/null
  sleep 5
  kc -n ployrix-gateway delete pod -l "${sel}" --wait=true >/dev/null
  kc -n ployrix-gateway rollout status deployment/ployrix-gateway --timeout=180s >/dev/null
  kc -n old patch ingress old --type=json \
    -p '[{"op":"add","path":"/spec/rules/-","value":{"host":"old.demo.test","http":{"paths":[{"path":"/","pathType":"Prefix","backend":{"service":{"name":"none","port":{"number":80}}}}]}}}]' >/dev/null
  served_ingresses
  held=""
  local ns
  for ns in demo old; do
    held+="${ns}: $(kc -n ployrix-gateway get configmap ployrix-gateway-ingress \
      -o jsonpath="{.binaryData.ployrix\\.dev-gateway\\.${ns}\\.gz}" | base64 -d | gzip -dc) "
  done
  [[ "${held}" == *'demo: '*'"shop"'*'shop.demo.test'*'old: '*'"old"'*'old.demo.test'* ]] \
    || { echo "the hosts are not written down: ${held}" >&2; exit 1; }
  got="$(kc -n old get events --field-selector involvedObject.kind=Ingress -o jsonpath='{range .items[*]}{.message}{"\n"}{end}')"
  [[ "${got}" == *"another namespace"* ]] \
    || { echo "the older Ingress is not told: ${got}" >&2; exit 1; }
  # Two replicas say the same, once.
  local rv1 rv2
  rv1="$(kc -n demo get ingress shop -o jsonpath='{.metadata.resourceVersion}') $(kc -n ployrix-gateway get configmap ployrix-gateway-ingress -o jsonpath='{.metadata.resourceVersion}')"
  sleep 15
  rv2="$(kc -n demo get ingress shop -o jsonpath='{.metadata.resourceVersion}') $(kc -n ployrix-gateway get configmap ployrix-gateway-ingress -o jsonpath='{.metadata.resourceVersion}')"
  [[ "${rv1}" == "${rv2}" ]] || { echo "status or ConfigMap keeps changing: ${rv1} -> ${rv2}" >&2; exit 1; }
  echo "Ingress: an older one that changed took no host, also after every replica was replaced"
}

replicas=1
[[ "${nodes}" -gt 1 ]] && replicas=2

echo "== K3s (${run})"
netargs=()
if [[ "${nodes}" -gt 1 ]]; then
  docker network create --label "${label}" "${net}" >/dev/null
  netargs=(--network "${net}" --hostname "${run}-k3s")
fi
docker run -d --name "${run}-k3s" --label "${label}" --privileged \
  --tmpfs /run --tmpfs /var/run -p 127.0.0.1::6443 ${netargs[@]+"${netargs[@]}"} \
  -e K3S_TOKEN="${token}" \
  "${k3s_image}" server --disable=traefik --disable=metrics-server \
  --tls-san=127.0.0.1 --write-kubeconfig-mode=600 >/dev/null
# Agent node names (none for one node; `seq 2 1` counts down on macOS).
agents=()
for ((i = 2; i <= nodes; i++)); do agents+=("${run}-node${i}"); done
for n in ${agents[@]+"${agents[@]}"}; do
  i="${n##*-node}"
  docker run -d --name "${run}-node${i}" --label "${label}" --privileged \
    --tmpfs /run --tmpfs /var/run --network "${net}" --hostname "${run}-node${i}" \
    -e K3S_TOKEN="${token}" -e K3S_URL="https://${run}-k3s:6443" \
    "${k3s_image}" agent >/dev/null
done
port="$(docker port "${run}-k3s" 6443/tcp | head -n1 | awk -F: '{print $NF}')"
for _ in $(seq 1 120); do
  docker exec "${run}-k3s" test -f /etc/rancher/k3s/k3s.yaml 2>/dev/null && break
  sleep 1
done
docker exec "${run}-k3s" cat /etc/rancher/k3s/k3s.yaml \
  | sed "s#https://127.0.0.1:6443#https://127.0.0.1:${port}#" >"${kubeconfig}"
chmod 600 "${kubeconfig}"
for _ in $(seq 1 180); do
  [[ "$(kc get nodes --no-headers 2>/dev/null | grep -c ' Ready ')" -ge "${nodes}" ]] && break
  sleep 1
done
[[ "$(kc get nodes --no-headers 2>/dev/null | grep -c ' Ready ')" -ge "${nodes}" ]] \
  || { kc get nodes >&2 || true; echo "only some of ${nodes} nodes became Ready" >&2; exit 1; }

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=pgw e2e authority" \
  -keyout "${work}/ca.key" -out "${work}/ca.crt" 2>/dev/null

if [[ -n "${image}" ]]; then
  deploy
  ingresses
fi

echo "== Gateway API CRDs (from the image's Traefik CRD chart)"
for _ in $(seq 1 60); do
  docker exec "${run}-k3s" sh -c 'ls /var/lib/rancher/k3s/server/static/charts/traefik-crd-*.tgz' >/dev/null 2>&1 && break
  sleep 1
done
mkdir -p "${work}/crd"
docker exec "${run}-k3s" sh -c 'cat /var/lib/rancher/k3s/server/static/charts/traefik-crd-*.tgz' \
  | tar -xz -C "${work}/crd"
kc apply -f "${work}/crd/traefik-crd/templates/gateway-standard-install.yaml" >/dev/null
kc wait --for=condition=Established --timeout=60s crd/gateways.gateway.networking.k8s.io >/dev/null

echo "== backend"
docker run -d --name "${run}-backend" --label "${label}" "${backend_image}" sh -c \
  'printf "server { listen 8080; location / { default_type text/plain; return 200 \"backend host=\$host path=\$uri\"; } }\n" > /etc/nginx/conf.d/default.conf && exec nginx -g "daemon off;"' >/dev/null
backend_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${run}-backend")"

echo "== TLS backend (certificate for tls.pgw.test)"
openssl req -newkey rsa:2048 -nodes -subj "/CN=tls.pgw.test" \
  -keyout "${work}/tls.key" -out "${work}/tls.csr" 2>/dev/null
printf 'subjectAltName=DNS:tls.pgw.test\nbasicConstraints=CA:FALSE\n' >"${work}/tls.ext"
openssl x509 -req -days 1 -in "${work}/tls.csr" -CA "${work}/ca.crt" -CAkey "${work}/ca.key" \
  -CAcreateserial -extfile "${work}/tls.ext" -out "${work}/tls.crt" 2>/dev/null
docker create --name "${run}-tls" --label "${label}" "${backend_image}" sh -c \
  'printf "server { listen 8443 ssl; ssl_certificate /etc/nginx/tls.crt; ssl_certificate_key /etc/nginx/tls.key; location / { default_type text/plain; return 200 \"tls-backend host=\$host path=\$uri\"; } }\n" > /etc/nginx/conf.d/default.conf && exec nginx -g "daemon off;"' >/dev/null
docker cp "${work}/tls.crt" "${run}-tls:/etc/nginx/tls.crt"
docker cp "${work}/tls.key" "${run}-tls:/etc/nginx/tls.key"
docker start "${run}-tls" >/dev/null
tls_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${run}-tls")"

echo "== controller test"
(
  cd "${here}"
  PGW_TEST_KUBECONFIG="${kubeconfig}" PGW_TEST_BACKEND="${backend_ip}:8080" \
    perl -e 'alarm 900; exec @ARGV' \
    cargo test -p ployrix-gateway --features kubernetes --test kubernetes -- --ignored \
      --skip tcp_and_tls_passthrough --skip a_backend_tls_policy
)

echo "== Gateway API experimental CRDs (${gwapi_version})"
crds="${PGW_GATEWAY_API_EXPERIMENTAL:-${work}/experimental-install.yaml}"
if [[ -z "${PGW_GATEWAY_API_EXPERIMENTAL:-}" ]]; then
  curl -sSfL --max-time 120 -o "${crds}" "${gwapi_url}"
fi
got="$(shasum -a 256 "${crds}" 2>/dev/null || sha256sum "${crds}")"
[[ "${got%% *}" == "${gwapi_sha256}" ]] \
  || { echo "experimental CRDs: SHA-256 ${got%% *}, expected ${gwapi_sha256}" >&2; exit 1; }
kc apply --server-side --force-conflicts -f "${crds}" >/dev/null
kc wait --for=condition=Established --timeout=60s \
  crd/tcproutes.gateway.networking.k8s.io crd/tlsroutes.gateway.networking.k8s.io \
  crd/backendtlspolicies.gateway.networking.k8s.io >/dev/null

echo "== experimental routes test"
(
  cd "${here}"
  PGW_TEST_KUBECONFIG="${kubeconfig}" PGW_TEST_BACKEND="${backend_ip}:8080" \
    PGW_TEST_TLS_BACKEND="${tls_ip}:8443" PGW_TEST_TLS_CA="${work}/ca.crt" \
    perl -e 'alarm 900; exec @ARGV' \
    cargo test -p ployrix-gateway --features kubernetes --test kubernetes -- --ignored \
      tcp_and_tls_passthrough a_backend_tls_policy
)

if [[ -n "${image}" ]]; then
  echo "== in-cluster (${image})"
  # Now with the GatewayClass. New kinds are looked for every five minutes.
  manifest | kc apply -f - >/dev/null
  kc -n ployrix-gateway delete pod -l app.kubernetes.io/name=ployrix-gateway --wait=true >/dev/null
  kc apply -f - >/dev/null <<'YAML'
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: { name: public, namespace: demo }
spec:
  gatewayClassName: ployrix
  listeners:
    - { name: http, port: 80, protocol: HTTP }
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: { name: web, namespace: demo }
spec:
  parentRefs: [{ name: public }]
  hostnames: [web.demo.test]
  rules: [{ backendRefs: [{ name: web, port: 80 }] }]
YAML
  kc -n ployrix-gateway rollout status deployment/ployrix-gateway --timeout=120s
  kc -n demo rollout status deployment/web --timeout=120s
  pod_ip="$(kc -n ployrix-gateway get pod -l app.kubernetes.io/name=ployrix-gateway -o jsonpath='{.items[0].status.podIP}')"
  ok=""
  for _ in $(seq 1 60); do
    if docker exec "${run}-k3s" wget -qO- --header 'Host: web.demo.test' "http://${pod_ip}/" 2>/dev/null | grep 'nginx' >/dev/null; then
      ok=1
      break
    fi
    sleep 1
  done
  [[ -n "${ok}" ]] || { kc -n ployrix-gateway logs deployment/ployrix-gateway | tail -40; echo "in-cluster request failed" >&2; exit 1; }
  accepted="$(kc -n demo get httproute web -o jsonpath='{.status.parents[0].conditions[?(@.type=="Accepted")].status}')"
  programmed="$(kc -n demo get gateway public -o jsonpath='{.status.conditions[?(@.type=="Programmed")].status}')"
  [[ "${accepted}" == "True" && "${programmed}" == "True" ]] \
    || { echo "status: route Accepted=${accepted}, gateway Programmed=${programmed}" >&2; exit 1; }
  echo "in-cluster: request served through the gateway pod; route Accepted, Gateway Programmed"
  if [[ "${nodes}" -gt 1 ]]; then
    multi_node
  fi
  made_anew
  served_stays
  names_stay
fi
echo "== passed"
