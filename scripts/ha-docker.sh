#!/usr/bin/env bash
# Isolated multi-node test (docs/admin/HA.md → Verification): a controller
# (panel + its primary gateway) and two remote gateway nodes, each in its own
# container, managed only through the panel's API and CLI as an operator
# would. Two private Docker networks: the management network (controller,
# nodes, backend) and the client network (nodes, backend, client probes), so
# a node can be cut off from the controller (`docker network disconnect`)
# while its clients and backend still reach it.
#
#   scripts/ha-docker.sh [--bin-dir DIR] [--keep]
#
# --bin-dir   static Linux binaries of this host's architecture
#             (ployrix-gateway-linux-<m>, ployrix-gateway-admin-linux-<m>;
#             scripts/build-release-binaries.sh writes them); built if absent
# --keep      leave the containers running at the end (for inspection)
#
# Checks, in order: first-run setup with a second factor and an API token;
# invites, enrollment over plain HTTPS with the panel's CA, nodes serving
# their admin API over mutual TLS only; an applied version reaching every
# gateway (sequence and digest) and serving traffic; a node that is down
# while a version is applied showing as drift, then recovering from its last
# known good document and being reconciled to the running version; a node
# restarted while the controller is down serving its last version; removal
# revoking a node (renewal refused, admin API refused, traffic still served);
# a static site release uploaded in the panel reaching the remaining node's
# own content folder before the version that serves it, being sent again
# after it was removed on the node, and a rollback to an older release.
# Then: two writers applying on the same base at once (exactly one wins, the
# other gets 409 / exit 4); a node without a content folder refused a site
# version with the flag to give, keeping its previous one; a node refusing
# clients without the panel's certificate; a real partition (traffic served
# throughout, impostors with another node's or a foreign CA's certificate
# refused by the panel); a partition cut in the middle of a static release
# transfer (old release served, nothing half-activated, last known good after
# a restart, drift shown, then reconciled without manual action); and a
# second controller restored from an old copy of the panel's data (its older
# sequences refused by the node, and so is another document under the
# node's own sequence).
# Needs Docker, curl-free: the client side runs in busybox; host tools:
# openssl and python3 (standard library only) for the panel's API.
# Every resource carries the run's label and is removed on exit.
set -Eeuo pipefail

die() { printf 'ha-docker: %s\n' "$*" >&2; exit 1; }
say() { printf '\n== %s\n' "$*"; }
pass() { printf '   ok: %s\n' "$*"; }

BIN="" KEEP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --bin-dir) BIN="${2:?--bin-dir needs a value}"; shift 2 ;;
    --keep) KEEP=1; shift ;;
    -h|--help) sed -n '2,37p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done
command -v docker >/dev/null || die "docker is required"
command -v openssl >/dev/null || die "openssl is required"
command -v python3 >/dev/null || die "python3 is required"

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
case "$(uname -m)" in arm64|aarch64) arch=arm64 m=aarch64 ;; *) arch=amd64 m=x86_64 ;; esac
IMG="${HA_BASE_IMAGE:-busybox:1.37}"
run="gwha-$(date +%s)"
label="dev.ployrix.gateway-ha=$run"
work="$(mktemp -d)"
chmod 0755 "$work"

cleanup() {
  local code=$?
  if [ "$KEEP" -eq 1 ] && [ "$code" -eq 0 ]; then
    printf 'kept: containers labelled %s, files in %s\n' "$label" "$work"
    return
  fi
  if [ "$code" -ne 0 ]; then
    for c in ctl ctl2 n1 n2 impa impb; do
      docker inspect "$run-$c" >/dev/null 2>&1 || continue
      printf -- '--- last log lines of %s\n' "$run-$c" >&2
      docker logs --tail 15 "$run-$c" 2>&1 | sed 's/^/   /' >&2 || true
    done
  fi
  ids=$(docker ps -aq --filter "label=$label")
  [ -n "$ids" ] && docker rm -f $ids >/dev/null 2>&1 || true
  docker network rm "$run" "$run-data" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

# ----- binaries -----------------------------------------------------------
if [ -z "$BIN" ]; then
  BIN="$work/bin"
  say "building static binaries ($arch)"
  "$here/scripts/build-release-binaries.sh" --unsigned-dev --arch "$arch" --out "$BIN" >/dev/null
fi
BIN="$(cd "$BIN" && pwd)"
for b in ployrix-gateway ployrix-gateway-admin; do
  [ -x "$BIN/$b-linux-$m" ] || die "$BIN/$b-linux-$m is missing"
done
mkdir -p "$work/opt"
cp "$BIN/ployrix-gateway-linux-$m" "$work/opt/ployrix-gateway"
cp "$BIN/ployrix-gateway-admin-linux-$m" "$work/opt/ployrix-gateway-admin"
chmod 0755 "$work/opt"/*

# ----- the panel's TLS (a private CA and a leaf for ctl and 127.0.0.1) -----
pki="$work/pki"; mkdir -p "$pki"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
  -subj "/CN=ha test CA" \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
  -addext subjectKeyIdentifier=hash -keyout "$pki/ca.key" -out "$pki/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -subj "/CN=ctl" -keyout "$pki/panel.key" -out "$pki/panel.csr" 2>/dev/null
printf 'subjectAltName=DNS:ctl,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' >"$pki/ext"
openssl x509 -req -in "$pki/panel.csr" -CA "$pki/ca.pem" -CAkey "$pki/ca.key" \
  -CAcreateserial -days 2 -extfile "$pki/ext" -out "$pki/panel.pem" 2>/dev/null
chmod 0644 "$pki"/*.pem "$pki/panel.key"
rm -f "$pki/ca.key"

# ----- network, backend, controller ---------------------------------------
docker network create --label "$label" "$run" >/dev/null
docker network create --label "$label" "$run-data" >/dev/null
common=(--label "$label" --network "$run" --user 0:0 -v "$work/opt:/opt/pgw:ro")

say "backend and controller"
mkdir -p "$work/www"; printf 'served by the backend\n' >"$work/www/index.html"
chmod -R a+rX "$work/www"
docker run -d --name "$run-backend" --network-alias backend --label "$label" --network "$run" \
  -v "$work/www:/www:ro" "$IMG" httpd -f -p 80 -h /www >/dev/null
docker network connect --alias backend "$run-data" "$run-backend"

mkdir -p "$work/ctl" "$work/ctl-sites"; chmod 0700 "$work/ctl"; chmod 0755 "$work/ctl-sites"
python3 -I -c 'import secrets,sys; open(sys.argv[1],"w").write(secrets.token_urlsafe(32))' "$work/ctl/gw-token"
chmod 0600 "$work/ctl/gw-token"
docker run -d --name "$run-ctl" --network-alias ctl "${common[@]}" -p 127.0.0.1::9443 \
  -v "$work/ctl:/ctl" -v "$work/ctl-sites:/srv/sites" -v "$pki:/pki:ro" "$IMG" sh -euc '
    /opt/pgw/ployrix-gateway --admin 127.0.0.1:9901 --admin-token-file /ctl/gw-token \
      --state-dir /ctl/gw-state --node-id ctl &
    exec /opt/pgw/ployrix-gateway-admin serve --data-dir /ctl/admin --listen 0.0.0.0:9443 \
      --public-url https://ctl:9443 --tls-cert /pki/panel.pem --tls-key /pki/panel.key \
      --gateway-admin 127.0.0.1:9901 --gateway-token-file /ctl/gw-token --breached-passwords off \
      --sites-dir /srv/sites' >/dev/null
port=$(docker port "$run-ctl" 9443/tcp | head -1 | sed 's/.*://')
[ -n "$port" ] || die "the panel's port is not published"
for _ in $(seq 1 100); do
  [ -s "$work/ctl/admin/setup-token" ] && break
  sleep 0.2
done
[ -s "$work/ctl/admin/setup-token" ] || die "the panel wrote no setup token"

# ----- the panel's API, as an operator's script would use it --------------
umask 077
python3 -I "$here/scripts/panel_api.py" "$port" "$pki/ca.pem" "$work/ctl/admin/setup-token" "$work/ctl/api-token" setup \
  || die "first-run setup failed"
umask 022
[ ! -e "$work/ctl/admin/setup-token" ] || die "the setup token survived the setup"
pass "owner set up with a second factor; API token issued"

cli() { # args...: the admin CLI on the controller, over HTTPS with the token
  docker exec "$run-ctl" /opt/pgw/ployrix-gateway-admin "$@" \
    --url https://127.0.0.1:9443 --ca-file /pki/ca.pem --token-file /ctl/api-token
}
doc() { # version-tag
  cat <<JSON
{"version":1,
 "listeners":[{"name":"web","address":"0.0.0.0:8000","protocol":"http"}],
 "upstreams":[{"id":"be","tenant":"t","targets":[{"address":"backend:80"}]}],
 "routes":[{"id":"ha","tenant":"t","listeners":["web"],"hosts":["ha.test"],
            "action":{"type":"forward","upstream":"be"},
            "middlewares":{"response_headers":{"X-Config":"$1"}}}]}
JSON
}
net_of() { # node -> the network its clients use (the controller's gateway: management)
  if [ "$1" = ctl ]; then printf '%s' "$run"; else printf '%s' "$run-data"; fi
}
served() { # node -> the X-Config header and body first line, or "down"
  docker run --rm --label "$label" --network "$(net_of "$1")" "$IMG" \
    wget -S -q -O - --header "Host: ha.test" "http://$1:8000/" 2>&1 \
    | awk 'tolower($1)=="x-config:"{h=$2} /^served/{b=$0} END{print (h==""?"down":h" "b)}' || echo down
}
nodes_json() { cli node list --json 2>/dev/null || true; }
node_field() { # name field
  nodes_json | python3 -I -c 'import json,sys
v=json.load(sys.stdin); n=[x for x in v.get("nodes",[]) if x.get("name")==sys.argv[1]]
print(json.dumps(n[0].get(sys.argv[2])) if n else "absent")' "$1" "$2"
}
wait_for() { # seconds description command...
  local secs=$1 what=$2; shift 2
  for _ in $(seq 1 $((secs * 2))); do "$@" && return 0; sleep 0.5; done
  die "timed out after ${secs}s: $what"
}

# ----- remote nodes --------------------------------------------------------
start_node() { # name [content: 1 (default) | 0 = without --content-dir]
  local content="--content-dir /srv/sites"
  [ "${2:-1}" = 1 ] || content=""
  mkdir -p "$work/$1-sites"; chmod 0755 "$work/$1-sites"
  # Clients reach the node on the client network (its admin port is also
  # published on loopback for the certificate probes); the controller on
  # the management network, which a partition takes away.
  docker run -d --name "$run-$1" --label "$label" --network "$run-data" --network-alias "$1" \
    -p 127.0.0.1::9901 --user 0:0 -v "$work/opt:/opt/pgw:ro" \
    -v "$work/$1:/node" -v "$work/$1-sites:/srv/sites" "$IMG" sh -euc "
      exec /opt/pgw/ployrix-gateway --admin 0.0.0.0:9901 $content \
        --admin-tls-cert /node/admin-tls.crt --admin-tls-key /node/admin-tls.key \
        --admin-client-ca /node/client-ca.crt --admin-token-file /node/admin-token \
        --state-dir /node/state --node-id $1" >/dev/null
  docker network connect --alias "$1" "$run" "$run-$1"
}
say "invite and enroll two remote nodes"
for n in n1 n2; do
  mkdir -p "$work/$n"; chmod 0700 "$work/$n"
  ( umask 077; python3 -I "$here/scripts/panel_api.py" "$port" "$pki/ca.pem" - "$work/ctl/api-token" \
      invite "$n" "$n:9901" "$work/$n/invite" ) || die "invite $n failed"
  docker run --rm --label "$label" --network "$run" --user 0:0 -v "$work/opt:/opt/pgw:ro" \
    -v "$work/$n:/node" -v "$pki:/pki:ro" "$IMG" \
    /opt/pgw/ployrix-gateway-admin node enroll --panel https://ctl:9443/ --panel-ca /pki/ca.pem \
      --invite-file /node/invite --dir /node >/dev/null || die "enroll $n failed"
  rm -f "$work/$n/invite"
  for f in admin-tls.key admin-token renew.secret; do
    [ "$(stat -c %a "$work/$n/$f" 2>/dev/null || stat -f %Lp "$work/$n/$f")" = 600 ] \
      || die "$n/$f is not mode 0600"
  done
  start_node "$n"
done
pass "both nodes enrolled (keys, token and renewal secret mode 0600)"

# A node's admin API answers only with the panel's client certificate.
if docker run --rm --label "$label" --network "$run" "$IMG" \
     wget -q -T 3 -O /dev/null "http://n1:9901/status" 2>/dev/null; then
  die "n1's admin API answered plain HTTP"
fi
pass "a node's admin API refuses plain HTTP"

# ----- an applied version reaches every gateway ----------------------------
say "apply version v1"
doc v1 >"$work/ctl/v1.json"; doc v2 >"$work/ctl/v2.json"; doc v3 >"$work/ctl/v3.json"
chmod 0644 "$work/ctl"/v*.json
cli config apply /ctl/v1.json --note "ha v1" >/dev/null || die "apply v1 failed"
serves() { [ "$(served "$1")" = "$2 served by the backend" ]; }
in_sync() { [ "$(node_field "$1" in_sync)" = true ]; }
not_in_sync() { [ "$(node_field "$1" in_sync)" != true ]; }
for n in ctl n1 n2; do wait_for 20 "$n serves v1" serves "$n" v1; done
for n in n1 n2; do wait_for 20 "$n in sync" in_sync "$n"; done
[ "$(node_field n1 kind)" = '"remote"' ] || die "n1 is not listed as a remote node"
nodes_json | grep -i token >/dev/null && die "the node list mentions a token"
pass "v1 runs on the controller's gateway and both nodes; traffic served by each"

# ----- a node that is down while a version is applied ----------------------
say "stop n2, apply v2: drift, then recovery and reconciliation"
docker stop -t 10 "$run-n2" >/dev/null
cli config apply /ctl/v2.json --note "ha v2" >/dev/null || die "apply v2 failed (the primary must take it)"
wait_for 20 "ctl serves v2" serves ctl v2
wait_for 20 "n1 serves v2" serves n1 v2
wait_for 20 "n2 shows drift" not_in_sync n2
if cli node list >/dev/null 2>&1; then die "node list exits 0 with a node out of sync"; fi
pass "v2 on ctl and n1; n2 unreachable and shown out of sync (node list exits non-zero)"
docker start "$run-n2" >/dev/null
# Its last known good document first, then the scheduled reconcile (30 s).
up() { [ "$(served "$1")" != down ]; }
wait_for 20 "n2 serves again" up n2
first=$(served n2)
case "$first" in "v1 served by the backend"|"v2 served by the backend") ;; *) die "n2 after restart: $first" ;; esac
wait_for 75 "n2 reconciled to v2" serves n2 v2
wait_for 20 "n2 in sync" in_sync n2
pass "n2 restarted on its last known good document ($first), then reconciled to v2"

# ----- the controller is down: nodes keep serving --------------------------
say "controller down: a node restarts and serves its last version"
docker stop -t 10 "$run-ctl" >/dev/null
# A copy of the panel's data as a backup would hold it (for the second
# controller near the end).
cp -a "$work/ctl" "$work/ctl2"
docker restart -t 10 "$run-n1" >/dev/null
wait_for 20 "n1 serves v2 without the controller" serves n1 v2
docker start "$run-ctl" >/dev/null
wait_for 30 "panel back" sh -c "docker exec $run-ctl /opt/pgw/ployrix-gateway-admin status --url https://127.0.0.1:9443 --ca-file /pki/ca.pem --token-file /ctl/api-token >/dev/null 2>&1"
pass "n1 served v2 from its state directory while the controller was down"
# The restarted controller published its port anew.
port=$(docker port "$run-ctl" 9443/tcp | head -1 | sed 's/.*://')
[ -n "$port" ] || die "the panel's port is not published after its restart"

# ----- sync after a manual change, then removal revokes --------------------
say "node sync, then removal revokes n1"
cli config apply /ctl/v3.json --note "ha v3" >/dev/null || die "apply v3 failed"
for n in ctl n1 n2; do wait_for 20 "$n serves v3" serves "$n" v3; done
cli node sync >/dev/null || die "node sync failed with every node in sync"
docker exec "$run-ctl" /opt/pgw/ployrix-gateway-admin node remove n1 --data-dir /ctl/admin >/dev/null \
  || die "node remove n1 failed"
[ "$(node_field n1 name)" = absent ] || die "n1 is still listed"
if docker run --rm --label "$label" --network "$run" --user 0:0 -v "$work/opt:/opt/pgw:ro" \
     -v "$work/n1:/node" -v "$pki:/pki:ro" "$IMG" \
     /opt/pgw/ployrix-gateway-admin node renew --dir /node --panel-ca /pki/ca.pem >/dev/null 2>&1; then
  die "a removed node renewed its certificate"
fi
wait_for 10 "n1 still serves its last version" serves n1 v3
pass "n1 removed: renewal refused, it keeps serving v3 on its own"
cli config apply /ctl/v1.json --note "ha back to v1" >/dev/null || die "apply after removal failed"
wait_for 20 "n2 serves v1 again" serves n2 v1
serves n1 v3 || die "a removed node received a new version"
pass "later versions reach n2 only"

# ----- static site content on the remaining node ---------------------------
say "static site releases reach n2's own content folder"
site_doc() { # root (in the containers)
  python3 -I -c 'import json,sys
d=json.load(open(sys.argv[1])); d["routes"].append({"id":"site","tenant":"t","listeners":["web"],
 "hosts":["site.test"],"action":{"type":"static","root":sys.argv[2]}}); print(json.dumps(d))' "$work/ctl/v1.json" "$1"
}
page() { # node -> the site's page, or "down"
  docker run --rm --label "$label" --network "$(net_of "$1")" "$IMG" \
    wget -q -T 3 -O - --header "Host: site.test" "http://$1:8000/" 2>/dev/null || echo down
}
shows() { [ "$(page "$1")" = "$2" ]; }
upload() { # tag -> release id
  local d="$work/ctl/site-$1"; mkdir -p "$d/dist"; printf '%s\n' "site $1" >"$d/dist/index.html"
  COPYFILE_DISABLE=1 tar -C "$d" -czf "$work/ctl/site-$1.tar.gz" dist; chmod 0644 "$work/ctl/site-$1.tar.gz"
  cli site upload blog "/ctl/site-$1.tar.gz" --json | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["id"])'
}
r1=$(upload one) || die "upload one failed"
site_doc "/srv/sites/blog/releases/$r1" >"$work/ctl/s1.json"; chmod 0644 "$work/ctl/s1.json"
cli config apply /ctl/s1.json --note "site one" >/dev/null || die "apply site one failed"
for n in ctl n2; do wait_for 30 "$n serves site one" shows "$n" "site one"; done
[ -f "$work/n2-sites/blog/releases/$r1.digest" ] || die "n2 has no stamp for $r1"
cmp -s "$work/n2-sites/blog/releases/$r1.files" "$work/ctl-sites/blog/releases/$r1.files" \
  || die "n2's manifest of $r1 differs from the panel's"
present() { [ "$(node_field n2 content | python3 -I -c 'import json,sys; c=json.load(sys.stdin); print(c["present"], c["missing"])')" = "1 []" ]; }
wait_for 20 "n2 lists its content in sync" present
pass "release $r1 copied to n2 (manifest identical, stamp written) before the version that serves it"

say "content removed on n2 is sent again by the reconcile"
docker exec "$run-n2" rm -rf "/srv/sites/blog/releases/$r1"
wait_for 20 "n2 shows the release missing" not_in_sync n2
wait_for 75 "n2 serves site one again" shows n2 "site one"
wait_for 20 "n2 in sync" in_sync n2
pass "the reconcile re-uploaded $r1 to n2"

say "switch to a second release, then roll back to the first after n2 lost it"
r2=$(upload two) || die "upload two failed"
site_doc "/srv/sites/blog/releases/$r2" >"$work/ctl/s2.json"; chmod 0644 "$work/ctl/s2.json"
cli config apply /ctl/s2.json --note "site two" >/dev/null || die "apply site two failed"
for n in ctl n2; do wait_for 30 "$n serves site two" shows "$n" "site two"; done
docker exec "$run-n2" sh -c "rm -rf /srv/sites/blog/releases/$r1 /srv/sites/blog/releases/$r1.*"
cli config apply /ctl/s1.json --note "site one again" >/dev/null || die "rollback to site one failed"
for n in ctl n2; do wait_for 30 "$n serves site one again" shows "$n" "site one"; done
pass "rolled back to $r1; n2 received it again first"

# ===== partitions, writers, certificates ====================================
# Helpers for what follows: client probes that run for a whole phase, the
# panel's API from this host, and a TLS client for the certificate checks.
mkdir -p "$work/probe"; chmod 0777 "$work/probe"
cat >"$work/probe/loop.sh" <<'SH'
# loop.sh log node host: one line per request (first body line or "down")
while :; do
  r=$(wget -q -T 2 -O - --header "Host: $3" "http://$2:8000/" 2>/dev/null | head -n 1)
  printf '%s\n' "${r:-down}" >>"/out/$1.log"
  sleep 0.2
done
SH
probe_start() { # log node host
  rm -f "$work/probe/$1.log"
  docker run -d --name "$run-probe-$1" --label "$label" --network "$(net_of "$2")" \
    -v "$work/probe:/out" "$IMG" sh /out/loop.sh "$1" "$2" "$3" >/dev/null
}
probe_stop() { docker rm -f "$run-probe-$1" >/dev/null 2>&1 || true; }
probe_lines() { wc -l <"$work/probe/$1.log" | tr -d ' '; }
probe_only() { # log allowed-regex min-answers: every answer matched
  local f="$work/probe/$1.log" n bad
  n=$(probe_lines "$1")
  [ "$n" -ge "$3" ] || die "probe $1: only $n answers"
  bad=$(grep -cvE "^($2)\$" "$f" || true)
  [ "$bad" -eq 0 ] || die "probe $1: $bad of $n answers outside '$2': $(grep -vE "^($2)\$" "$f" | sort | uniq -c | tr '\n' ' ')"
}
until_true() { # seconds command... -> seconds it took (dies on timeout)
  local secs=$1 t0; shift; t0=$(date +%s)
  for _ in $(seq 1 $((secs * 2))); do
    if "$@"; then echo $(( $(date +%s) - t0 )); return 0; fi
    sleep 0.5
  done
  return 1
}
reachable() { [ "$(node_field "$1" reachable)" = true ]; }
unreachable() { [ "$(node_field "$1" reachable)" = false ]; }
header_is() { [ "$(served "$1" | cut -d' ' -f1)" = "$2" ]; }
esc=$(printf '\033') # log lines are shown without colour codes
version_of() { sed -n 's/.* as version \([0-9][0-9]*\).*/\1/p'; }

tls_probe() { # port cert|- key|- token-file: exit 0 when the node refused the client
  python3 -I - "$@" <<'PY'
import socket, ssl, sys
port, cert, key, tok = int(sys.argv[1]), sys.argv[2], sys.argv[3], open(sys.argv[4]).read().strip()
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE  # this probe tests the node's check of the client
if cert != "-":
    ctx.load_cert_chain(cert, key)
req = ("GET /status HTTP/1.1\r\nHost: node\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n" % tok).encode()
try:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        with ctx.wrap_socket(s) as t:
            t.sendall(req)
            data = t.recv(200)
except socket.timeout:
    print("no answer (inconclusive)"); sys.exit(2)
except (ssl.SSLError, ConnectionResetError, BrokenPipeError) as e:
    print("refused:", e); sys.exit(0)
if not data:
    print("refused: closed without an answer"); sys.exit(0)
print("ANSWERED:", data.split(b"\r\n")[0].decode(errors="replace")); sys.exit(1)
PY
}

# ----- two writers at once --------------------------------------------------
say "two writers apply on the same base at once: exactly one wins"
writers=$(python3 -I - "$port" "$pki/ca.pem" "$work/ctl/api-token" <<'PY'
import http.client, json, ssl, sys, threading
port, ca, tok = int(sys.argv[1]), sys.argv[2], open(sys.argv[3]).read().strip()
ctx = ssl.create_default_context(cafile=ca)
def call(m, p, body=None):
    c = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=90)
    c.request(m, p, json.dumps(body) if body is not None else None,
              {"authorization": "Bearer " + tok, "content-type": "application/json"})
    r = c.getresponse(); raw = r.read()
    return r.status, (json.loads(raw) if raw else None)
s, cur = call("GET", "/api/v1/config")
assert s == 200, s
base, doc = cur["version"], cur["document"]
if isinstance(doc, str): doc = json.loads(doc)
def tagged(t):
    d = json.loads(json.dumps(doc))
    for r in d["routes"]:
        if r["id"] == "ha": r["middlewares"]["response_headers"]["X-Config"] = t
    return d
out, gate = {}, threading.Barrier(2)
def go(t):
    gate.wait()
    out[t] = call("PUT", "/api/v1/config", {"document": tagged(t), "base": base, "note": "writer " + t})
ts = [threading.Thread(target=go, args=(t,)) for t in ("wa", "wb")]
for t in ts: t.start()
for t in ts: t.join()
codes = {t: v[0] for t, v in out.items()}
print("   base %s; answers %s" % (base, codes), file=sys.stderr)
for t, (st, v) in out.items():
    if st != 200: print("   %s: %s %s" % (t, st, (v or {}).get("error", v)), file=sys.stderr)
if sorted(codes.values()) != [200, 409]: sys.exit("expected one 200 and one 409, got %s" % codes)
win = [t for t, c in codes.items() if c == 200][0]
s, now = call("GET", "/api/v1/config")
d = now["document"] if not isinstance(now["document"], str) else json.loads(now["document"])
tag = [r for r in d["routes"] if r["id"] == "ha"][0]["middlewares"]["response_headers"]["X-Config"]
if now["version"] != out[win][1]["version"] or tag != win:
    sys.exit("running version %s/%s is not the winner's %s/%s" % (now["version"], tag, out[win][1]["version"], win))
s, v = call("PUT", "/api/v1/config", {"document": tagged("wc"), "base": base, "note": "stale writer"})
if s != 409: sys.exit("a write on the stale base %s answered %s" % (base, s))
print("   a third write on the stale base %s: 409" % base, file=sys.stderr)
print(win, base)
PY
) || die "concurrent writers"
read -r winner stale_base <<<"$writers"
wait_for 20 "n2 runs the winner's version" header_is n2 "$winner"
rc=0; cli config apply /ctl/v2.json --base "$stale_base" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 4 ] || die "config apply --base $stale_base (stale) exited $rc, not 4 (conflict)"
pass "one writer ($winner) won, the other got 409; a stale base is refused (API 409, CLI exit 4); n2 runs the winner"

# ----- a node without a content folder --------------------------------------
say "a node started without --content-dir is not given a site version"
docker rm -f "$run-n2" >/dev/null
start_node n2 0
up() { [ "$(served "$1")" != down ]; }
wait_for 20 "n2 serves again (no content folder)" up n2
cli config apply /ctl/s2.json --note "site two; n2 has no content folder" >/dev/null \
  || die "apply site two failed (the primary must take it)"
wait_for 30 "ctl serves site two" shows ctl "site two"
content_problem() { node_field n2 content | python3 -I -c 'import json,sys; c=json.load(sys.stdin) or {}; print(c.get("problem") or "")'; }
has_problem() { content_problem | grep -- '--content-dir /srv/sites' >/dev/null; }
wait_for 20 "the panel names the missing flag" has_problem
printf '   n2 content problem: %s\n' "$(content_problem)"
shows n2 "site one" || die "n2 changed site without a content folder: $(page n2)"
not_in_sync n2 || die "n2 without its content is shown in sync"
docker rm -f "$run-n2" >/dev/null
start_node n2 1
wait_for 20 "n2 serves again (content folder)" up n2
cli node sync >/dev/null || die "node sync failed after n2 got its content folder back"
wait_for 20 "n2 serves site two" shows n2 "site two"
wait_for 20 "n2 in sync" in_sync n2
pass "n2 kept site one and showed the flag to give; with --content-dir back, a sync brought site two"

# ----- certificates: the node's side ---------------------------------------
say "n2 refuses clients without the panel's client certificate"
rogue="$work/rogue"; mkdir -p "$rogue"
( umask 077
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=rogue CA" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign \
    -keyout "$rogue/ca.key" -out "$rogue/ca.pem" 2>/dev/null
  for who in client server; do
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=rogue $who" \
      -keyout "$rogue/$who.key" -out "$rogue/$who.csr" 2>/dev/null
  done
  printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' >"$rogue/client.ext"
  printf 'subjectAltName=DNS:n2.nodes.ployrix-gateway.invalid\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' >"$rogue/server.ext"
  for who in client server; do
    openssl x509 -req -in "$rogue/$who.csr" -CA "$rogue/ca.pem" -CAkey "$rogue/ca.key" -CAcreateserial \
      -days 2 -extfile "$rogue/$who.ext" -out "$rogue/$who.pem" 2>/dev/null
  done )
n2port=$(docker port "$run-n2" 9901/tcp | head -1 | sed 's/.*://')
for c in "no client certificate|-|-" "a foreign CA's client certificate|$rogue/client.pem|$rogue/client.key" \
         "n1's own node certificate (the panel's CA, server use only)|$work/n1/admin-tls.crt|$work/n1/admin-tls.key"; do
  IFS='|' read -r what cert key <<<"$c"
  out=$(tls_probe "$n2port" "$cert" "$key" "$work/n2/admin-token") || die "n2 with $what: $out"
  printf '   %s, with n2'"'"'s real token: %s\n' "$what" "$out"
done
in_sync n2 || die "n2 is not in sync for the panel (the positive control)"
pass "n2 refused all three (TLS) while the panel, with its client certificate, keeps it in sync"

# ----- a partition: n2 cut off from the controller --------------------------
say "partition: n2 loses the management network, keeps its clients"
probe_start part n2 site.test
docker network disconnect "$run" "$run-n2"
wait_for 20 "the panel shows n2 unreachable" unreachable n2
printf '   panel: n2 reachable=false, error=%s\n' "$(node_field n2 error)"
rc=0; cli node list >/dev/null 2>&1 || rc=$?
[ "$rc" -ne 0 ] || die "node list exits 0 with n2 unreachable"

say "impostors answer as n2 during the partition"
impostor() { # tag cert key: a gateway on the management network answering as n2
  local d="$work/imp$1"; mkdir -p "$d"; chmod 0700 "$d"
  cp -p "$2" "$d/admin-tls.crt"; cp -p "$3" "$d/admin-tls.key"
  cp -p "$work/n2/client-ca.crt" "$d/client-ca.crt"; cp -p "$work/n2/admin-token" "$d/admin-token"
  chmod 0600 "$d/admin-tls.key" "$d/admin-token"
  docker run -d --name "$run-imp$1" --network-alias n2 "${common[@]}" -v "$d:/node" "$IMG" \
    /opt/pgw/ployrix-gateway --admin 0.0.0.0:9901 \
      --admin-tls-cert /node/admin-tls.crt --admin-tls-key /node/admin-tls.key \
      --admin-client-ca /node/client-ca.crt --admin-token-file /node/admin-token \
      --state-dir /node/state --node-id n2 >/dev/null
}
for c in "a|n1's certificate (the panel's CA, another node)|$work/n1/admin-tls.crt|$work/n1/admin-tls.key" \
         "b|a foreign CA's certificate named n2|$rogue/server.pem|$rogue/server.key"; do
  IFS='|' read -r tag what cert key <<<"$c"
  impostor "$tag" "$cert" "$key"
  sleep 1
  [ "$(docker inspect -f '{{.State.Running}}' "$run-imp$tag")" = true ] \
    || die "the impostor with $what did not start: $(docker logs "$run-imp$tag" 2>&1 | tail -3)"
  rc=0; cli node sync >/dev/null 2>&1 || rc=$?
  [ "$rc" -ne 0 ] || die "node sync succeeded against an impostor with $what"
  err=$(node_field n2 error)
  [ "$(node_field n2 reachable)" = false ] || die "the panel took the impostor with $what as n2"
  printf '%s' "$err" | grep -i certificate >/dev/null || die "impostor with $what: the error does not name the certificate: $err"
  [ ! -e "$work/imp$tag/state/pushed.json" ] || die "the impostor with $what received a pushed version"
  docker logs "$run-imp$tag" 2>&1 | grep "configuration applied" >/dev/null && die "the impostor with $what applied a configuration"
  printf '   %s: refused by the panel: %s\n' "$what" "$err"
  docker rm -f "$run-imp$tag" >/dev/null
done
pass "the panel refused both impostors (another node's name; a foreign CA); neither received a version"

probe_stop part
probe_only part "site two" 20
printf '   n2 answered %s client requests during the partition, all "site two"\n' "$(probe_lines part)"
docker network connect --alias n2 "$run" "$run-n2"
cli node sync >/dev/null || die "node sync failed after the partition healed"
wait_for 20 "n2 in sync after the partition" in_sync n2
pass "n2 served its clients throughout; back in sync once reconnected"

# ----- a partition in the middle of a release transfer ----------------------
say "partition in the middle of a static release transfer to n2"
d="$work/ctl/site-three"; mkdir -p "$d/dist/f"
python3 -I -c 'import os,sys
d=sys.argv[1]
for i in range(4000):
    with open(os.path.join(d,"f","%04d.bin"%i),"wb") as f: f.write(os.urandom(4096))
open(os.path.join(d,"index.html"),"w").write("site three\n")' "$d/dist"
COPYFILE_DISABLE=1 tar -C "$d" -czf "$work/ctl/site-three.tar.gz" dist; chmod 0644 "$work/ctl/site-three.tar.gz"
r3=$(cli site upload blog /ctl/site-three.tar.gz --json | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["id"])') \
  || die "upload three failed"
site_doc "/srv/sites/blog/releases/$r3" >"$work/ctl/s3.json"; chmod 0644 "$work/ctl/s3.json"
total=$(find "$work/ctl-sites/blog/releases/$r3" -type f | wc -l | tr -d ' ')
staging="$work/n2-sites/blog/.incoming-$r3"
probe_start cut n2 site.test
( cli config apply /ctl/s3.json --note "site three" >"$work/apply-s3.out" 2>&1; echo $? >"$work/apply-s3.rc" ) &
apply_pid=$!
staged() { [ "$(find "$staging" -type f 2>/dev/null | wc -l | tr -d ' ')" -ge 40 ]; }
for _ in $(seq 1 1200); do staged && break; sleep 0.05; done
staged || die "the transfer of $r3 to n2 never started"
docker network disconnect "$run" "$run-n2"
cut_at=$(date +%s)
at_cut=$(find "$staging" -type f | wc -l | tr -d ' ')
wait "$apply_pid" || true
apply_rc=$(cat "$work/apply-s3.rc")
printf '   cut with %s of %s files staged; apply: exit %s, "%s" (%ss after the cut)\n' \
  "$at_cut" "$total" "$apply_rc" "$(tr '\n' ' ' <"$work/apply-s3.out")" "$(( $(date +%s) - cut_at ))"
[ "$apply_rc" = 0 ] || die "the apply of site three failed (the primary must take it)"
v3id=$(version_of <"$work/apply-s3.out")
[ -n "$v3id" ] || die "no version id in the apply's output"
now_staged=$(find "$staging" -type f 2>/dev/null | wc -l | tr -d ' ')
[ "$now_staged" -lt "$total" ] || die "the transfer completed before the cut ($now_staged files); nothing was interrupted"
wait_for 20 "ctl serves site three" shows ctl "site three"
shows n2 "site two" || die "n2 after the cut: $(page n2)"
[ ! -e "$work/n2-sites/blog/releases/$r3" ] && [ ! -e "$work/n2-sites/blog/releases/$r3.digest" ] \
  || die "the half-sent release $r3 became visible on n2"
not_in_sync n2 || die "n2 is shown in sync during the partition"
docker logs "$run-ctl" 2>&1 | grep "node did not take" | tail -1 | sed "s/$esc\[[0-9;]*m//g; s/^/   ctl: /"
pass "n2 serves site two in full; $r3 not committed there ($now_staged of $total files staged); drift shown for version $v3id"

say "n2 restarts during the partition: last known good"
probe_stop cut
probe_only cut "site two" 10
docker restart -t 3 "$run-n2" >/dev/null
wait_for 20 "n2 serves after the restart" up n2
shows n2 "site two" || die "n2 after its restart: $(page n2)"
header_is n2 v1 || die "n2's header after its restart: $(served n2)"
[ ! -e "$work/n2-sites/blog/releases/$r3" ] || die "$r3 appeared on n2 after its restart"
pass "n2 restarted on its last known good version (site two) while cut off"

say "the partition heals: reconciled without manual action"
probe_start heal n2 site.test
docker network connect --alias n2 "$run" "$run-n2"
# One failed rollout puts the node in backoff (60 s, then doubling up to
# 10 min); the scheduled reconcile runs every 30 s.
took=$(until_true 200 shows n2 "site three") || die "n2 was not reconciled to site three within 200 s of the heal"
wait_for 20 "n2 in sync" in_sync n2
probe_stop heal
probe_only heal "site two|site three" 10
awk '/site three/{t=1} t && /site two/{exit 1}' "$work/probe/heal.log" || die "n2 went back to site two after serving site three"
got=$(find "$work/n2-sites/blog/releases/$r3" -type f | wc -l | tr -d ' ')
[ "$got" = "$total" ] || die "n2 holds $got of $total files of $r3"
cmp -s "$work/n2-sites/blog/releases/$r3.files" "$work/ctl-sites/blog/releases/$r3.files" || die "n2's manifest of $r3 differs"
[ ! -e "$staging" ] || die "the staging folder of $r3 is still on n2"
committed=$(docker logs "$run-n2" 2>&1 | grep -n "content release committed" | grep -- "$r3" | head -1 | cut -d: -f1)
applied=$(docker logs "$run-n2" 2>&1 | grep -n "configuration applied" | grep -- "admin-$v3id" | head -1 | cut -d: -f1)
[ -n "$committed" ] && [ -n "$applied" ] && [ "$committed" -lt "$applied" ] \
  || die "n2's log: release committed at line ${committed:-none}, version $v3id applied at line ${applied:-none}"
pass "n2 serves site three ${took}s after the heal ($(( $(date +%s) - cut_at ))s after the cut), $got files, manifest identical, committed (log line $committed) before version $v3id was applied (line $applied); clients saw only site two then site three ($(probe_lines heal) answers)"

# ----- a second controller from an old copy of the panel's data -------------
say "a second controller, restored from an old copy, writes to n2"
mkdir -p "$work/ctl2-sites"; chmod 0755 "$work/ctl2-sites"
docker run -d --name "$run-ctl2" --network-alias ctl2 "${common[@]}" \
  -v "$work/ctl2:/ctl" -v "$work/ctl2-sites:/srv/sites" -v "$pki:/pki:ro" "$IMG" sh -euc '
    /opt/pgw/ployrix-gateway --admin 127.0.0.1:9901 --admin-token-file /ctl/gw-token \
      --state-dir /ctl/gw-state --node-id ctl2 &
    exec /opt/pgw/ployrix-gateway-admin serve --data-dir /ctl/admin --listen 0.0.0.0:9443 \
      --public-url https://ctl:9443 --tls-cert /pki/panel.pem --tls-key /pki/panel.key \
      --gateway-admin 127.0.0.1:9901 --gateway-token-file /ctl/gw-token --breached-passwords off \
      --sites-dir /srv/sites' >/dev/null
cli2() {
  docker exec "$run-ctl2" /opt/pgw/ployrix-gateway-admin "$@" \
    --url https://127.0.0.1:9443 --ca-file /pki/ca.pem --token-file /ctl/api-token
}
wait_for 30 "second panel up" sh -c "docker exec $run-ctl2 /opt/pgw/ployrix-gateway-admin status --url https://127.0.0.1:9443 --ca-file /pki/ca.pem --token-file /ctl/api-token >/dev/null 2>&1"
docker exec "$run-ctl2" /opt/pgw/ployrix-gateway-admin node remove n1 --data-dir /ctl/admin >/dev/null \
  || die "removing n1 from the second panel failed"
seq_n2=$(node_field n2 sequence)
doc rogue-a >"$work/ctl2/ra.json"; doc rogue-b >"$work/ctl2/rb.json"; chmod 0644 "$work/ctl2"/r?.json
out=$(cli2 config apply /ctl/ra.json --note "second controller") || die "the second panel's apply failed: $out"
v=$(printf '%s' "$out" | version_of)
[ -n "$v" ] && [ "$v" -lt "$seq_n2" ] || die "the second panel's version $v is not older than n2's sequence $seq_n2"
sleep 2
header_is n2 v1 || die "n2 took version $v of the second controller (sequence $seq_n2): $(served n2)"
docker logs "$run-ctl2" 2>&1 | grep "older than the running one" >/dev/null || die "the second panel logged no sequence refusal"
docker logs "$run-ctl2" 2>&1 | grep "older than the running one" | tail -1 | sed "s/$esc\[[0-9;]*m//g; s/^/   ctl2: /"
pass "n2 (sequence $seq_n2) refused the second controller's version $v and serves ctl's version"
# Keep writing until the copy's ids reach n2's sequence: another document
# under the sequence a node runs is refused too.
tag='rogue-a'
while [ "$v" -lt "$seq_n2" ]; do
  if [ "$tag" = rogue-a ]; then tag='rogue-b'; else tag='rogue-a'; fi
  out=$(cli2 config apply "/ctl/r${tag#rogue-}.json" --note "second controller") || die "second panel apply: $out"
  v=$(printf '%s' "$out" | version_of)
done
[ "$v" -eq "$seq_n2" ] || die "the second panel's version $v skipped n2's sequence $seq_n2"
sleep 2
header_is n2 v1 || die "n2 took the second controller's document at its own sequence $v: $(served n2)"
docker logs "$run-ctl2" 2>&1 | grep "already applied here with another document" >/dev/null \
  || die "the second panel logged no refusal at the equal sequence $v"
docker logs "$run-ctl2" 2>&1 | grep "already applied here with another document" | tail -1 | sed "s/$esc\[[0-9;]*m//g; s/^/   ctl2: /"
docker rm -f "$run-ctl2" >/dev/null
pass "n2 refused another document under its own sequence $v"
took=$(until_true 90 header_is n2 v1) || die "ctl did not bring n2 back after the second controller stopped"
wait_for 20 "n2 in sync" in_sync n2
shows n2 "site three" || die "n2 after the second controller: $(page n2)"
pass "with the second controller gone, ctl's reconcile restored its version on n2 in ${took}s"

say "all checks passed ($run)"
