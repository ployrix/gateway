#!/usr/bin/env bash
# Integrated soak of a release candidate (docs/BENCHMARKS.md → Soak): the
# gateway serves mixed traffic for N minutes while the panel manages it and a
# remote node, with faults injected on a schedule. One JSON line per minute.
#
#   scripts/soak-integrated.sh [--minutes N] [--bin-dir DIR]
#
# --minutes   default 120
# --bin-dir   static Linux binaries (ployrix-gateway-linux-<m>,
#             ployrix-gateway-admin-linux-<m>; build-release-binaries.sh)
# Load image: ployrix-gateway-bench:dev (loadgen, bench-backend).
#
# Topology (private Docker network, every resource labelled with the run id):
#   ctl      the gateway under test (2 CPUs) and, in the same container, the
#            panel managing it over loopback (the supported layout)
#   n1       a remote node enrolled over mutual TLS; gets every version
#   b1, b2   backends (bench-backend), round robin with passive health
# Every minute, at once for 50 s: HTTP/1.1 (32 connections, 4,000 req/s),
# HTTPS with HTTP/2 (16 streams' connections, 2,000 req/s), WebSocket echo
# (8 connections), response-cache hits (8 connections, 2,000 req/s).
# Through the run: a configuration version applied through the panel every
# 30 s (pushed to the gateway and to n1: reload + reconciliation), management
# reads every minute (status, routes, nodes, certificates, metrics), a cache
# purge every 5 minutes, the access log moved away every 15 minutes (the
# gateway reopens it), backend b2 restarted at minute 7, 17, 27… (the only
# deliberate faults: errors in those minutes are counted apart).
# Sampled per minute: each stream's successes, errors, timeouts and
# latencies (p50 to p99.9); in the middle of the load, the gateway process's
# RSS, PSS, anonymous memory,
# threads and open files (/proc, the process alone); the container's CPU and
# memory (gateway and panel together, from docker stats); the gateway's
# active connections, memory and overload counters (/metrics); whether n1
# runs the panel's version. After the load stops it waits 150 s and samples
# again (idle upstream connections closed), then stops the gateway with SIGTERM and records how it
# ended. Raw lines: bench/results/<date>-<run>.jsonl.
set -Eeuo pipefail

die() { printf 'soak: %s\n' "$*" >&2; exit 1; }
MINUTES=120 BIN=""
while [ $# -gt 0 ]; do
  case "$1" in
    --minutes) MINUTES="${2:?}"; shift 2 ;;
    --bin-dir) BIN="${2:?}"; shift 2 ;;
    -h|--help) sed -n '2,36p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done
[[ "$MINUTES" =~ ^[0-9]+$ ]] && [ "$MINUTES" -ge 1 ] || die "--minutes: a positive number"
[ -n "$BIN" ] || die "--bin-dir is required"
for t in docker openssl python3; do command -v "$t" >/dev/null || die "$t is required"; done
docker image inspect ployrix-gateway-bench:dev >/dev/null 2>&1 || die "ployrix-gateway-bench:dev is missing"

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
case "$(uname -m)" in arm64|aarch64) m=aarch64 ;; *) m=x86_64 ;; esac
IMG="${SOAK_BASE_IMAGE:-busybox:1.37}"
run="gwisoak-$(date +%s)"
label="dev.ployrix.gateway-bench=$run"
work="$(mktemp -d)"; chmod 0755 "$work"
# The access log alone grows by about 80 MiB a minute under this load (moved
# files are kept for the shutdown count): a RAM-backed /tmp fills up. Put
# TMPDIR on a disk with room for the run.
need_kib=$(( MINUTES * 120 * 1024 + 2 * 1024 * 1024 ))
free_kib=$(df -Pk "$work" | awk 'NR == 2 { print $4 }')
[ "$free_kib" -ge "$need_kib" ] || { rm -rf "$work"; die "$work has $((free_kib / 1024)) MiB free; this run needs about $((need_kib / 1024)) MiB (set TMPDIR to a larger disk)"; }
out="$here/bench/results/$(date +%Y-%m-%d)-$run.jsonl"
mkdir -p "$here/bench/results"
pids=()

cleanup() {
  for p in ${pids[@]+"${pids[@]}"}; do kill "$p" 2>/dev/null || true; done
  ids=$(docker ps -aq --filter "label=$label")
  [ -n "$ids" ] && docker rm -f $ids >/dev/null 2>&1 || true
  docker network rm "$run" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

mkdir -p "$work/opt"
cp "$BIN/ployrix-gateway-linux-$m" "$work/opt/ployrix-gateway"
cp "$BIN/ployrix-gateway-admin-linux-$m" "$work/opt/ployrix-gateway-admin"
chmod 0755 "$work/opt"/*

# ----- certificates: the panel's (private CA) and the site's ---------------
pki="$work/pki"; mkdir -p "$pki"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3 \
  -subj "/CN=soak CA" \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
  -addext subjectKeyIdentifier=hash -keyout "$pki/ca.key" -out "$pki/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -subj "/CN=ctl" -keyout "$pki/panel.key" -out "$pki/panel.csr" 2>/dev/null
printf 'subjectAltName=DNS:ctl,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' >"$pki/ext"
openssl x509 -req -in "$pki/panel.csr" -CA "$pki/ca.pem" -CAkey "$pki/ca.key" \
  -CAcreateserial -days 3 -extfile "$pki/ext" -out "$pki/panel.pem" 2>/dev/null
rm -f "$pki/ca.key"
docker run --rm --label "$label" --user "$(id -u):$(id -g)" -v "$work/certs:/certs" ployrix-gateway-bench:dev \
  /bench-backend --gen-cert /certs bench.test >/dev/null
chmod 0644 "$pki"/*.pem "$pki/panel.key" "$work/certs"/*.pem
chmod 0600 "$work/certs/key.pem" # as in production: no key-mode warning on every reload

docker network create --label "$label" "$run" >/dev/null
net=(--label "$label" --network "$run" --ulimit nofile=65535:65535)
for b in b1 b2; do
  docker run -d --name "$run-$b" --network-alias "$b" "${net[@]}" --cpus 2 \
    ployrix-gateway-bench:dev /bench-backend 0.0.0.0:8080 >/dev/null
done

# ----- the gateway under test, with its panel --------------------------------
mkdir -p "$work/ctl" "$work/logs"; chmod 0700 "$work/ctl"; chmod 0777 "$work/logs"
# Process sample: memory, threads, open files and, of those, the sockets to
# the backends (port 8080) that are established: the upstream pool.
cat >"$work/ctl/proc.sh" <<'SH'
p=$(cat /ctl/gateway.pid); [ -d "/proc/$p" ] || { echo "{}"; exit 0; }
rss=$(awk '/^VmRSS/{print $2}' "/proc/$p/status"); anon=$(awk '/^RssAnon/{print $2}' "/proc/$p/status")
thr=$(awk '/^Threads/{print $2}' "/proc/$p/status"); pss=$(awk '/^Pss:/{print $2}' "/proc/$p/smaps_rollup")
fds=$(ls "/proc/$p/fd" | wc -l)
ino=" $(ls -l "/proc/$p/fd" 2>/dev/null | sed -n 's/.*socket:\[\([0-9]*\)\]$/\1/p' | tr '\n' ' ') "
up=$(awk -v l="$ino" 'NR > 1 && $4 == "01" && index(l, " " $10 " ") { split($3, a, ":"); if (a[2] == "1F90") n++ } END { print n + 0 }' "/proc/$p/net/tcp")
echo "{\"rss_kib\":$rss,\"pss_kib\":$pss,\"anon_kib\":$anon,\"threads\":$thr,\"fds\":$fds,\"upstream_sockets\":$up}"
SH
python3 -I -c 'import secrets,sys; open(sys.argv[1],"w").write(secrets.token_urlsafe(32))' "$work/ctl/gw-token"
chmod 0600 "$work/ctl/gw-token"
docker run -d --name "$run-ctl" --network-alias ctl "${net[@]}" --cpus 2 --user 0:0 \
  -p 127.0.0.1::9443 -v "$work/opt:/opt/pgw:ro" -v "$work/ctl:/ctl" -v "$pki:/pki:ro" \
  -v "$work/certs:/certs:ro" -v "$work/logs:/logs" "$IMG" sh -euc '
    /opt/pgw/ployrix-gateway --admin 127.0.0.1:9901 --admin-token-file /ctl/gw-token \
      --state-dir /ctl/gw-state --node-id ctl --access-log-file /logs/access.log \
      > /ctl/gateway.log 2>&1 &
    echo $! > /ctl/gateway.pid
    /opt/pgw/ployrix-gateway-admin serve --data-dir /ctl/admin --listen 0.0.0.0:9443 \
      --public-url https://ctl:9443 --tls-cert /pki/panel.pem --tls-key /pki/panel.key \
      --gateway-admin 127.0.0.1:9901 --gateway-token-file /ctl/gw-token \
      --breached-passwords off > /ctl/panel.log 2>&1 &
    wait' >/dev/null
port=$(docker port "$run-ctl" 9443/tcp | head -1 | sed 's/.*://')
for _ in $(seq 1 100); do [ -s "$work/ctl/admin/setup-token" ] && break; sleep 0.2; done
[ -s "$work/ctl/admin/setup-token" ] || die "the panel wrote no setup token"
( umask 077; python3 -I "$here/scripts/panel_api.py" "$port" "$pki/ca.pem" \
    "$work/ctl/admin/setup-token" "$work/ctl/api-token" setup ) || die "panel setup failed"
cli() { # the connection flags first: after `cache purge`, --url names a page
  docker exec "$run-ctl" /opt/pgw/ployrix-gateway-admin \
    --url https://127.0.0.1:9443 --ca-file /pki/ca.pem --token-file /ctl/api-token "$@"
}

# ----- a remote node ----------------------------------------------------------
mkdir -p "$work/n1"; chmod 0700 "$work/n1"
( umask 077; python3 -I "$here/scripts/panel_api.py" "$port" "$pki/ca.pem" - "$work/ctl/api-token" \
    invite n1 n1:9901 "$work/n1/invite" ) || die "invite failed"
docker run --rm --label "$label" --network "$run" --user 0:0 -v "$work/opt:/opt/pgw:ro" \
  -v "$work/n1:/node" -v "$pki:/pki:ro" "$IMG" /opt/pgw/ployrix-gateway-admin node enroll \
  --panel https://ctl:9443/ --panel-ca /pki/ca.pem --invite-file /node/invite --dir /node >/dev/null \
  || die "enroll failed"
rm -f "$work/n1/invite"
docker run -d --name "$run-n1" --network-alias n1 "${net[@]}" --cpus 1 --user 0:0 \
  -v "$work/opt:/opt/pgw:ro" -v "$work/n1:/node" -v "$work/certs:/certs:ro" "$IMG" /opt/pgw/ployrix-gateway \
  --admin 0.0.0.0:9901 --admin-tls-cert /node/admin-tls.crt --admin-tls-key /node/admin-tls.key \
  --admin-client-ca /node/client-ca.crt --admin-token-file /node/admin-token \
  --state-dir /node/state --node-id n1 >/dev/null

# ----- two configuration documents, swapped every 30 s ------------------------
doc() { # tag max_requests_per_client
  cat <<JSON
{"version":1,
 "limits":{"max_connections_per_client":0,"max_requests_per_client":$2},
 "cache":{"memory_bytes":67108864},
 "certificates":[{"name":"bench","hosts":["bench.test"],"cert_path":"/certs/cert.pem","key_path":"/certs/key.pem","default":true}],
 "listeners":[{"name":"web","address":"0.0.0.0:8000","protocol":"http"},
              {"name":"tls","address":"0.0.0.0:8443","protocol":"https"}],
 "upstreams":[{"id":"u","tenant":"soak","targets":[{"address":"b1:8080"},{"address":"b2:8080"}],
               "passive_health":{"max_failures":3,"ejection_seconds":5}}],
 "routes":[{"id":"cached","tenant":"soak","listeners":["web"],"hosts":["bench.test"],"path_prefix":"/cached",
            "middlewares":{"cache":{"default_ttl_seconds":300}},
            "action":{"type":"forward","upstream":"u"}},
           {"id":"r","tenant":"soak","listeners":["web","tls"],"hosts":["bench.test"],
            "middlewares":{"response_headers":{"X-Soak":"$1"}},
            "action":{"type":"forward","upstream":"u"}}]}
JSON
}
doc a 0 >"$work/ctl/a.json"; doc b 100000 >"$work/ctl/b.json"; chmod 0644 "$work/ctl"/[ab].json
cli config apply /ctl/a.json --note "soak a" >/dev/null || die "first apply failed"
# The node must run the version before the soak starts.
ok=0
for _ in $(seq 1 60); do
  if cli node list >/dev/null 2>&1; then ok=1; break; fi
  cli node sync >/dev/null 2>&1 || true; sleep 1
done
if [ "$ok" != 1 ]; then
  cli node list >&2 || true
  docker exec "$run-ctl" tail -n 20 /ctl/panel.log >&2 || true
  docker logs --tail 10 "$run-n1" >&2 || true
  die "n1 never ran the panel's version"
fi

lg() { # name proto path conns rps [extra env...]
  local name=$1 proto=$2 path=$3 conns=$4 rps=$5; shift 5
  docker run --rm --label "$label" --network "$run" --cpus 1 --ulimit nofile=65535:65535 \
    -v "$work/certs:/certs:ro" -e LOADGEN_PROTO="$proto" -e LOADGEN_TARGET_RPS="$rps" \
    -e LOADGEN_REQ_TIMEOUT_MS=5000 "$@" ployrix-gateway-bench:dev \
    /loadgen "$( [ "$proto" = h2 ] && echo ctl:8443 || echo ctl:8000 )" bench.test "$path" "$conns" 50 0 \
    >"$work/lg-$name.json" 2>/dev/null || echo '{"failed":true}' >"$work/lg-$name.json"
}
for _ in $(seq 1 100); do
  docker run --rm --label "$label" --network "$run" ployrix-gateway-bench:dev \
    /loadgen ctl:8000 bench.test / 1 1 0 2>/dev/null | grep '"errors":0' >/dev/null && break
  sleep 0.3
done

proc() { # the gateway process alone, from /proc inside its container (/ctl/proc.sh)
  docker exec "$run-ctl" sh /ctl/proc.sh
}
metrics() { # selected gauges and counters, summed by name
  docker exec "$run-ctl" sh -c 'wget -q -O - --header "Authorization: Bearer $(cat /ctl/gw-token)" http://127.0.0.1:9901/metrics' 2>/dev/null \
    | python3 -I -c 'import json,sys
want=("gateway_connections_active","gateway_memory_used_bytes","gateway_overload_rejections_total","gateway_client_limit_rejections_total","gateway_upstream_errors_total","gateway_config_reloads_total","gateway_malformed_requests_total")
s={}
for l in sys.stdin:
    if l.startswith("#"): continue
    k=l.split("{")[0].split(" ")[0]
    if k in want:
        try: s[k]=s.get(k,0)+float(l.rsplit(" ",1)[1])
        except ValueError: pass
print(json.dumps(s))'
}
cstats() { docker stats --no-stream --format '{"cpu":"{{.CPUPerc}}","mem":"{{.MemUsage}}"}' "$run-ctl"; }
# `node list` exits 5 when a node is out of sync: read its output either way.
insync() { { cli node list --json 2>/dev/null || true; } | python3 -I -c 'import json,sys
try: v=json.load(sys.stdin)
except ValueError: print("null"); raise SystemExit
print(json.dumps([{k: n.get(k) for k in ("name","in_sync","revision","error","reachable","warnings")} for n in v.get("nodes",[])]))'; }

# Reloads through the panel every 30 s (it pushes to the gateway and to n1).
( n=0; while :; do sleep 30; n=$((n + 1))
    f=a; [ $((n % 2)) -eq 1 ] && f=b
    cli config apply "/ctl/$f.json" --note "soak $f $n" >/dev/null 2>&1 || echo "apply $n failed" >>"$work/events"
  done ) & pids+=($!)

baseline=$(proc)
echo "{\"phase\":\"start\",\"run\":\"$run\",\"minutes\":$MINUTES,\"proc\":$baseline}" | tee -a "$out"
for minute in $(seq 1 "$MINUTES"); do
  faults="[]"
  lg h1 h1 / 32 4000 & a=$!
  lg h2tls h2 / 16 2000 -e LOADGEN_TLS_CA=/certs/ca.pem & b=$!
  lg ws h1 /ws 8 "" -e LOADGEN_WS=1 -e LOADGEN_EXPECT_BYTES=16 & c=$!
  lg cache h1 /cached 8 2000 -e LOADGEN_EXPECT_BYTES=64 & d=$!
  sleep 15
  if [ $((minute % 10)) -eq 7 ]; then
    docker restart -t 2 "$run-b2" >/dev/null && faults='["backend b2 restarted"]'
  fi
  if [ $((minute % 15)) -eq 0 ]; then
    mv "$work/logs/access.log" "$work/logs/access.log.$minute" 2>/dev/null \
      && faults=$(python3 -I -c 'import json,sys; v=json.loads(sys.argv[1]); v.append("access log moved"); print(json.dumps(v))' "$faults")
  fi
  if [ $((minute % 5)) -eq 0 ]; then
    cli cache purge --tenant soak --all --yes >/dev/null 2>&1 || echo "purge $minute failed" >>"$work/events"
  fi
  # Sampled while the load runs (it lasts 50 s from the start of the minute).
  sleep 10
  mid_proc=$(proc); mid_met=$(metrics); mid_cst=$(cstats)
  mgmt=ok
  for c2 in status "route list" "node list" "certificate list"; do
    # shellcheck disable=SC2086
    cli $c2 >/dev/null 2>&1 || { [ "$c2" = "node list" ] || mgmt="failed: $c2"; }
  done
  wait $a $b $c $d || true
  line=$(python3 -I - "$minute" "$faults" "$mgmt" "$mid_proc" "$mid_met" "$mid_cst" "$(insync)" \
    "$work/lg-h1.json" "$work/lg-h2tls.json" "$work/lg-ws.json" "$work/lg-cache.json" "$(proc)" <<'PY'
import json, sys
minute, faults, mgmt, proc, met, cst, sync = sys.argv[1:8]
after = sys.argv[12]
def load(p):
    try: return json.load(open(p))
    except Exception: return {"failed": True}
def j(s, empty):
    try: return json.loads(s) if s.strip() else empty
    except ValueError: return {"unparsed": s[:300]}
streams = {k: load(p) for k, p in zip(["h1", "h2tls", "ws", "cache"], sys.argv[8:12])}
print(json.dumps({"minute": int(minute), "faults": j(faults, []), "management": mgmt,
    "proc": j(proc, {}), "metrics": j(met, {}),
    "container": j(cst, {}), "nodes": j(sync, None), "proc_after_load": j(after, {}),
    "streams": streams}, separators=(",", ":")))
PY
)
  echo "$line" | tee -a "$out" | cut -c1-200
done
for p in ${pids[@]+"${pids[@]}"}; do kill "$p" 2>/dev/null || true; done
pids=()

# ----- after the load: cleanup, then graceful shutdown -----------------------
# 150 s: longer than an idle upstream connection is kept (90 s) plus one
# pool sweep (30 s), so what is still open now is not idle pooling.
sleep 150
echo "{\"phase\":\"idle_after_load\",\"proc\":$(proc),\"metrics\":$(metrics),\"container\":$(cstats)}" | tee -a "$out"
lines=$(docker exec "$run-ctl" sh -c 'cat /logs/access.log* | wc -l' | tr -d ' ')
files=$(docker exec "$run-ctl" sh -c 'ls /logs | wc -l' | tr -d ' ')
gpid=$(docker exec "$run-ctl" cat /ctl/gateway.pid)
start=$(date +%s)
docker exec "$run-ctl" kill -TERM "$gpid"
for _ in $(seq 1 120); do docker exec "$run-ctl" test -d "/proc/$gpid" 2>/dev/null || break; sleep 0.5; done
gone=$(docker exec "$run-ctl" test -d "/proc/$gpid" 2>/dev/null && echo false || echo true)
# Counted inside the container: the log can be large (it is not read here).
glog() { docker exec "$run-ctl" sh -c "grep $1 /ctl/gateway.log" 2>/dev/null || true; }
drained=$(glog '-c "all connections closed"')
panics=$(glog '-ciE panic')
errors=$(glog '-c " ERROR "')
events=0; [ -f "$work/events" ] && events=$(wc -l <"$work/events" | tr -d ' ')
printf '{"phase":"shutdown","sigterm_exit_within_s":%s,"exited":%s,"drained_log_lines":%s,"gateway_log_panics":%s,"gateway_log_errors":%s,"access_log_files":%s,"access_log_lines":%s,"failed_management_events":%s}\n' \
  "$(( $(date +%s) - start ))" "$gone" "${drained:-0}" "${panics:-0}" "${errors:-0}" "$files" "$lines" "$events" | tee -a "$out"
if [ -s "$work/events" ]; then sed 's/^/event: /' "$work/events"; fi
echo "results: $out"
