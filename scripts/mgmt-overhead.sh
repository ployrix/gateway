#!/usr/bin/env bash
# What management costs the data plane (docs/BENCHMARKS.md → Management
# overhead). The gateway under test runs alone in its own container (2 CPUs),
# so its cgroup's CPU and memory are the data plane's only; the panel runs in
# another container. One HTTP/1.1 load (64 keep-alive connections, 13-byte
# answers from bench-backend) per round; modes rotate between rounds.
#
#   scripts/mgmt-overhead.sh --bin-dir DIR [--rounds N] [--secs S] [modes...]
#
# Modes (default: all):
#   A  minimal       the gateway from a file, no admin API
#   B  panel-idle    + admin API on loopback and the panel attached (its own
#                    background polling only)
#   C  web-active    B + a client reading what the web panel's screens read
#                    (status, live traffic, metrics, versions) every 500 ms
#   D  tui-active    B + the terminal center's polling (status and traffic
#                    every 2 s, nodes every 15 s), emulated over the same API
#   E  apply-load    B + a new version applied through the panel every 2 s
#   F  node-sync     the gateway as a remote node (mutual TLS); the panel on
#                    another container pushes a new version every 5 s
#   G  no-retry      route without retry or mirror (same document as B)
#   H  retry-mirror  the same route with retry (2 attempts) and a 10 % mirror
#   I  ha-node       F without pushes: an enrolled node, reconciled every 30 s
#
# Per round: successful requests per second, errors, p50/p99/p99.9, the
# gateway cgroup's CPU microseconds per request and peak memory. Raw lines:
# bench/results/<date>-<run>.jsonl.
set -Eeuo pipefail

die() { printf 'mgmt-overhead: %s\n' "$*" >&2; exit 1; }
BIN="" ROUNDS=3 SECS=15 MODES=()
while [ $# -gt 0 ]; do
  case "$1" in
    --bin-dir) BIN="${2:?}"; shift 2 ;;
    --rounds) ROUNDS="${2:?}"; shift 2 ;;
    --secs) SECS="${2:?}"; shift 2 ;;
    -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
    [A-I]) MODES+=("$1"); shift ;;
    *) die "unknown argument: $1" ;;
  esac
done
[ -n "$BIN" ] || die "--bin-dir is required"
[ ${#MODES[@]} -gt 0 ] || MODES=(A B C D E F G H I)
for t in docker openssl python3; do command -v "$t" >/dev/null || die "$t is required"; done

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
case "$(uname -m)" in arm64|aarch64) m=aarch64 ;; *) m=x86_64 ;; esac
IMG="${MGMT_BASE_IMAGE:-busybox:1.37}"
run="gwmgmt-$(date +%s)"
label="dev.ployrix.gateway-bench=$run"
work="$(mktemp -d)"; chmod 0755 "$work"
out="$here/bench/results/$(date +%Y-%m-%d)-$run.jsonl"
mkdir -p "$here/bench/results"
bg=()

stop_bg() {
  for p in ${bg[@]+"${bg[@]}"}; do kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done
  bg=()
}
cleanup() {
  stop_bg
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

pki="$work/pki"; mkdir -p "$pki"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
  -subj "/CN=overhead CA" -addext basicConstraints=critical,CA:TRUE \
  -addext keyUsage=critical,keyCertSign,cRLSign -addext subjectKeyIdentifier=hash \
  -keyout "$pki/ca.key" -out "$pki/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -subj "/CN=ctl" -keyout "$pki/panel.key" -out "$pki/panel.csr" 2>/dev/null
printf 'subjectAltName=DNS:ctl,DNS:gw,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' >"$pki/ext"
openssl x509 -req -in "$pki/panel.csr" -CA "$pki/ca.pem" -CAkey "$pki/ca.key" \
  -CAcreateserial -days 2 -extfile "$pki/ext" -out "$pki/panel.pem" 2>/dev/null
rm -f "$pki/ca.key"; chmod 0644 "$pki"/*.pem "$pki/panel.key"

docker network create --label "$label" "$run" >/dev/null
net=(--label "$label" --network "$run" --ulimit nofile=65535:65535)
for b in b1 b2; do
  docker run -d --name "$run-$b" --network-alias "$b" "${net[@]}" --cpus 2 \
    ployrix-gateway-bench:dev /bench-backend 0.0.0.0:8080 >/dev/null
done

doc() { # tag with_retry_mirror(0|1)
  local extra=""
  [ "$2" = 1 ] && extra=',"retry":{"attempts":2,"on_connect_failure":true,"statuses":[502,503]},"mirror":{"upstream":"m","percent":10}'
  cat <<JSON
{"version":1,
 "limits":{"max_connections_per_client":0},
 "listeners":[{"name":"web","address":"0.0.0.0:8000","protocol":"http"}],
 "upstreams":[{"id":"u","tenant":"t","targets":[{"address":"b1:8080"}]},
              {"id":"m","tenant":"t","targets":[{"address":"b2:8080"}]}],
 "routes":[{"id":"r","tenant":"t","listeners":["web"],"hosts":["bench.test"],
            "middlewares":{"response_headers":{"X-Doc":"$1"}},
            "action":{"type":"forward","upstream":"u"}$extra}]}
JSON
}

# ----- the gateway under test and its management, per mode ----------------
gw_start() { # mode
  local d="$work/gw"; rm -rf "$d"; mkdir -p "$d"; chmod 0755 "$d"
  python3 -I -c 'import secrets,sys; open(sys.argv[1],"w").write(secrets.token_urlsafe(32))' "$d/token"
  chmod 0644 "$d/token"
  local h=0; [ "$1" = H ] && h=1
  doc a "$h" >"$d/gateway.json"; chmod 0644 "$d/gateway.json"
  local args=(--config /gw/gateway.json --state-dir /gw/state)
  case "$1" in
    A) ;;
    # Managed: no file; the panel applies the base version.
    B|C|D|E|G|H) args=(--state-dir /gw/state --admin 127.0.0.1:9901 --admin-token-file /gw/token) ;;
    F|I) args=(--state-dir /gw/state --node-id gw --admin 0.0.0.0:9901
               --admin-tls-cert /gw/node/admin-tls.crt --admin-tls-key /gw/node/admin-tls.key
               --admin-client-ca /gw/node/client-ca.crt --admin-token-file /gw/node/admin-token) ;;
  esac
  local ports=(); case "$1" in B|C|D|E|G|H) ports=(-p 127.0.0.1::9443) ;; esac
  [ "$1" = F ] || [ "$1" = I ] && node_enroll
  docker run -d --name "$run-gw" --network-alias gw "${net[@]}" --cpus 2 --user 0:0 \
    ${ports[@]+"${ports[@]}"} -v "$work/opt:/opt/pgw:ro" -v "$d:/gw" \
    "$IMG" /opt/pgw/ployrix-gateway "${args[@]}" >/dev/null
  case "$1" in
    B|C|D|E|G|H)
      # The panel shares the gateway's network namespace (loopback admin
      # API, as installed) but not its cgroup.
      panel_start --network "container:$run-gw" --gateway-admin 127.0.0.1:9901 --gateway-token-file /gw/token
      local port; port=$(docker port "$run-gw" 9443/tcp | head -1 | sed 's/.*://')
      panel_setup "$port"
      cli config apply /gw/gateway.json --note base >/dev/null || die "mode $1: base apply failed" ;;
    F|I) ;;
  esac
}
panel_start() { # docker network args then panel args
  local nargs=("$1" "$2"); shift 2
  mkdir -p "$work/ctl"; chmod 0700 "$work/ctl"
  docker run -d --name "$run-ctl" --label "$label" "${nargs[@]}" --cpus 2 --user 0:0 \
    -v "$work/opt:/opt/pgw:ro" -v "$work/ctl:/ctl" -v "$work/gw:/gw:ro" -v "$pki:/pki:ro" \
    "$IMG" /opt/pgw/ployrix-gateway-admin serve --data-dir /ctl/admin --listen 0.0.0.0:9443 \
    --public-url https://ctl:9443 --tls-cert /pki/panel.pem --tls-key /pki/panel.key \
    --breached-passwords off "$@" >/dev/null
}
panel_setup() { # host port
  for _ in $(seq 1 100); do [ -s "$work/ctl/admin/setup-token" ] && break; sleep 0.2; done
  [ -s "$work/ctl/admin/setup-token" ] || die "the panel wrote no setup token"
  ( umask 077; python3 -I "$here/scripts/panel_api.py" "$1" "$pki/ca.pem" \
      "$work/ctl/admin/setup-token" "$work/ctl/api-token" setup ) || die "panel setup failed"
  PANEL_PORT=$1
}
cli() {
  docker exec "$run-ctl" /opt/pgw/ployrix-gateway-admin "$@" \
    --url https://127.0.0.1:9443 --ca-file /pki/ca.pem --token-file /ctl/api-token
}
node_enroll() { # a controller on its own (its own primary on loopback) enrolls gw
  local gwd="$work/gw"; mkdir -p "$gwd/node"; chmod 0700 "$gwd/node"
  mkdir -p "$work/ctlgw"; chmod 0755 "$work/ctlgw"
  python3 -I -c 'import secrets,sys; open(sys.argv[1],"w").write(secrets.token_urlsafe(32))' "$work/ctlgw/token"
  chmod 0644 "$work/ctlgw/token"
  mkdir -p "$work/ctl"; chmod 0700 "$work/ctl"
  docker run -d --name "$run-ctl" --network-alias ctl "${net[@]}" --cpus 2 --user 0:0 \
    -p 127.0.0.1::9443 -v "$work/opt:/opt/pgw:ro" -v "$work/ctl:/ctl" -v "$work/ctlgw:/ctlgw" \
    -v "$work/gw:/gw:ro" -v "$pki:/pki:ro" "$IMG" sh -euc '
      /opt/pgw/ployrix-gateway --admin 127.0.0.1:9901 --admin-token-file /ctlgw/token \
        --state-dir /ctlgw/state --node-id ctl &
      exec /opt/pgw/ployrix-gateway-admin serve --data-dir /ctl/admin --listen 0.0.0.0:9443 \
        --public-url https://ctl:9443 --tls-cert /pki/panel.pem --tls-key /pki/panel.key \
        --gateway-admin 127.0.0.1:9901 --gateway-token-file /ctlgw/token --breached-passwords off' >/dev/null
  local port; port=$(docker port "$run-ctl" 9443/tcp | head -1 | sed 's/.*://')
  panel_setup "$port"
  ( umask 077; python3 -I "$here/scripts/panel_api.py" "$port" "$pki/ca.pem" - "$work/ctl/api-token" \
      invite gw gw:9901 "$gwd/node/invite" ) || die "invite failed"
  docker run --rm --label "$label" --network "$run" --user 0:0 -v "$work/opt:/opt/pgw:ro" \
    -v "$gwd/node:/node" -v "$pki:/pki:ro" "$IMG" /opt/pgw/ployrix-gateway-admin node enroll \
    --panel https://ctl:9443/ --panel-ca /pki/ca.pem --invite-file /node/invite --dir /node >/dev/null \
    || die "enroll failed"
  rm -f "$gwd/node/invite"
  # The gateway starts after this returns; the panel pushes the first
  # version once it answers.
  ( for _ in $(seq 1 60); do
      cli config apply /gw/gateway.json --note base >>"$work/apply.log" 2>&1 && break; sleep 1
    done
    # The first push may come before the node listens: sync until it runs
    # the version (node list exits 0).
    for _ in $(seq 1 60); do
      cli node list >/dev/null 2>&1 && exit 0
      cli node sync >/dev/null 2>&1 || true; sleep 1
    done ) &
  bg+=($!)
}

activity() { # mode: management load during the round
  case "$1" in
    # What the overview and traffic screens read, every 500 ms.
    C) python3 -I "$here/scripts/panel_api.py" "$PANEL_PORT" "$pki/ca.pem" - "$work/ctl/api-token" \
         get 0.5 /api/v1/gateway/status /api/v1/traffic/routes /api/v1/gateway/metrics /api/v1/config/versions \
         >/dev/null 2>&1 & bg+=($!) ;;
    D) ( n=0; while :; do
          cli status >/dev/null 2>&1 || true
          [ $((n % 8)) -eq 0 ] && { cli node list >/dev/null 2>&1 || true; }
          n=$((n + 1)); sleep 2
        done ) & bg+=($!) ;;
    E) ( n=0; while :; do
          n=$((n + 1)); doc "e$n" 0 >"$work/gw/next.json"; chmod 0644 "$work/gw/next.json"
          cli config apply /gw/next.json --note "e$n" >/dev/null 2>&1 || true
          sleep 2
        done ) & bg+=($!) ;;
    F) ( n=0; while :; do
          n=$((n + 1)); doc "f$n" 0 >"$work/gw/next.json"; chmod 0644 "$work/gw/next.json"
          cli config apply /gw/next.json --note "f$n" >/dev/null 2>&1 || true
          sleep 5
        done ) & bg+=($!) ;;
  esac
}

cg() { docker exec "$run-gw" cat "/sys/fs/cgroup/$1" 2>/dev/null; }
loadgen() {
  docker run --rm --label "$label" --network "$run" --cpus 4 --ulimit nofile=65535:65535 \
    ployrix-gateway-bench:dev /loadgen gw:8000 bench.test / 64 "$SECS" 2
}

echo "{\"phase\":\"start\",\"run\":\"$run\",\"rounds\":$ROUNDS,\"secs\":$SECS,\"modes\":\"${MODES[*]}\"}" | tee -a "$out"
n=${#MODES[@]}
for r in $(seq 1 "$ROUNDS"); do
  for step in $(seq 0 $((n - 1))); do
    mode="${MODES[$(( (r - 1 + step) % n ))]}"
    gw_start "$mode"
    ok=0
    for _ in $(seq 1 120); do
      if docker run --rm --label "$label" --network "$run" ployrix-gateway-bench:dev \
           /loadgen gw:8000 bench.test / 1 1 0 2>/dev/null | grep '"errors":0' >/dev/null; then ok=1; break; fi
      sleep 0.5
    done
    if [ "$ok" != 1 ]; then
      docker logs --tail 15 "$run-gw" >&2 2>&1 || true
      docker logs --tail 15 "$run-ctl" >&2 2>&1 || true
      tail -5 "$work/apply.log" >&2 2>/dev/null || true
      echo "{\"mode\":\"$mode\",\"round\":$r,\"failed\":\"the gateway never served\"}" | tee -a "$out"
      stop_bg; docker rm -f "$run-gw" "$run-ctl" >/dev/null 2>&1 || true
      rm -rf "$work/ctl" "$work/ctlgw"
      continue
    fi
    activity "$mode"
    cpu0=$(cg cpu.stat | awk '$1=="usage_usec"{print $2}')
    res=$(loadgen)
    cpu1=$(cg cpu.stat | awk '$1=="usage_usec"{print $2}')
    peak=$(cg memory.peak || echo 0)
    cur=$(cg memory.current || echo 0)
    anon=$(cg memory.stat | awk '$1=="anon"{print $2}')
    stop_bg
    python3 -I - "$mode" "$r" "$res" "$cpu0" "$cpu1" "$peak" "$cur" "${anon:-0}" <<'PY' | tee -a "$out"
import json, sys
mode, r, res, c0, c1, peak, cur, anon = sys.argv[1:9]
v = json.loads(res)
reqs = max(v.get("requests", 0) + v.get("warmup_requests", 0), 1)
print(json.dumps({"mode": mode, "round": int(r), "ok_rps": v.get("ok_rps"), "errors": v.get("errors"),
    "timeouts": v.get("timeouts"), "p50_us": v.get("p50_us"), "p99_us": v.get("p99_us"),
    "p999_us": v.get("p999_us"), "cpu_us_per_req": round((int(c1) - int(c0)) / reqs, 2),
    "mem_peak_mib": round(int(peak or 0) / 1048576, 2), "mem_current_mib": round(int(cur or 0) / 1048576, 2),
    "anon_mib": round(int(anon) / 1048576, 2)}, separators=(",", ":")))
PY
    docker rm -f "$run-gw" "$run-ctl" >/dev/null 2>&1 || true
    rm -rf "$work/ctl" "$work/ctlgw"
  done
done
python3 -I - "$out" <<'PY'
import json, sys, statistics as st
allrows = [json.loads(l) for l in open(sys.argv[1]) if '"mode"' in l]
rows = [r for r in allrows if "failed" not in r]
for r in allrows:
    if "failed" in r: print(f"round {r['round']} of mode {r['mode']} failed: {r['failed']}")
names = {"A":"minimal","B":"panel idle","C":"web admin active","D":"terminal active","E":"apply every 2 s",
         "F":"node, push every 5 s","G":"no retry/mirror","H":"retry + 10 % mirror","I":"HA node idle"}
base = st.median(r["ok_rps"] for r in rows if r["mode"] == "A") if any(r["mode"]=="A" for r in rows) else None
print(f"{'mode':<24}{'ok rps':>10}{'vs A':>8}{'p99 us':>9}{'cpu us/req':>12}{'peak MiB':>10}{'errors':>8}")
for m in "ABCDEFGHI":
    rs = [r for r in rows if r["mode"] == m]
    if not rs: continue
    rps = st.median(r["ok_rps"] for r in rs)
    rel = f"{(rps / base - 1) * 100:+.1f}%" if base else "-"
    print(f"{m+' '+names[m]:<24}{rps:>10.0f}{rel:>8}{st.median(r['p99_us'] for r in rs):>9.0f}"
          f"{st.median(r['cpu_us_per_req'] for r in rs):>12.2f}{max(r['mem_peak_mib'] for r in rs):>10.1f}"
          f"{sum(r['errors'] for r in rs):>8}")
PY
echo "results: $out"
