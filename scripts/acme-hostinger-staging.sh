#!/usr/bin/env bash
# DNS-01 through Hostinger's API against Let's Encrypt *staging* (untrusted
# certificates), with a separate, temporary gateway that listens on
# loopback only: no public port, no change to any running gateway.
#
#   scripts/acme-hostinger-staging.sh --bin <ployrix-gateway> --token-file <file>
#                                     --zone <apex> --name <name> [--work <dir>]
#                                     [--allow-broad-token]
#
# --bin         a gateway binary built with the features acme and dns-check
# --token-file  the Hostinger API token, one line, mode 0600, owned by the
#               caller; read by the gateway for each call and by curl from a
#               header file of the same mode (never on a command line, never
#               printed)
# --zone        the Hostinger zone (e.g. example.com)
# --name        the certificate's base name (e.g. acme-test.example.com);
#               the certificate covers it and *.<name>
# --allow-broad-token  go on when the token can see more than DNS zones
#
# Hostinger API tokens have no scopes: a token carries every right of the
# user who made it. Before anything is changed, the token's reach is probed
# with read-only calls (domains, VPS, subscriptions, websites; only status
# codes and counts are recorded, never contents). A token that sees any of
# them stops the run unless --allow-broad-token is given: the intended
# token is one made by a separate user that was given access to the domain
# only (hPanel: Account sharing, role Collaborator, specific services), with
# a short expiry.
#
# What it changes in the zone: only TXT values at _acme-challenge.<name>,
# added and removed by the gateway. The zone is read through the API before
# and after every step and every other record set must stay identical; the
# challenge name must end empty.
#
# Steps: issue (wildcard and apex in one certificate, two values at one
# name at once) -> restart with the same storage (no new order) -> renew now
# (new serial) -> a renewal with a refused token (failing; the served
# certificate stays; nothing left in the zone) -> token mended, renew now
# (new serial). Results: <work>/results.md and <work>/zone-*.json.
set -euo pipefail

BIN="" TOKEN="" ZONE="" NAME="" WORK="" BROAD=0
while [ $# -gt 0 ]; do
  case "$1" in
    --bin) BIN="$2"; shift 2 ;;
    --token-file) TOKEN="$2"; shift 2 ;;
    --zone) ZONE="$2"; shift 2 ;;
    --name) NAME="$2"; shift 2 ;;
    --work) WORK="$2"; shift 2 ;;
    --allow-broad-token) BROAD=1; shift ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
done
die() { echo "error: $*" >&2; exit 1; }
[ -x "$BIN" ] || die "--bin: not an executable"
[[ "$ZONE" =~ ^[a-z0-9.-]+$ && "$NAME" =~ ^[a-z0-9.-]+$ ]] || die "--zone/--name: lowercase host names"
[[ "$NAME" == *".$ZONE" ]] || die "--name must be inside --zone"
[ -f "$TOKEN" ] && [ -s "$TOKEN" ] || die "--token-file: missing or empty"
[ "$(stat -c %a "$TOKEN")" = 600 ] || die "--token-file must have mode 0600"
[ "$(stat -c %u "$TOKEN")" = "$(id -u)" ] || die "--token-file must belong to $(id -un)"
WORK="${WORK:-$(mktemp -d /opt/gw-acme-hs.XXXXXX)}"
mkdir -p "$WORK" && chmod 700 "$WORK"
cd "$WORK"
umask 077
REL="_acme-challenge.${NAME%".$ZONE"}"
API="https://developers.hostinger.com/api/dns/v1/zones/$ZONE"

# The bearer header for curl, in a file of mode 0600 (curl -H @file).
printf 'Authorization: Bearer %s\n' "$(tr -d '\r\n' < "$TOKEN")" > auth.hdr
gw=""
cleanup() {
  [ -n "$gw" ] && kill "$gw" 2>/dev/null && wait "$gw" 2>/dev/null || true
  rm -f auth.hdr admin.hdr admin.token provider.token
}
trap cleanup EXIT
log() { echo "$*" | tee -a results.md; }

zone() { # <file>: the zone's record sets, sorted, through the API
  curl -sS --fail-with-body --max-time 30 -H @auth.hdr -H 'Accept: application/json' "$API" \
    | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(json.dumps(sorted(d, key=lambda s:(s["name"],s["type"])), indent=1, sort_keys=True))' > "$1"
}
others() { # <file>: the record sets other than the challenge name
  python3 -I -c 'import json,sys; rel=sys.argv[2].lower(); d=json.load(open(sys.argv[1])); print(json.dumps([s for s in d if not (s["type"]=="TXT" and s["name"].lower() in (rel, rel+"."+sys.argv[3]))], sort_keys=True))' "$1" "$REL" "$ZONE"
}
challenge_values() { # <file>: how many values the challenge name holds
  python3 -I -c 'import json,sys; rel=sys.argv[2].lower(); d=json.load(open(sys.argv[1])); print(sum(len(s["records"]) for s in d if s["type"]=="TXT" and s["name"].lower() in (rel, rel+"."+sys.argv[3])))' "$1" "$REL" "$ZONE"
}

# The token's reach, read only.
HOST="https://developers.hostinger.com"
reach=0
log "## Token reach (read-only probes)"
for path in /api/domains/v1/portfolio /api/vps/v1/virtual-machines \
            /api/billing/v1/subscriptions /api/hosting/v1/websites; do
  code=$(curl -sS -o probe.json -w '%{http_code}' --max-time 30 -H @auth.hdr \
           -H 'Accept: application/json' "$HOST$path" || echo 000)
  count=$(python3 -I -c 'import json,sys
try: d=json.load(open(sys.argv[1]))
except Exception: print("?"); raise SystemExit
d=d.get("data",d) if isinstance(d,dict) else d
# Items other than the zone itself (a domain-only user sees its domain).
print(sum(1 for x in d if not (isinstance(x,dict) and sys.argv[2] in x.values())) if isinstance(d,list) else "?")' probe.json "$ZONE")
  rm -f probe.json
  log "- GET $path: HTTP $code, $count items besides $ZONE"
  if [ "$code" = 200 ] && [ "$count" != 0 ]; then reach=1; fi
done
if [ "$reach" = 1 ]; then
  if [ "$BROAD" = 1 ]; then
    log "- the token sees more than DNS; going on (--allow-broad-token)"
  else
    die "the token can read more than DNS zones (see results.md); use a token of a user given access to $ZONE only, or pass --allow-broad-token"
  fi
fi
log ""

zone zone-before.json
BEFORE="$(others zone-before.json)"
[ "$(challenge_values zone-before.json)" = 0 ] || die "$REL already holds values; refusing to start"
log "# Hostinger DNS-01 against Let's Encrypt staging ($(date -u +%FT%TZ))"
log ""
log "zone $ZONE: $(python3 -I -c 'import json,sys; print(len(json.load(open(sys.argv[1]))))' zone-before.json) record sets before; challenge name $REL empty"

check_zone() { # <step>: cleanup may finish just after the state changes
  local n i
  for i in $(seq 12); do
    zone "zone-$1.json"
    [ "$(others "zone-$1.json")" = "$BEFORE" ] || die "$1: other records of the zone changed (zone-before.json vs zone-$1.json)"
    n="$(challenge_values "zone-$1.json")"
    [ "$n" = 0 ] && break
    sleep 5
  done
  [ "$n" = 0 ] || die "$1: $n challenge values left at $REL"
  log "  - zone after $1: other record sets identical to before; $REL empty"
}

head -c 48 /dev/urandom | base64 | tr -d '\n/+=' > admin.token
printf 'Authorization: Bearer %s\n' "$(cat admin.token)" > admin.hdr
cp "$TOKEN" provider.token && chmod 600 provider.token
cat > gateway.json <<JSON
{"version": 1,
 "listeners": [{"name": "websecure", "address": "127.0.0.1:19443", "protocol": "https"}],
 "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": "127.0.0.1:9"}]}],
 "routes": [{"id": "r", "tenant": "t", "listeners": ["websecure"], "hosts": ["$NAME", "*.$NAME"],
             "action": {"type": "forward", "upstream": "u"}}],
 "acme": {"directory_url": "https://acme-staging-v02.api.letsencrypt.org/directory",
          "agree_to_terms": true, "storage_dir": "$WORK/acme",
          "dns_provider": {"provider": "hostinger", "api_token_file": "$WORK/provider.token",
                           "zone": "$ZONE", "propagation_seconds": 600,
                           "propagation_check": {}},
          "certificates": [{"name": "hs", "hosts": ["*.$NAME", "$NAME"], "challenge": "dns-01"}]}}
JSON

start() {
  "$BIN" --config gateway.json --state-dir "$WORK/state" --admin 127.0.0.1:19911 \
    --admin-token-file admin.token >> gateway.log 2>&1 &
  gw=$!
}
stop() { kill "$gw"; wait "$gw" 2>/dev/null || true; gw=""; }
admin() { curl -sS --max-time 10 -H @admin.hdr "$@"; }
state() { admin http://127.0.0.1:19911/status | python3 -I -c 'import json,sys; a=[x for x in json.load(sys.stdin).get("acme",[]) if x["name"]=="hs"]; print(a[0]["state"] if a else "none")'; }
wait_state() { # <state> <seconds>
  local i
  for i in $(seq "$2"); do [ "$(state 2>/dev/null)" = "$1" ] && return 0; sleep 1; done
  die "state $1 not reached in $2 s (last: $(state 2>/dev/null)); see gateway.log"
}
served() { # <sni>: serial|issuer|SANs of the served leaf
  openssl s_client -connect 127.0.0.1:19443 -servername "$1" </dev/null 2>/dev/null \
    | openssl x509 -noout -serial -issuer -ext subjectAltName 2>/dev/null \
    | tr '\n' ' ' | sed 's/  */ /g'
}
serial() { served "$1" | sed -n 's/.*serial=\([0-9A-F]*\).*/\1/p'; }
wait_serial_change() { # <old> <seconds>
  local i s
  for i in $(seq "$2"); do s="$(serial "x.$NAME")"; [ -n "$s" ] && [ "$s" != "$1" ] && { echo "$s"; return 0; }; sleep 1; done
  die "no new certificate within $2 s"
}

# 1. Issue.
start
t0=$(date +%s)
wait_state valid 900
log "- issue: valid in $(( $(date +%s) - t0 )) s"
log "  - x.$NAME: $(served "x.$NAME")"
log "  - $NAME: $(served "$NAME")"
S1="$(serial "x.$NAME")"
[ -n "$S1" ] && [ "$(serial "$NAME")" = "$S1" ] || die "the wildcard and the apex do not share one certificate"
served "x.$NAME" | grep -q STAGING || die "not a staging certificate"
check_zone issued

# 2. Restart: no new order.
stop; start; sleep 5
[ "$(serial "x.$NAME")" = "$S1" ] || die "restart: another certificate"
log "- restart: same serial $S1 served, no new order"
check_zone restarted

# 3. Renew now.
admin -X POST "http://127.0.0.1:19911/acme/renew/hs" >/dev/null
S2="$(wait_serial_change "$S1" 900)"
wait_state valid 60
log "- renew now: new serial $S2"
check_zone renewed

# 4. A renewal with a refused token: failing, certificate kept.
printf 'invalid-token-for-the-failure-step\n' > provider.token
admin -X POST "http://127.0.0.1:19911/acme/renew/hs" >/dev/null
wait_state failing 300
ERR="$(admin http://127.0.0.1:19911/status | python3 -I -c 'import json,sys; print([x for x in json.load(sys.stdin)["acme"] if x["name"]=="hs"][0].get("last_error",""))')"
[ "$(serial "x.$NAME")" = "$S2" ] || die "failure: the served certificate changed"
grep -q "invalid-token" gateway.log results.md 2>/dev/null && die "the token was logged"
log "- refused token: state failing (${ERR:0:160}); serial $S2 still served"
check_zone failed

# 5. Mended: renew now.
cp "$TOKEN" provider.token && chmod 600 provider.token
admin -X POST "http://127.0.0.1:19911/acme/renew/hs" >/dev/null
S3="$(wait_serial_change "$S2" 900)"
wait_state valid 60
log "- mended, renew now: new serial $S3"
check_zone recovered

stop
log "- storage: $(cd acme && find . -type f | sort | tr '\n' ' ')"
log "- token in gateway.log: $(grep -c -F -f "$TOKEN" gateway.log || true) lines"
rm -f provider.token
log ""
log "all steps passed"
