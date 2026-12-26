#!/usr/bin/env bash
# An upgrade from a build WITH the AI gateway to a build WITHOUT it, on a
# real systemd: the stored configuration holds the AI parts (the `ai_gateway`
# section and a route with the `ai` action) and ordinary sites. After the
# upgrade (which needs --accept-left-out; without it the installer rolls it
# back) the sites keep serving, the AI route answers 503, the AI parts are
# left out loudly (error lines in the journal, `left_out` in the gateway's
# /status and /modules), the stored files are not changed, a new write of
# such a document and every ordinary edit are refused naming
# `config remove-unavailable`, which lists the parts and removes them (the
# AI route stays and answers 503, so its requests reach no other route) so
# edits work again. Back on the first build, `config rollback` to the old
# version brings the AI route back. An upgrade whose new
# gateway starts without the stored configuration is rolled back by the
# installer, and the first build serves again.
#
# BIN_A: directory with the binaries of a build WITH the AI gateway
#        (scripts/build-release-binaries.sh --unsigned-dev --features docker,ai-gateway)
# BIN_B: directory with the binaries of the default build (--unsigned-dev)
# Both hold ployrix-gateway, ployrix-gateway-admin and
# ployrix-gateway-installer, under their plain names or their release names
# (-linux-<arch>). The builds carry no release key: the folders are
# installed with --allow-unsigned, and their manifest is unsigned.
#
# Terminal mode (no panel account, the CLI talks to the panel over root's
# socket), unattended. The ordinary sites go to a small backend (a Perl
# script, the image has no other server) started in the container.
# Needs Docker with a systemd image (default ployrix-test/ubuntu-systemd:24.04,
# /sbin/init as its command). Only the container this script starts
# (labelled with its run id) is touched and removed.
set -euo pipefail

BIN_A="${BIN_A:?set BIN_A to the directory with the binaries built with the AI gateway}"
BIN_B="${BIN_B:?set BIN_B to the directory with the binaries of the default build}"
IMAGE="${IMAGE:-ployrix-test/ubuntu-systemd:24.04}"
RUN="upgrade-missing-module-e2e-$$-$RANDOM"
C=""
PASS=0
tmp=""
cleanup() {
  [[ -n "$C" ]] && docker rm -f "$C" >/dev/null 2>&1 || true
  rm -rf ${tmp:+"$tmp"}
}
trap cleanup EXIT

ok() { PASS=$((PASS + 1)); echo "ok   $*"; }
note() { echo "note $*"; }
fail() { echo "FAIL $*" >&2; [[ -n "$C" ]] && docker exec "$C" journalctl -n 40 --no-pager -u ployrix-gateway -u ployrix-gateway-admin >&2 || true; exit 1; }
in_c() { docker exec "$C" "$@"; }
sha_of() { shasum -a 256 "$1" | cut -d' ' -f1; }

tmp=$(mktemp -d)
C=$(docker run -d --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  --tmpfs /run --tmpfs /run/lock --label "dev.ployrix.test=$RUN" "$IMAGE")
state=""
for _ in $(seq 1 60); do
  state=$(in_c systemctl is-system-running 2>/dev/null || true)
  [[ "$state" == running || "$state" == degraded ]] && break
  sleep 1
done
echo "container $C ($state)"
ARCH=$(in_c uname -m)

# -- the two release folders (unsigned manifest naming the version) --
mk_bundle() { # $1 source directory, $2 name in the container
  local src="$1" d="$tmp/$2" part f assets="" sep=""
  mkdir -p "$d"
  for part in gateway gateway-admin gateway-installer; do
    f="$src/ployrix-$part"; [[ -f "$f" ]] || f="$src/ployrix-$part-linux-$ARCH"
    [[ -f "$f" ]] || fail "no ployrix-$part in $src"
    cp "$f" "$d/ployrix-$part"; chmod 0755 "$d/ployrix-$part"
    assets="$assets$sep\"$part-linux-$ARCH\": {\"url\": \"https://releases.e2e.test/gateway/ployrix-$part-linux-$ARCH\", \"sha256\": \"$(sha_of "$d/ployrix-$part")\"}"
    sep=", "
  done
  printf '{"product": "ployrix-gateway", "version": "%s", "assets": {%s}}\n' "$VERSION" "$assets" > "$d/manifest.json"
  docker cp "$d" "$C:/opt/$2" >/dev/null && in_c chmod -R a+rX "/opt/$2"
}
in_c mkdir -p /opt/probe
probe="$BIN_A/ployrix-gateway-installer"; [[ -f "$probe" ]] || probe="$BIN_A/ployrix-gateway-installer-linux-$ARCH"
docker cp "$probe" "$C:/opt/probe/ployrix-gateway-installer" >/dev/null
VERSION=$(in_c /opt/probe/ployrix-gateway-installer --version | cut -d' ' -f2)
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+ ]] || fail "the installer's version: $VERSION"
[[ "$(in_c /opt/probe/ployrix-gateway-installer release-key)" == none ]] || fail "these binaries carry a release key; build them with --unsigned-dev"
mk_bundle "$BIN_A" bundle-a
mk_bundle "$BIN_B" bundle-b
GW_A=$(in_c sha256sum /opt/bundle-a/ployrix-gateway | cut -d' ' -f1)
GW_B=$(in_c sha256sum /opt/bundle-b/ployrix-gateway | cut -d' ' -f1)
[[ "$GW_A" != "$GW_B" ]] || fail "the two gateway programs are identical"

# -- helpers inside the container --
put() { docker exec -i "$C" bash -c "cat > $1"; }
# http.sh PORT PATH [HOST] [METHOD] [BODY] [HEADER]: one request, whole answer.
put /root/http.sh <<'EOF'
exec 3<>/dev/tcp/127.0.0.1/$1
m="${4:-GET}"; body="${5:-}"; h=""; [ -n "${6:-}" ] && h="$6"$'\r\n'
printf '%s %s HTTP/1.0\r\nHost: %s\r\n%sContent-Length: %s\r\n\r\n%s' "$m" "$2" "${3:-127.0.0.1}" "$h" "${#body}" "$body" >&3
cat <&3
EOF
# sock.pl PATH: GET on the gateway's admin socket with its token.
put /root/sock.pl <<'EOF'
use IO::Socket::UNIX;
open(my $t, "<", "/etc/ployrix-gateway/admin-token") or die; my $tok = <$t>; chomp $tok;
my $s = IO::Socket::UNIX->new(Peer => "/run/ployrix-gateway/admin.sock") or die "sock: $!";
print $s "GET $ARGV[0] HTTP/1.0\r\nHost: localhost\r\nAuthorization: Bearer $tok\r\n\r\n";
local $/; my $r = <$s>; $r =~ s/^.*?\r\n\r\n//s; print $r, "\n";
EOF
put /root/backend.pl <<'EOF'
use IO::Socket::INET;
my $s = IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => 9000, Listen => 20, ReuseAddr => 1) or die "listen: $!";
while (my $c = $s->accept) {
  my $r = <$c>; my $b = "backend ok\n";
  print $c "HTTP/1.0 200 OK\r\nContent-Length: " . length($b) . "\r\nConnection: close\r\n\r\n$b";
  close $c;
}
EOF
# A second backend for the broader route on the AI route's host: it logs
# every request it gets, so a request for the AI path that falls through
# to it shows in its log as well as in the answer's body.
put /root/catchall.pl <<'EOF'
use IO::Socket::INET;
my $s = IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => 9001, Listen => 20, ReuseAddr => 1) or die "listen: $!";
while (my $c = $s->accept) {
  my $r = <$c>; my $b = "catchall backend\n";
  open(my $l, ">>", "/root/catchall.log"); print $l $r; close $l;
  print $c "HTTP/1.0 200 OK\r\nContent-Length: " . length($b) . "\r\nConnection: close\r\n\r\n$b";
  close $c;
}
EOF
KEY="pgk_0123456789abcdef_$(printf '0%.0s' $(seq 64))"
KEY_HASH=$(printf '%s' "$KEY" | shasum -a 256 | cut -d' ' -f1)
# status line of a request: site HOST, or the AI route with the key.
code() { in_c bash /root/http.sh 80 / "$1" | head -1 | cut -d' ' -f2; }
AI_PATH=/v1/chat/completions
# the AI path without a key: status line, then the body
ai_nokey_code() { in_c bash /root/http.sh 80 "$AI_PATH" llm.e2e.test | head -1 | cut -d' ' -f2; }
ai_nokey_body() { in_c bash /root/http.sh 80 "$AI_PATH" llm.e2e.test | tail -1; }
# requests for the AI path the catch-all backend received
catchall_ai_hits() { in_c bash -c "grep -c ' $AI_PATH ' /root/catchall.log 2>/dev/null || true"; }
ai_code() { in_c bash /root/http.sh 80 /v1/chat/completions llm.e2e.test POST '{"model":"chat","messages":[{"role":"user","content":"hi"}]}' "Authorization: Bearer $KEY" | head -1 | cut -d' ' -f2; }
ai_body() { in_c bash /root/http.sh 80 /v1/chat/completions llm.e2e.test POST '{"model":"chat","messages":[{"role":"user","content":"hi"}]}' "Authorization: Bearer $KEY" | tail -1; }
sites_up() { # $@ site letters
  local s c
  for s in "$@"; do
    c=""; for _ in $(seq 1 20); do c=$(code "$s.e2e.test" 2>/dev/null || true); [[ "$c" == 200 ]] && break; sleep 1; done
    [[ "$c" == 200 ]] || fail "$s.e2e.test answers $c, not 200"
  done
}
gw_json() { in_c perl /root/sock.pl "$1"; }
admin() { in_c /usr/local/bin/ployrix-gateway-admin "$@"; }
lkg_sum() { in_c sha256sum /var/lib/ployrix-gateway/last-known-good.json | cut -d' ' -f1; }
active() { for u in ployrix-gateway ployrix-gateway-admin; do [[ "$(in_c systemctl is-active "$u")" == active ]] || fail "$u is not active"; done; }

# -- documents (made here, applied through the CLI) --
common='"version":1,
 "listeners":[{"name":"web","address":"0.0.0.0:80","protocol":"http"}],
 "upstreams":[{"id":"backend","tenant":"me","targets":[{"address":"127.0.0.1:9000"}]},
  {"id":"catchall","tenant":"me","targets":[{"address":"127.0.0.1:9001"}]}]'
site() { printf '{"id":"site-%s","tenant":"me","listeners":["web"],"hosts":["%s.e2e.test"],"action":{"type":"forward","upstream":"backend"}}' "$1" "$1"; }
cat > "$tmp/with-ai.json" <<EOF
{$common,
 "api_gateway":{"consumers":[{"id":"team-a","name":"Team A","api_keys":[{"id":"0123456789abcdef","hash":"sha256:$KEY_HASH"}]}]},
 "ai_gateway":{"providers":[{"id":"local","kind":"ollama","base_url":"http://127.0.0.1:11434","allow_private_addresses":true,"ca_bundle":"/etc/ployrix-gateway/e2e-ca.pem"}],
   "models":[{"name":"chat","capabilities":["chat","streaming"],"targets":[{"provider":"local","model":"llama3.1:8b"}]}]},
 "routes":[$(site a),$(site b),
  {"id":"llm","tenant":"me","listeners":["web"],"hosts":["llm.e2e.test"],"path_prefix":"/v1","middlewares":{"api_key":{}},"action":{"type":"ai"}},
  {"id":"llm-rest","tenant":"me","listeners":["web"],"hosts":["llm.e2e.test"],"path_prefix":"/","action":{"type":"forward","upstream":"catchall"}}]}
EOF
cat > "$tmp/without-ai.json" <<EOF
{$common,
 "routes":[$(site a),$(site b),$(site c)]}
EOF
site c > "$tmp/site-c.json"
# The default build has no system CA store in this image: the provider names a bundle.
ca="$BIN_A/ca-certificates-arm64.crt"; [[ -f "$ca" ]] || ca="$BIN_A/ca-certificates-${ARCH/aarch64/arm64}.crt"
[[ -f "$ca" ]] || fail "no ca-certificates file in $BIN_A (the build script writes one)"

# -- 1. install the build with the AI gateway (terminal mode) --
printf '{"mode":"terminal","hostname":"e2e-gw"}' | put /root/answers.json
out=$(in_c /opt/bundle-a/ployrix-gateway-installer install --bundle /opt/bundle-a --answers /root/answers.json --allow-unsigned 2>&1) || fail "install: $out"
grep -q "^Installed" <<<"$out" || fail "install output: $out"
active
[[ "$(in_c sha256sum /usr/local/bin/ployrix-gateway | cut -d' ' -f1)" == "$GW_A" ]] || fail "the installed gateway is not set A"
ok "set A (AI gateway) installed unattended in terminal mode; both services active"

# -- 2. the configuration with ordinary sites and the AI gateway --
docker cp "$ca" "$C:/etc/ployrix-gateway/e2e-ca.pem" >/dev/null; in_c chmod 644 /etc/ployrix-gateway/e2e-ca.pem
docker cp "$tmp/with-ai.json" "$C:/root/with-ai.json" >/dev/null
docker cp "$tmp/without-ai.json" "$C:/root/without-ai.json" >/dev/null
docker cp "$tmp/site-c.json" "$C:/root/site-c.json" >/dev/null
in_c systemd-run --quiet --unit=e2e-backend perl /root/backend.pl
in_c systemd-run --quiet --unit=e2e-catchall perl /root/catchall.pl
out=$(admin config apply /root/with-ai.json --note "with the AI gateway" 2>&1) || fail "apply: $out"
V_AI=$(sed -n 's/.*as version \([0-9][0-9]*\).*/\1/p' <<<"$out")
[[ -n "$V_AI" ]] || fail "no version in: $out"
sites_up a b
[[ "$(ai_nokey_code)" == 401 ]] || fail "the AI route without a key: $(ai_nokey_code)"
[[ "$(code llm.e2e.test)" == 200 ]] && grep -q "catchall backend" <<<"$(in_c bash /root/http.sh 80 / llm.e2e.test)" || fail "the broader route on llm.e2e.test does not reach the catch-all backend"
[[ "$(catchall_ai_hits)" == 0 ]] || fail "the catch-all backend got requests for $AI_PATH while the AI route serves"
[[ "$(ai_code)" == 502 ]] && grep -q provider_unreachable <<<"$(ai_body)" || fail "the AI route with a key: $(ai_code) $(ai_body)"
ok "a.e2e.test and b.e2e.test answer 200; llm.e2e.test$AI_PATH is routed (401 without a key, 502 provider_unreachable with one), llm.e2e.test/ reaches the catch-all backend -> version $V_AI"

# -- 3. upgrade to the default build --
sum_lkg_before=$(lkg_sum)
sum_ver_before=$(in_c bash -c "/usr/local/bin/ployrix-gateway-admin config show $V_AI | sha256sum | cut -d' ' -f1")
sum_exp_before=$(in_c bash -c "/usr/local/bin/ployrix-gateway-admin config export | sha256sum | cut -d' ' -f1")
in_c bash -c "grep -q ai_gateway /var/lib/ployrix-gateway/last-known-good.json" || fail "the stored last known good has no ai_gateway before the upgrade"

# Without consent the upgrade is rolled back: the new build would stop
# serving the AI parts.
set +e; out=$(in_c /opt/bundle-b/ployrix-gateway-installer upgrade --bundle /opt/bundle-b --allow-unsigned 2>&1); rc=$?; set -e
[[ "$rc" != 0 ]] || fail "the upgrade that stops serving the AI parts was kept without --accept-left-out: $out"
grep -q "would stop being served" <<<"$out" && grep -q "route 'llm'" <<<"$out" || fail "the refusal does not list the parts: $out"
grep -q "ployrix-gateway config remove-unavailable" <<<"$out" && grep -q -- "--accept-left-out" <<<"$out" || fail "the refusal does not name both ways forward: $out"
grep -q "previous binaries were restored" <<<"$out" || fail "the refusal does not say the upgrade was rolled back: $out"
[[ "$(in_c sha256sum /usr/local/bin/ployrix-gateway | cut -d' ' -f1)" == "$GW_A" ]] || fail "set A's gateway program was not restored"
active
sites_up a b
[[ "$(ai_code)" == 502 ]] || fail "after the refused upgrade the AI route answers $(ai_code)"
ok "upgrade to set B without --accept-left-out is rolled back (exit $rc), lists route 'llm' and names remove-unavailable and --accept-left-out; set A serves on"

since=$(in_c date +%s)
out=$(in_c /opt/bundle-b/ployrix-gateway-installer upgrade --bundle /opt/bundle-b --allow-unsigned --accept-left-out 2>&1) || fail "upgrade to the default build with --accept-left-out: $out"
grep -q "^Upgraded" <<<"$out" || fail "upgrade output: $out"
grep -q "accept-left-out" <<<"$out" || fail "the accepted upgrade does not say what is not served: $out"
[[ "$(in_c sha256sum /usr/local/bin/ployrix-gateway | cut -d' ' -f1)" == "$GW_B" ]] || fail "the gateway is not set B after the upgrade"
active
ok "upgrade to set B with --accept-left-out succeeded: $(tail -1 <<<"$out"); services active"
sites_up a b
ok "a.e2e.test and b.e2e.test still answer 200"
st=$(ai_nokey_code); [[ "$st" == 503 ]] || fail "the AI route without a key answers $st, expected 503"
grep -q "this route needs a module that is not in this build" <<<"$(ai_nokey_body)" || fail "the AI route's answer without a key: $(ai_nokey_body)"
st=$(ai_code); [[ "$st" == 503 ]] || fail "the AI route with a key answers $st, expected 503"
grep -q "this route needs a module that is not in this build" <<<"$(ai_body)" || fail "the AI route's answer with a key: $(ai_body)"
for b in "$(ai_body)" "$(ai_nokey_body)"; do
  grep -q -e "catchall backend" -e "backend ok" <<<"$b" && fail "the AI path got a backend's content: $b"
done
[[ "$(catchall_ai_hits)" == 0 ]] || fail "requests for $AI_PATH fell through to the broader route on llm.e2e.test: $(in_c cat /root/catchall.log)"
grep -q "catchall backend" <<<"$(in_c bash /root/http.sh 80 / llm.e2e.test)" || fail "the broader route on llm.e2e.test is not served after the upgrade"
ok "the AI route is still there and refuses: 503 \"this route needs a module that is not in this build\" with and without a key; the broader route on the same host serves / but got 0 requests for $AI_PATH"
j=$(in_c journalctl -u ployrix-gateway --since "@$((since - 1))" --no-pager -o cat)
grep '"level":"ERROR"' <<<"$j" | grep '"path":"ai_gateway"' >/dev/null || fail "no error line for the ai_gateway section: $j"
grep '"level":"ERROR"' <<<"$j" | grep "route 'llm'" >/dev/null || fail "no error line for the route: $j"
grep '"level":"ERROR"' <<<"$j" | grep "holds parts this build leaves out" >/dev/null || fail "no summary error line: $j"
ok "the journal has error-level lines for the ai_gateway section, for route 'llm' and a summary that says what is and is not served"
s=$(gw_json /status); m=$(gw_json /modules)
grep -q '"left_out":\[{"path":"ai_gateway"' <<<"$s" && grep -q "route 'llm'" <<<"$s" && grep -q '"left_out_total":2' <<<"$s" || fail "/status: $s"
grep -q '"id":"ai_gateway".*"state":"not_compiled".*"status":"degraded"' <<<"$m" || fail "/modules does not show ai_gateway as degraded and not compiled"
grep -q '"left_out":\[{"path":"ai_gateway"' <<<"$m" || fail "/modules has no left_out"
ok "GET /status and GET /modules show left_out (2 parts); the module is not_compiled and degraded"
[[ "$(lkg_sum)" == "$sum_lkg_before" ]] || fail "the stored last known good changed"
[[ "$(in_c bash -c "/usr/local/bin/ployrix-gateway-admin config show $V_AI | sha256sum | cut -d' ' -f1")" == "$sum_ver_before" ]] || fail "the panel's version $V_AI changed"
[[ "$(in_c bash -c "/usr/local/bin/ployrix-gateway-admin config export | sha256sum | cut -d' ' -f1")" == "$sum_exp_before" ]] || fail "the panel's current document changed"
in_c bash -c "/usr/local/bin/ployrix-gateway-admin config export | grep -q '\"ai\"'" || fail "the panel's current document lost the AI route"
ok "stored files unchanged: last known good ${sum_lkg_before:0:12}, panel version $V_AI ${sum_ver_before:0:12}; both still hold the AI parts"

out=$(admin config apply /root/with-ai.json --note "again" 2>&1) && fail "the same document was written again: $out"
grep -q "not included in this build" <<<"$out" || fail "refusal text: $out"
ok "writing the same document again is refused: $(grep -m1 -o 'the AI gateway is not included in this build[^.]*' <<<"$out")"

# An ordinary change (a third site) is refused while the current document
# holds the AI parts, and the refusal names the one step out.
out=$(admin route put site-c /root/site-c.json 2>&1) && fail "route put was accepted while the AI parts are in the document: $out"
grep -q "not included in this build" <<<"$out" && grep -q "config remove-unavailable" <<<"$out" || fail "route put refused without naming the way out: $out"
[[ "$(code c.e2e.test)" == 404 ]] || fail "c.e2e.test exists although the change was refused"
[[ "$(lkg_sum)" == "$sum_lkg_before" ]] || fail "a refused change touched the stored document"
ok "an ordinary edit is refused and names \`config remove-unavailable\`; nothing is stored"

# The way out: list, then remove exactly the parts this build lacks.
out=$(admin config remove-unavailable --dry-run 2>&1) || fail "remove-unavailable --dry-run: $out"
grep -q "ai_gateway" <<<"$out" && grep -q "routes\[2\].action" <<<"$out" && grep -q "dry run: nothing removed" <<<"$out" || fail "dry run output: $out"
grep -q "route 'llm' will answer 503; delete it yourself if you want its requests to go to another route" <<<"$out" || fail "the dry run does not say that route 'llm' stays and answers 503: $out"
[[ "$(lkg_sum)" == "$sum_lkg_before" ]] || fail "the dry run changed the stored document"
ok "remove-unavailable --dry-run lists ai_gateway and routes[2].action, says route 'llm' will answer 503, and changes nothing"
out=$(admin config remove-unavailable --yes 2>&1) || fail "remove-unavailable --yes: $out"
grep -q "removed 2 part(s)" <<<"$out" && grep -q "route 'llm' answers 503" <<<"$out" || fail "remove-unavailable output: $out"
gw_json /status | grep '"left_out"' >/dev/null && fail "left_out still reported after removing the parts"
in_c bash -c "! grep -q ai_gateway /var/lib/ployrix-gateway/last-known-good.json" || fail "the stored document still has ai_gateway"
# The AI route stays in its place and answers 503: its path does not go
# to the broader route of its host.
[[ "$(ai_nokey_code)" == 503 ]] || fail "after the removal $AI_PATH answers $(ai_nokey_code) $(ai_nokey_body), expected 503 from route 'llm'"
[[ "$(ai_code)" == 503 ]] || fail "after the removal $AI_PATH with a key answers $(ai_code), expected 503"
grep -q "catchall backend" <<<"$(ai_nokey_body)" && fail "after the removal $AI_PATH reached the broader route"
[[ "$(catchall_ai_hits)" == 0 ]] || fail "after the removal requests for $AI_PATH fell through to the broader route: $(in_c cat /root/catchall.log)"
in_c bash -c "/usr/local/bin/ployrix-gateway-admin config show $V_AI | grep -q ai_gateway" || fail "version $V_AI lost the AI parts in the history"
ok "remove-unavailable --yes: $(tail -1 <<<"$out"); left_out is gone, version $V_AI keeps the AI parts in the history"
out=$(admin route put site-c /root/site-c.json 2>&1) || fail "route put after the removal: $out"
sites_up a b c
ok "ordinary edits work again: site-c added, a, b and c answer 200"

# -- 4. back to the build with the AI gateway --
out=$(in_c /opt/bundle-a/ployrix-gateway-installer upgrade --bundle /opt/bundle-a --allow-unsigned 2>&1) || fail "upgrade back: $out"
[[ "$(in_c sha256sum /usr/local/bin/ployrix-gateway | cut -d' ' -f1)" == "$GW_A" ]] || fail "the gateway is not set A after the way back"
active
sites_up a b c
# The running version still has route 'llm' answering 503.
[[ "$(ai_code)" == 503 ]] || fail "AI path after the way back, before the rollback: $(ai_code) $(ai_body), expected 503"
[[ "$(catchall_ai_hits)" == 0 ]] || fail "after the way back requests for $AI_PATH fell through to the broader route: $(in_c cat /root/catchall.log)"
out=$(admin config rollback "$V_AI" --yes 2>&1) || fail "rollback to version $V_AI: $out"
[[ "$(ai_code)" == 502 ]] || fail "after rolling back to version $V_AI the AI route answers $(ai_code)"
sites_up a b
ok "back on set A, \`config rollback $V_AI\` brings the AI route back without re-entering anything ($(tr '\n' ' ' <<<"$out"))"

# -- 5. an upgrade whose new gateway starts without the stored configuration --
# No document is known that set A loads and set B cannot (B leaves the AI parts
# out and loads the rest). So the failure is made: a root-only drop-in hides the
# stored file from the gateway only while it is set B's program, and gives it
# back when set A starts. B then starts with no configuration (503, nothing
# listening), as if it could not load the stored document.
put /root/gw-hide.sh <<EOF
#!/bin/bash
L=/var/lib/ployrix-gateway/last-known-good.json
if [ "\$(sha256sum /usr/local/bin/ployrix-gateway | cut -d' ' -f1)" = "$GW_B" ]; then
  [ -e "\$L" ] && mv "\$L" "\$L.held"
else
  [ -e "\$L.held" ] && mv "\$L.held" "\$L"
fi
exit 0
EOF
in_c chmod 0700 /root/gw-hide.sh
in_c mkdir -p /etc/systemd/system/ployrix-gateway.service.d
printf '[Service]\nExecStartPre=+/root/gw-hide.sh\n' | put /etc/systemd/system/ployrix-gateway.service.d/zz-e2e-hide.conf
in_c systemctl daemon-reload
sites_up a b; [[ "$(ai_code)" == 502 ]] || fail "before the failing upgrade the AI route answers $(ai_code)"
in_c test -f /var/lib/ployrix-gateway/last-known-good.json || fail "no stored configuration before the failing upgrade"
# This run restarts the gateway many times within seconds; systemd's start
# limit (5 starts in 10 s by default) would refuse the next start for that
# reason alone, not because of the stored configuration. Clear the counter.
in_c systemctl reset-failed ployrix-gateway.service ployrix-gateway-admin.service
set +e; out=$(in_c /opt/bundle-b/ployrix-gateway-installer upgrade --bundle /opt/bundle-b --allow-unsigned 2>&1); rc=$?; set -e
echo "$out" | sed 's/^/     | /'
[[ "$rc" != 0 ]] || fail "the installer reported success for a gateway that started without its configuration"
grep -q "started without a configuration" <<<"$out" && grep -q "previous binaries were restored" <<<"$out" || fail "the failure does not say why: $out"
ok "the installer reports failure (exit $rc): the new gateway started without a configuration; the previous binaries were restored"
[[ "$(in_c sha256sum /usr/local/bin/ployrix-gateway | cut -d' ' -f1)" == "$GW_A" ]] || fail "set A's gateway program was not restored"
active
sites_up a b
[[ "$(ai_code)" == 502 ]] || fail "after the rollback the AI route answers $(ai_code)"
in_c test -f /var/lib/ployrix-gateway/last-known-good.json || fail "the stored configuration is missing after the rollback"
ok "after the rollback set A serves again: a and b answer 200 and the AI route is routed (502 provider_unreachable)"
in_c rm -rf /etc/systemd/system/ployrix-gateway.service.d /root/gw-hide.sh
in_c systemctl daemon-reload

echo "all $PASS checks passed ($RUN)"
