#!/usr/bin/env bash
# DNS-01 records through signed updates (acme.dns_provider rfc2136) against
# a real PowerDNS: two values at one name, removal by value, a zone below
# another, and what is said about a closed zone, a CNAME and wrong keys.
#
# Usage: scripts/rfc2136-e2e.sh   (needs Docker, dig and openssl)
set -Eeuo pipefail
cd "$(dirname "$0")/.."

image=powerdns/pdns-auth-50@sha256:cdfeac364469d41adc908e20c605a544e97ed9bf1401735705671fc9456a29c7
name="ployrix-test-rfc2136-$$"
keys=$(mktemp -d)
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  rm -r "$keys"
}
trap cleanup EXIT

docker image inspect "$image" >/dev/null 2>&1 || { echo "missing image: $image" >&2; exit 1; }
# Its caches would hide a change for a while.
docker run -d --pull=never --name "$name" --label "ployrix.test.run=$name" \
  -p 127.0.0.1::53/tcp -p 127.0.0.1::53/udp "$image" \
  --dnsupdate=yes --zone-cache-refresh-interval=0 --cache-ttl=0 \
  --query-cache-ttl=0 --negquery-cache-ttl=0 >/dev/null
tool() { docker exec "$name" pdnsutil "$@" >/dev/null 2>&1; }
for _ in $(seq 1 30); do tool list-all-zones && break; sleep 0.5; done

secret=$(openssl rand -base64 32)
tool import-tsig-key acme-key hmac-sha256 "$secret"
for zone in example.com sub.example.com closed.org; do
  tool create-zone "$zone" "ns1.$zone"
done
for zone in example.com sub.example.com; do
  tool set-meta "$zone" TSIG-ALLOW-DNSUPDATE acme-key
  tool set-meta "$zone" ALLOW-DNSUPDATE-FROM 0.0.0.0/0
done
tool add-record example.com _acme-challenge.alias.example.com CNAME 60 x.example.com

printf 'hmac-sha256:acme-key:%s\n' "$secret" > "$keys/key"
printf 'hmac-sha256:acme-key:%s\n' "$(openssl rand -base64 32)" > "$keys/wrong"
printf 'hmac-sha256:other-key:%s\n' "$secret" > "$keys/unknown"

RFC2136_SERVER=$(docker port "$name" 53/tcp | head -1) \
RFC2136_UDP=$(docker port "$name" 53/udp | head -1) \
RFC2136_KEYS=$keys \
  cargo test -p ployrix-gateway --all-features --lib --locked -- \
  --ignored --exact --nocapture dns_provider::rfc2136::tests::a_real_name_server_takes_the_updates
