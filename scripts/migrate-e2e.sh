#!/usr/bin/env bash
# End-to-end check of the migration assistant (docs/admin/MANAGE.md, "Import
# from another proxy") against the real proxies it imports from. For each of
# NGINX, Traefik and Caddy, with the fixtures in tests/fixtures/migrate/:
#
#   1. the real proxy (Docker) serves the fixture in front of three whoami
#      backends (two of them load-balanced); a fixed request set is recorded:
#      status, Location, auth challenge, Content-Encoding, chosen headers,
#      which backend answered, the path and headers the backend saw
#   2. the same text goes through the panel's import (POST
#      /api/v1/migrate/plan): the plan's hosts, upstreams, redirects,
#      middlewares and authentication are checked, and every unsupported
#      directive of the fixture must be in the report
#   3. the import is activated with the CLI (`migrate <source> <file>`) on a
#      debug ployrix-gateway managed by a debug ployrix-gateway-admin; HTTPS
#      certificates come from Pebble (ACME test server, every order valid)
#   4. the request set is sent through the gateway (same backends) and
#      compared with the proxy's answers: every difference must be one listed
#      below with its reason, or the run fails
#   5. `config rollback` to the version before the import: the gateway must
#      answer exactly as before the import
#
# Security checks on the gateway's answers (each run): a restriction that is
# not converted never becomes an open route (403/401, never a backend's 200
# where the proxy refused); routes of HTTPS-only sites answer plain HTTP with
# a redirect to HTTPS only; no redirect points to a host the import did not
# name, whatever Host or path the client sends.
#
# Usage: scripts/migrate-e2e.sh [--no-build] [--only nginx|traefik|caddy]
# Needs: docker, openssl, python3, cargo (unless --no-build). Local images
# only (nothing is pulled): nginx:stable-alpine, traefik:v3.5, caddy:2-alpine,
# traefik/whoami:v1.11.0, ghcr.io/letsencrypt/pebble:latest. Binaries:
# $CARGO_TARGET_DIR (or target)/debug. Every container carries the run's label
# and is removed on exit; test passwords are generated per run, kept in the
# run's folder (mode 0600) and never printed.
set -Eeuo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fixtures="$here/tests/fixtures/migrate"
NGINX_IMAGE=nginx:stable-alpine TRAEFIK_IMAGE=traefik:v3.5 CADDY_IMAGE=caddy:2-alpine
WHOAMI_IMAGE=traefik/whoami:v1.11.0 PEBBLE_IMAGE=ghcr.io/letsencrypt/pebble:latest
build=1 only=""
while [ $# -gt 0 ]; do
  case "$1" in
    --no-build) build=0; shift ;;
    --only) only="${2:?}"; shift 2 ;;
    -h|--help) sed -n '2,38p' "$0"; exit 0 ;;
    *) printf 'usage: %s [--no-build] [--only nginx|traefik|caddy]\n' "$0" >&2; exit 2 ;;
  esac
done

die() { printf '%s: %s\n' "${0##*/}" "$*" >&2; exit 2; }
for t in docker openssl python3; do command -v "$t" >/dev/null || die "$t is required"; done
docker info --format '{{.ServerVersion}}' >/dev/null 2>&1 || die "Docker is not reachable"
for image in "$NGINX_IMAGE" "$TRAEFIK_IMAGE" "$CADDY_IMAGE" "$WHOAMI_IMAGE" "$PEBBLE_IMAGE"; do
  docker image inspect "$image" >/dev/null 2>&1 || die "image $image is not present locally (nothing is pulled)"
done
case "$only" in ""|nginx|traefik|caddy) ;; *) die "--only: nginx, traefik or caddy" ;; esac

if [ "$build" = 1 ]; then
  echo "== building the debug binaries"
  (cd "$here" && CARGO_INCREMENTAL=0 cargo build -q -p ployrix-gateway -p ployrix-gateway-admin --bins)
fi
bin="${CARGO_TARGET_DIR:-$here/target}/debug"
for b in ployrix-gateway ployrix-gateway-admin; do [ -x "$bin/$b" ] || die "missing $bin/$b (build first)"; done

run="migre2e-$(date +%s)-$$"
label="dev.ployrix.migrate-e2e=$run"
work="$(mktemp -d "${TMPDIR:-/tmp}/migrate-e2e.XXXXXX")"
pids=()
cleanup() {
  local ids
  for p in ${pids[@]+"${pids[@]}"}; do kill "$p" 2>/dev/null || true; done
  for p in ${pids[@]+"${pids[@]}"}; do wait "$p" 2>/dev/null || true; done
  ids=$(docker ps -aq --filter "label=$label" || true)
  # shellcheck disable=SC2086
  [ -n "$ids" ] && docker rm -f -v $ids >/dev/null 2>&1 || true
  docker network ls -q --filter "label=$label" | while read -r n; do docker network rm "$n" >/dev/null 2>&1 || true; done
  rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
umask 077
fails=0
drun() { docker run --pull never --label "$label" "$@"; }
py() { python3 -I "$work/mig.py" "$@"; }

# ----- the checker (requests, plan checks, comparisons) ----------------------
cat >"$work/mig.py" <<'PY'
import base64, gzip, http.client, json, os, re, socket, ssl, sys, time, zlib

WORK = os.environ["MIG_WORK"]

def fail(msg):
    print("FAIL  " + msg)
    return 1

def ok(msg):
    print("ok    " + msg)
    return 0

# ---- the request set -----------------------------------------------------
# id: (scheme, host, path, extra headers, auth, times). auth: None, "good",
# "bad". gw_only: asked of the gateway only (its own routes before the import).
# BODY among the headers: a POST with so many bytes. A list: so many lines.
BODY = "(body)"
LONG = "p" * 1500
REQUESTS = [
    ("old-http",       "http",  "old.mig.test",     "/before",            {}, None, 1),
    ("own-http",       "http",  "behind.mig.test",  "/own/x",             {}, None, 1),
    ("https-redirect", "http",  "app.mig.test",     "/x?q=1",             {}, None, 1),
    ("www-http",       "http",  "www.app.mig.test", "/y?q=1",             {}, None, 1),
    ("www-https",      "https", "www.app.mig.test", "/y?q=1",             {}, None, 1),
    ("balanced",       "https", "app.mig.test",     "/",                  {}, None, 6),
    ("compressed",     "https", "app.mig.test",     "/c",                 {"Accept-Encoding": "gzip", "X-Pad": LONG}, None, 1),
    ("strip-prefix",   "https", "app.mig.test",     "/api/users?z=1",     {}, None, 1),
    ("rewrite",        "https", "app.mig.test",     "/v1/items",          {}, None, 1),
    ("auth-none",      "https", "app.mig.test",     "/admin/",            {}, None, 1),
    ("auth-good",      "https", "app.mig.test",     "/admin/",            {}, "good", 1),
    ("auth-bad",       "https", "app.mig.test",     "/admin/",            {}, "bad", 1),
    ("auth-legacy",    "https", "app.mig.test",     "/legacy/",           {}, "good", 1),
    ("allow-denied",   "https", "app.mig.test",     "/internal/",         {}, None, 1),
    ("allow-allowed",  "https", "app.mig.test",     "/lan/",              {}, None, 1),
    ("rate-limit",     "https", "app.mig.test",     "/limited/",          {}, None, 4),
    ("small-body",     "https", "app.mig.test",     "/small/",            {BODY: "1024"}, None, 1),
    ("large-body",     "https", "app.mig.test",     "/small/",            {BODY: "1025"}, None, 1),
    ("bots-bad",       "https", "app.mig.test",     "/bots/",             {"User-Agent": "badbot/1.0"}, None, 1),
    ("bots-ok",        "https", "app.mig.test",     "/bots/",             {}, None, 1),
    ("robots",         "https", "app.mig.test",     "/robots.txt",        {}, None, 1),
    ("plain-http",     "http",  "plain.mig.test",   "/hello",             {}, None, 1),
    ("tls-only-admin", "http",  "app.mig.test",     "/admin/",            {}, None, 1),
    ("tls-only-api",   "http",  "app.mig.test",     "/api/users",         {}, None, 1),
    ("open-redir-1",   "http",  "app.mig.test",     "//evil.example/",    {}, None, 1),
    ("open-redir-2",   "https", "www.app.mig.test", "//evil.example/x",   {}, None, 1),
    ("host-spoof",     "http",  "evil.example",     "/",                  {}, None, 1),
]
GW_ONLY = {"old-http", "own-http"}
# What only one of the fixtures has. "https-alt": the proxy's port 8443,
# which is the gateway's HTTPS listener like any other.
FORWARDED, FORWARDED_PORT = "X-Forwarded-Proto", "X-Forwarded-Port"
OWN_REQUESTS = {
    "nginx": [
        ("both-http",      "http",  "both.mig.test",    "/z?q=1",             {}, None, 1),
        ("both-https",     "https", "both.mig.test",    "/z?q=1",             {}, None, 1),
        ("quic-http",      "http",  "quic.mig.test",    "/z",                 {}, None, 1),
        ("quic-https",     "https", "quic.mig.test",    "/z",                 {}, None, 1),
        ("behind-http",    "http",  "behind.mig.test",  "/z?q=1",             {FORWARDED: "http"}, None, 1),
        ("behind-https",   "http",  "behind.mig.test",  "/z",                 {FORWARDED: "https"}, None, 1),
        ("behind-none",    "http",  "behind.mig.test",  "/z",                 {}, None, 1),
        ("behind-lines",   "http",  "behind.mig.test",  "/z",                 {FORWARDED: ["https", "http"]}, None, 1),
        ("relay-plain",    "http",  "relay.mig.test",   "/z?q=1",             {}, None, 1),
        ("relay-http",     "https", "relay.mig.test",   "/z?q=1",             {FORWARDED: "http"}, None, 1),
        ("relay-https",    "https", "relay.mig.test",   "/z",                 {FORWARDED: "https"}, None, 1),
        ("relay-none",     "https", "relay.mig.test",   "/z",                 {}, None, 1),
        ("relay-port",     "https", "relay.mig.test",   "/z",                 {FORWARDED: "https", FORWARDED_PORT: "8443"}, None, 1),
        ("relay-both",     "https", "relay.mig.test",   "/z",                 {FORWARDED: "http", FORWARDED_PORT: "8443"}, None, 1),
        ("strict-none",    "http",  "strict.mig.test",  "/z",                 {}, None, 1),
        ("strict-https",   "http",  "strict.mig.test",  "/z",                 {FORWARDED: "https"}, None, 1),
        ("strict-other",   "http",  "strict.mig.test",  "/z",                 {FORWARDED: "HTTPS"}, None, 1),
        ("strict-lines-1", "http",  "strict.mig.test",  "/z",                 {FORWARDED: ["https", "http"]}, None, 1),
        ("strict-lines-2", "http",  "strict.mig.test",  "/z",                 {FORWARDED: ["http", "https"]}, None, 1),
        ("strict-group",   "http",  "strict.mig.test",  "/group",             {FORWARDED: "https"}, None, 1),
        ("strict-case",    "http",  "strict.mig.test",  "/case/",             {FORWARDED: "https", "X-Case": "1"}, None, 1),
        ("strict-no-case", "http",  "strict.mig.test",  "/case/",             {FORWARDED: "https"}, None, 1),
        ("strict-on",      "http",  "strict.mig.test",  "/handed-on/",        {FORWARDED: "https"}, None, 1),
        ("flag-none",      "http",  "flag.mig.test",    "/z",                 {}, None, 1),
        ("flag-https",     "http",  "flag.mig.test",    "/z",                 {FORWARDED: "https"}, None, 1),
        ("flag-test",      "http",  "flag.mig.test",    "/test",              {FORWARDED: "https"}, None, 1),
        ("flag-down",      "http",  "flag.mig.test",    "/down/",             {FORWARDED: "https"}, None, 1),
        ("words-http",     "http",  "words.mig.test",   "/z?q=1",             {FORWARDED: "http"}, None, 1),
        ("words-first",    "http",  "words.mig.test",   "/z",                 {FORWARDED: "http,https"}, None, 1),
        ("words-lines",    "http",  "words.mig.test",   "/z",                 {FORWARDED: ["http", "https"]}, None, 1),
        ("words-second",   "http",  "words.mig.test",   "/z",                 {FORWARDED: "https,http"}, None, 1),
        ("words-case",     "http",  "words.mig.test",   "/z",                 {FORWARDED: "HTTP"}, None, 1),
        ("words-none",     "http",  "words.mig.test",   "/z",                 {}, None, 1),
        ("mapped-none",    "http",  "mapped.mig.test",  "/z",                 {}, None, 1),
        ("mapped-https",   "http",  "mapped.mig.test",  "/z",                 {FORWARDED: "HTTPS"}, None, 1),
        ("mapped-other",   "http",  "mapped.mig.test",  "/z",                 {FORWARDED: "http"}, None, 1),
        ("scheme-http",    "http",  "scheme.mig.test",  "/z",                 {}, None, 1),
        ("scheme-https",   "https", "scheme.mig.test",  "/z",                 {}, None, 1),
        ("scheme-said",    "http",  "scheme.mig.test",  "/z",                 {FORWARDED: "https"}, None, 1),
        ("scheme-denied",  "https", "scheme.mig.test",  "/z",                 {FORWARDED: "http"}, None, 1),
        ("quoted-digits",  "http",  "quoted.mig.test",  "/12/private",        {}, None, 1),
        ("quoted-letters", "http",  "quoted.mig.test",  "/ab/private",        {}, None, 1),
        ("quoted-dollar",  "http",  "quoted.mig.test",  "/u/bob/$meta",       {}, None, 1),
        ("quoted-dot",     "http",  "quoted.mig.test",  "/x.git",             {}, None, 1),
        ("quoted-no-dot",  "http",  "quoted.mig.test",  "/legit",             {}, None, 1),
        ("quoted-host",    "http",  "words12.mig.test", "/z",                 {}, None, 1),
        ("escaped-space",  "http",  "quoted.mig.test",  "/my%20files/x",      {}, None, 1),
        ("joined",         "http",  "quoted.mig.test",  "/joined",            {}, None, 1),
        ("dollar-path",    "http",  "quoted.mig.test",  "/$Recycle.Bin/x",    {}, None, 1),
        ("dollar-small",   "http",  "quoted.mig.test",  "/$recycle.bin/x",    {}, None, 1),
        ("ipv4-only",      "http",  "six.mig.test",     "/z",                 {}, None, 1),
        ("ipv4-default",   "http",  "only6.mig.test",   "/z",                 {}, None, 1),
    ],
    "traefik": [
        ("moved",          "http",  "plain.mig.test",   "/moved/x?q=1",       {}, None, 1),
        ("header-none",    "http",  "header.mig.test",  "/z?q=1",             {}, None, 1),
        ("header-said",    "http",  "header.mig.test",  "/z",                 {FORWARDED: "https"}, None, 1),
        ("header-https",   "https", "header.mig.test",  "/z",                 {}, None, 1),
    ],
    "caddy": [
        ("port-http",      "http",  "port.mig.test",    "/z",                 {}, None, 1),
        ("port-https",     "https-alt", "port.mig.test", "/z",                {}, None, 1),
        ("header-none",    "http",  "header.mig.test",  "/z",                 {}, None, 1),
        ("header-http",    "http",  "header.mig.test",  "/z",                 {FORWARDED: "http"}, None, 1),
    ],
}
OWN_HOSTS = {"nginx": {"both.mig.test", "quic.mig.test", "behind.mig.test", "relay.mig.test", "strict.mig.test",
                       "flag.mig.test", "six.mig.test", "only6.mig.test", "words.mig.test", "words12.mig.test",
                       "mapped.mig.test", "scheme.mig.test", "quoted.mig.test"},
             "traefik": {"header.mig.test"}, "caddy": {"port.mig.test", "header.mig.test"}}
HTTPS_ONLY = {"app.mig.test", "www.app.mig.test", "both.mig.test", "quic.mig.test", "relay.mig.test", "port.mig.test"}
# Served by plain HTTP too, or (Traefik) sent to HTTPS by a router.
HTTPS_TOO = {"nginx": {"scheme.mig.test"}, "traefik": {"header.mig.test"}}
def imported_hosts(source):
    return {"app.mig.test", "www.app.mig.test", "plain.mig.test"} | OWN_HOSTS.get(source, set())

def password():
    with open(os.path.join(WORK, "secret", "password")) as f:
        return f.read().strip()

def connect(port, scheme, host, cafile):
    if scheme != "http":
        ctx = ssl.create_default_context(cafile=cafile)
        raw = socket.create_connection(("127.0.0.1", port), timeout=15)
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        c.sock = ctx.wrap_socket(raw, server_hostname=host)
        return c
    return http.client.HTTPConnection("127.0.0.1", port, timeout=15)

def ask(port, scheme, host, path, headers, auth, cafile, conn=None):
    h = {"Host": host, "User-Agent": "migrate-e2e/1", "Accept-Encoding": "identity"}
    h.update(headers)
    sent = "x" * int(h.pop(BODY, "0"))
    if sent:
        h["Content-Length"] = str(len(sent))
    if auth:
        pw = password() if auth == "good" else "wrong-" + password()
        h["Authorization"] = "Basic " + base64.b64encode(("migtest:" + pw).encode()).decode()
    try:
        c = conn or connect(port, scheme, host, cafile)
        c.putrequest("POST" if sent else "GET", path, skip_host=True, skip_accept_encoding=True)
        for k, v in h.items():
            for line in v if isinstance(v, list) else [v]:
                c.putheader(k, line)
        c.endheaders(sent.encode() or None)
        r = c.getresponse()
        body = r.read()
        hd = {k.lower(): v for k, v in r.getheaders()}
        if conn is None:
            c.close()
    except ssl.SSLError as e:
        return {"status": 0, "error": "tls: " + type(e).__name__}
    except (OSError, http.client.HTTPException) as e:
        return {"status": 0, "error": type(e).__name__}
    enc = hd.get("content-encoding", "")
    if enc == "gzip":
        body = gzip.decompress(body)
    elif enc == "deflate":
        body = zlib.decompress(body)
    text = body.decode("utf-8", "replace")
    seen = {}
    for line in text.splitlines():
        if line.startswith("Name: "):
            seen["backend"] = line[6:].strip()
        elif line.startswith(("GET ", "POST ")) and "path" not in seen:
            seen["path"] = line.split(" ")[1]
        elif line.lower().startswith("x-env: "):
            seen["x-env"] = line[7:].strip()
        elif line.lower().startswith("host: "):
            seen["host"] = line[6:].strip()
    return {
        "status": r.status,
        "location": hd.get("location"),
        "challenge": hd.get("www-authenticate", "").split(" ")[0].lower() or None,
        "encoding": enc or None,
        "x-mig-site": hd.get("x-mig-site"),
        **seen,
    }

def record(out, http_port, https_port, cafile, which, source=""):
    res = {}
    for rid, scheme, host, path, headers, auth, times in REQUESTS + OWN_REQUESTS.get(source, []):
        if which == "proxy" and rid in GW_ONLY:
            continue
        port = int(https_port if scheme != "http" else http_port)
        if scheme == "https-alt" and which == "proxy":
            port = int(os.environ["MIG_PROXY_ALT"])
        # Repeated asks share one connection, as a browser's would: with
        # one connection per request every NGINX worker starts its own
        # round robin on the first backend.
        conn = None
        if times > 1:
            try:
                conn = connect(port, scheme, host, cafile)
            except (OSError, ssl.SSLError):
                conn = None
        answers = [ask(port, scheme, host, path, headers, auth, cafile, conn) for _ in range(times)]
        if conn is not None:
            conn.close()
        res[rid] = answers
    with open(out, "w") as f:
        json.dump(res, f, indent=1, sort_keys=True)

POOL = {"backend-a", "backend-b"}

def normal(a, source):
    """An answer as compared. Either backend of the balanced pair counts as
    the pair. Differences that are not the importer's, each explained:
    - NGINX sends `Host: <upstream name>` unless proxy_set_header Host is
      set; the gateway always forwards the client's Host.
    - X-Mig-Site on refusals: NGINX adds it with `always`, Traefik and
      Caddy on some; the gateway adds a route's response headers to what
      the backend answers, not to its own refusals (403, 401, 429)."""
    a = dict(a)
    a.pop("error", None)
    if a.get("backend") in POOL:
        a["backend"] = "backend-a|b"
    if source == "nginx" and a.get("backend") == "backend-c":
        a.pop("host", None)
    if a["status"] >= 400:
        a.pop("x-mig-site", None)
    return a

def signature(answers, source=""):
    """What must match: one answer, or for repeated asks the statuses in
    order and the set of backends."""
    if len(answers) == 1:
        return normal(answers[0], source)
    return {
        "statuses": [a["status"] for a in answers],
        "backends": sorted({a.get("backend") for a in answers if a.get("backend")}),
        "first": {k: v for k, v in normal(answers[0], source).items() if k not in ("backend", "host")},
    }

# Differences that are expected, with the reason (each must still happen).
EXPECTED = {
    "nginx": {
        "auth-none": "auth_basic is not converted (its password file is not read): the location answers 403 instead of asking for a password",
        "auth-good": "auth_basic is not converted: 403 even with the right password (fails closed)",
        "auth-bad": "auth_basic is not converted: 403 instead of 401 (fails closed)",
        "rate-limit": "limit_req becomes the gateway's rate limit: the same requests pass, but the gateway refuses the rest with 429 where NGINX answers 503 (limit_req_status)",
        "bots-ok": "the refusing `if` is not converted: the location answers 403 for every client (fails closed)",
        "host-spoof": "NGINX's default server redirects any Host to https://<that host>; the gateway has no route for an unknown host (404)",
        "quic-http": "a site served by HTTPS only: NGINX's default server sends every name there (301), the import a redirect of its own (308)",
        "relay-plain": "a site served by HTTPS only, as above",
        "ipv4-default": "a server for IPv6 only: by IPv4 NGINX's default server answers for its name (301); the gateway serves a name on every address alike, and the report names it",
        "strict-no-case": "whether the variable was set is known with the request only: the location answers 403 for every client (fails closed)",
    },
    "traefik": {
        "auth-legacy": "an APR1 (MD5) basicAuth user is not converted (only bcrypt): the router answers 403 even with the right password",
    },
    "caddy": {
        "allow-allowed": "remote_ip matchers are not converted: /lan answers 403 for every client (fails closed) where Caddy lets private addresses in",
        "header-none": "a header matcher is not converted: the site answers 403 for every client (fails closed)",
        "header-http": "as above: 403 instead of the redirect to HTTPS",
        "host-spoof": "Caddy's HTTP to HTTPS redirect answers any Host on port 80 (https://evil.example/); the gateway has no route for an unknown host (404)",
    },
}
for differs in EXPECTED.values():
    for rid in ("open-redir-1", "open-redir-2"):
        differs[rid] = "the gateway refuses a path that starts with two slashes (400), which a browser reads as another host"

def compare(source, proxy_file, gw_file):
    p, g = json.load(open(proxy_file)), json.load(open(gw_file))
    bad = 0
    rows = []
    for rid in p:
        sp, sg = signature(p[rid], source), signature(g[rid], source)
        exp = EXPECTED[source].get(rid)
        if sp == sg:
            if exp:
                bad += fail(f"{source} {rid}: expected a difference ({exp}) but the answers match: {sp}")
                rows.append((rid, "equal (difference expected!)"))
            else:
                rows.append((rid, "equal"))
        elif exp:
            rows.append((rid, "differs as expected: " + exp))
            print(f"note  {source} {rid}: proxy {sp} / gateway {sg}")
        else:
            bad += fail(f"{source} {rid}: proxy {sp} / gateway {sg}")
            rows.append((rid, "DIFFERS"))
    for rid in sorted(GW_ONLY):
        if g[rid][0].get("backend") != "backend-a":
            bad += fail(f"{source} {rid}: a route from before the import does not answer as before: {g[rid][0]}")
    print(f"-- {source}: proxy and gateway, request by request")
    for rid, what in rows:
        print(f"   {rid:15} {what}")
    return bad

def same(before_file, after_file):
    b, a = json.load(open(before_file)), json.load(open(after_file))
    bad = 0
    for rid in b:
        if signature(b[rid]) != signature(a[rid]):
            bad += fail(f"rollback {rid}: before {signature(b[rid])} / after {signature(a[rid])}")
    if not bad:
        ok(f"rollback: all {len(b)} requests answer as before the import (old.mig.test: {b['old-http'][0]['status']} from {b['old-http'][0].get('backend')})")
    return bad

def security(source, proxy_file, gw_file):
    p, g = json.load(open(proxy_file)), json.load(open(gw_file))
    bad = 0
    for rid, answers in g.items():
        for a in answers:
            loc = a.get("location")
            if loc:
                host = loc.split("://", 1)[-1].split("/", 1)[0].split(":")[0]
                if not loc.startswith("https://") or host not in imported_hosts(source):
                    bad += fail(f"{source} {rid}: the gateway redirects to {loc}")
    # A refusal of the proxy is never a backend's answer at the gateway.
    for rid in p:
        for pa, ga in zip(p[rid], g[rid]):
            if pa["status"] in (401, 403, 429, 503) and ga.get("backend"):
                bad += fail(f"{source} {rid}: the proxy refused ({pa['status']}) but the gateway served {ga.get('backend')}")
    # HTTPS-only sites: plain HTTP answers a redirect to HTTPS, nothing else.
    own = [r[0] for r in OWN_REQUESTS.get(source, []) if r[1] == "http" and r[2] in HTTPS_ONLY]
    for rid in ("https-redirect", "tls-only-admin", "tls-only-api", "www-http", *own):
        for a in g[rid]:
            if a.get("backend") or (a["status"] in (301, 302, 307, 308) and not (a.get("location") or "").startswith("https://")):
                bad += fail(f"{source} {rid}: an HTTPS-only route answered plain HTTP: {a}")
    if not bad:
        ok(f"{source}: no open redirect, no refusal turned into a backend's answer, HTTPS-only routes stay HTTPS")
    return bad

# ---- the panel's API -----------------------------------------------------
def api(method, path, body=None):
    port = int(os.environ["MIG_PANEL_PORT"])
    ctx = ssl.create_default_context(cafile=os.path.join(WORK, "pki", "ca.pem"))
    c = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=60)
    token = open(os.path.join(WORK, "secret", "api-token")).read().strip()
    c.request(method, path, json.dumps(body) if body is not None else None,
              {"content-type": "application/json", "authorization": "Bearer " + token})
    r = c.getresponse()
    raw = r.read()
    if r.status >= 300:
        sys.exit(f"{method} {path}: {r.status} {raw[:400]!r}")
    return json.loads(raw) if raw else None

def plan(source, text_file, out):
    v = api("POST", "/api/v1/migrate/plan",
            {"source": source, "text": open(text_file).read(), "tenant": "mig"})
    with open(out, "w") as f:
        json.dump(v, f, indent=1, sort_keys=True)

def route(doc, host, prefix="/", listener=None):
    # What a path prefix cannot say (/admin also covers /admin.php) is an
    # expression that begins with the path.
    def named(r):
        x = r.get("path_regex")
        if x is None or prefix == "/":
            return x is None and r.get("path_prefix", "/") == prefix
        return x.removeprefix("(?i)").startswith("^" + prefix) and re.search(x, prefix + "/x") is not None
    for r in doc.get("routes", []):
        if (r["id"].startswith("import-") and host in r.get("hosts", [])
                and named(r)
                and (listener is None or listener in r.get("listeners", []))):
            return r
    return None

def check_plan(source, plan_file):
    v = json.load(open(plan_file))
    doc, rep = v["document"], v["report"]
    bad = 0
    def want(cond, what):
        nonlocal bad
        if cond:
            ok(f"{source} plan: {what}")
        else:
            bad += fail(f"{source} plan: {what}")
    want(v.get("valid") is True, "the planned document is valid")
    ups = {u["id"]: u for u in doc.get("upstreams", []) if u["id"].startswith("import-")}
    pa, pb, pc = (os.environ["MIG_PORT_" + k] for k in "ABC")
    two = [u for u in ups.values() if sorted(t["address"] for t in u["targets"]) == sorted([f"127.0.0.1:{pa}", f"127.0.0.1:{pb}"])]
    one = [u for u in ups.values() if [t["address"] for t in u["targets"]] == [f"127.0.0.1:{pc}"]]
    want(len(two) == 1 and len(one) == 1, f"upstreams: one balanced over two backends, one single ({sorted(ups)})")
    hosts = {h for r in doc["routes"] if r["id"].startswith("import-") for h in r["hosts"]}
    want(hosts == imported_hosts(source), f"domains: {sorted(hosts)}")
    certs = {c["name"]: c["hosts"] for c in doc.get("acme", {}).get("certificates", [])}
    named = {h for hosts in certs.values() for h in hosts}
    want(named - {"old.mig.test"} == (HTTPS_ONLY & imported_hosts(source)) | HTTPS_TOO.get(source, set()),
         f"ACME certificates for the HTTPS sites only ({certs})")
    # HTTP to HTTPS.
    r = route(doc, "app.mig.test", "/", "web")
    want(r is not None and r["action"]["type"] == "redirect_https", "http://app.mig.test redirects to HTTPS")
    # Every HTTPS-only route stays on the https listener.
    leaks = [r["id"] for r in doc["routes"] if r["id"].startswith("import-") and HTTPS_ONLY & set(r["hosts"])
             and "web" in r["listeners"] and r["action"]["type"] != "redirect_https"
             and "redirect" not in r.get("middlewares", {})]
    want(not leaks, f"no route of an HTTPS-only site on the plain HTTP listener ({leaks})")
    p = route(doc, "plain.mig.test", "/", "web")
    want(p is not None and p["action"]["type"] == "forward" and p["action"]["upstream"] == one[0]["id"] if one else False,
         "plain.mig.test stays plain HTTP, forwarded to its backend")
    app = route(doc, "app.mig.test", "/", "websecure")
    want(app is not None and app["action"].get("upstream") == (two[0]["id"] if two else None),
         "https://app.mig.test/ is load-balanced over both backends")
    mw = (app or {}).get("middlewares", {})
    want(mw.get("compress") is True and mw.get("response_headers", {}).get("X-Mig-Site") == "app"
         and mw.get("request_headers", {}).get("X-Env") == "prod",
         f"middlewares on /: compress, X-Mig-Site, X-Env ({mw})")
    api_r = route(doc, "app.mig.test", "/api", "websecure")
    want(api_r is not None and api_r["action"].get("rewrite") == {"type": "replace_prefix", "with": "/"},
         f"/api strips its prefix ({(api_r or {}).get('action')})")
    small = route(doc, "app.mig.test", "/small", "websecure")
    want(small and small.get("limits", {}).get("max_request_body_bytes") == 1024, "/small keeps its limit for request bodies")
    internal = route(doc, "app.mig.test", "/internal", "websecure")
    adm = route(doc, "app.mig.test", "/admin", "websecure")
    www = [r for r in doc["routes"] if r["id"].startswith("import-") and r["hosts"] == ["www.app.mig.test"]]
    skipped = rep["not_converted"]
    def reported(*words):
        return any(all(w.lower() in (s["what"] + " " + s["reason"]).lower() for w in words) and not s["harmless"] for s in skipped)
    if source == "nginx":
        want(internal and internal.get("middlewares", {}).get("ip_allowlist") == ["203.0.113.0/24"], "allow/deny: an IP allow list on /internal")
        lan = route(doc, "app.mig.test", "/lan", "websecure")
        want(lan and len(lan.get("middlewares", {}).get("ip_allowlist", [])) == 4, "allow/deny: four ranges on /lan")
        want(adm and adm["action"] == {"type": "respond", "status": 403}, "auth_basic fails closed: /admin answers 403")
        v1 = route(doc, "app.mig.test", "/v1", "websecure")
        want(v1 and v1["action"].get("rewrite") == {"type": "replace_prefix", "with": "/v2"}, "proxy_pass with a path rewrites /v1 to /v2")
        want(all(r["middlewares"]["redirect"]["to"] == "https://app.mig.test" for r in www) and len(www) == 2,
             "www (HTTP and HTTPS) redirects to https://app.mig.test in one hop")
        lim = route(doc, "app.mig.test", "/limited", "websecure")
        want(lim and lim.get("middlewares", {}).get("rate_limit") == {"average": 1, "burst": 2, "period_seconds": 60},
             f"limit_req (1r/m, burst=1) becomes a rate limit of 1 per 60 s with a bucket of 2 ({(lim or {}).get('middlewares')})")
        for words, what in [(("if ",), "the refusing if"), (("auth_basic_user_file",), "the password file"),
                            (("ssl_certificate",), "certificate files"),
                            (("only6.mig.test", "does not listen on every address"), "a name that NGINX redirects by IPv4")]:
            want(reported(*words), f"reported: {what}")
    elif source == "traefik":
        want(internal and internal.get("middlewares", {}).get("ip_allowlist") == ["203.0.113.0/24"], "ipAllowList on /internal")
        users = (adm or {}).get("middlewares", {}).get("basic_auth", [])
        want(len(users) == 1 and users[0]["username"] == "migtest" and users[0]["hash"].startswith("$2"), "basicAuth (bcrypt) on /admin")
        leg = route(doc, "app.mig.test", "/legacy", "websecure")
        want(leg and leg["action"] == {"type": "respond", "status": 403}, "an APR1 basicAuth user fails closed: /legacy answers 403")
        lim = route(doc, "app.mig.test", "/limited", "websecure")
        want(lim and lim.get("middlewares", {}).get("rate_limit") == {"average": 1, "burst": 2, "period_seconds": 60},
             f"rateLimit (1 per 1m, burst 2) on /limited ({(lim or {}).get('middlewares')})")
        want(len(www) == 2 and all(r["middlewares"]["redirect"] == {"to": "https://app.mig.test", "permanent": True, "status": 301} for r in www),
             "redirectRegex www to apex: a permanent redirect to https://app.mig.test on HTTP and HTTPS")
        for words, what in [
                            (("stsseconds",), "headers.stsSeconds/frameDeny"), (("user migtest", "bcrypt"), "the APR1 user"),
                            (("tls (certificates",), "the tls section"),
                            (("header.mig.test", "all of them are sent there"), "a redirect to HTTPS that goes by a header")]:
            want(reported(*words), f"reported: {what}")
    else:
        users = (adm or {}).get("middlewares", {}).get("basic_auth", [])
        want(len(users) == 1 and users[0]["username"] == "migtest" and users[0]["hash"].startswith("$2"), "basic_auth (bcrypt, path-scoped) on /admin")
        root_auth = mw.get("basic_auth")
        want(not root_auth, "basic_auth /admin/* does not spread to /")
        want(internal and internal["action"] == {"type": "respond", "status": 403}, "not remote_ip fails closed on /internal")
        want(all(r["middlewares"]["redirect"]["to"] == "https://app.mig.test" for r in www if "websecure" in r["listeners"]),
             "www redirects to https://app.mig.test")
        robots = [r for r in doc["routes"] if r["id"].startswith("import-") and r.get("path_prefix") == "/robots.txt"]
        want(not robots, "respond /robots.txt, sorted after the catch-all handle, is not converted (Caddy never reaches it)")
        for words, what in [(("never reached",), "the unreachable respond"),
                            (("not matcher",), "the remote_ip (not) matchers"),
                            (("header.mig.test", "does not match"), "what comes after a header matcher")]:
            want(reported(*words), f"reported: {what}")
    print(f"note  {source} report: {rep['routes']} routes, {rep['upstreams']} upstreams, "
          f"{sum(not s['harmless'] for s in skipped)} items to review, {sum(s['harmless'] for s in skipped)} covered by defaults")
    return bad

def wait_tls(port, host, cafile, seconds):
    end = time.time() + float(seconds)
    while time.time() < end:
        a = ask(int(port), "https", host, "/", {}, None, cafile)
        if a["status"]:
            return 0
        time.sleep(1)
    return fail(f"no verified HTTPS for {host} within {seconds}s")

def free_ports(n):
    socks, ports = [], []
    for _ in range(int(n)):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        socks.append(s)
        ports.append(s.getsockname()[1])
    for s in socks:
        s.close()
    print(" ".join(map(str, ports)))

def render(src, dst):
    text = open(src).read()
    for k in ("PORT_A", "PORT_B", "PORT_C", "BCRYPT", "APR1"):
        text = text.replace("@" + k + "@", os.environ.get("MIG_" + k, ""))
    import re
    left = re.search(r"@(PORT_[ABC]|BCRYPT|APR1)@", text)
    if left:
        sys.exit(f"{src}: placeholder {left.group(0)} has no value")
    with open(dst, "w") as f:
        f.write(text)

cmd, args = sys.argv[1], sys.argv[2:]
if cmd == "ports": free_ports(*args)
elif cmd == "render": render(*args)
elif cmd == "record": record(*args)
elif cmd == "plan": plan(*args)
elif cmd == "check-plan": sys.exit(check_plan(*args))
elif cmd == "compare": sys.exit(compare(*args))
elif cmd == "same": sys.exit(same(*args))
elif cmd == "security": sys.exit(security(*args))
elif cmd == "wait-tls": sys.exit(wait_tls(*args))
elif cmd == "api":
    print(json.dumps(api(args[0], args[1])))
else: sys.exit("unknown command " + cmd)
PY
export MIG_WORK="$work"

# ----- ports, test CA, passwords ----------------------------------------------
read -r MIG_PORT_A MIG_PORT_B MIG_PORT_C GW_HTTP GW_HTTPS GW_ADMIN PANEL <<<"$(py ports 7)"
export MIG_PORT_A MIG_PORT_B MIG_PORT_C
export MIG_PANEL_PORT="$PANEL"
mkdir -p "$work/pki" "$work/secret" "$work/conf" "$work/out"
pki="$work/pki"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
  -subj "/CN=migrate-e2e test CA" \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
  -addext subjectKeyIdentifier=hash -keyout "$pki/ca.key" -out "$pki/ca.pem" 2>/dev/null
leaf() { # name san
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=$1" \
    -keyout "$pki/$1.key" -out "$pki/$1.csr" 2>/dev/null
  printf 'subjectAltName=%s\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' "$2" >"$pki/$1.ext"
  openssl x509 -req -in "$pki/$1.csr" -CA "$pki/ca.pem" -CAkey "$pki/ca.key" -CAcreateserial \
    -days 2 -extfile "$pki/$1.ext" -out "$pki/$1.crt" 2>/dev/null
}
leaf site "DNS:app.mig.test,DNS:www.app.mig.test,DNS:plain.mig.test,DNS:both.mig.test,DNS:quic.mig.test,DNS:relay.mig.test,DNS:port.mig.test,DNS:scheme.mig.test,DNS:header.mig.test"
leaf panel "IP:127.0.0.1"
rm -f "$pki/ca.key"
# The proxies' containers read the site pair as another user.
mkdir -p "$work/tls"; cp "$pki/site.crt" "$pki/site.key" "$work/tls/"
chmod 0755 "$work" "$work/tls" "$work/conf"; chmod 0644 "$work/tls"/*

python3 -I -c 'import secrets,sys; open(sys.argv[1],"w").write(secrets.token_urlsafe(18))' "$work/secret/password"
MIG_BCRYPT=$(drun --rm -i "$CADDY_IMAGE" caddy hash-password <"$work/secret/password" | tail -1)
MIG_APR1=$(openssl passwd -apr1 -stdin <"$work/secret/password")
export MIG_BCRYPT MIG_APR1
[[ "$MIG_BCRYPT" == \$2* && "$MIG_APR1" == \$apr1\$* ]] || die "could not hash the test password"
printf 'migtest:%s\n' "$MIG_APR1" >"$work/conf/htpasswd"
py render "$fixtures/nginx.conf.in" "$work/conf/nginx.conf"
py render "$fixtures/traefik.json.in" "$work/conf/traefik.yml"
py render "$fixtures/Caddyfile.in" "$work/conf/Caddyfile"
chmod 0644 "$work/conf"/*

# ----- backends: one network namespace shared with the proxy ------------------
# The backends listen on the same port numbers inside the namespace and,
# published, on this host's loopback: the fixtures' 127.0.0.1:<port> reach
# them from the proxy and from the gateway alike.
echo "== backends and Pebble"
drun -d --name "$run-a" -p "127.0.0.1:$MIG_PORT_A:$MIG_PORT_A" -p "127.0.0.1:$MIG_PORT_B:$MIG_PORT_B" \
  -p "127.0.0.1:$MIG_PORT_C:$MIG_PORT_C" -p 127.0.0.1::80 -p 127.0.0.1::443 -p 127.0.0.1::8443 \
  "$WHOAMI_IMAGE" -port "$MIG_PORT_A" -name backend-a >/dev/null
drun -d --name "$run-b" --network "container:$run-a" "$WHOAMI_IMAGE" -port "$MIG_PORT_B" -name backend-b >/dev/null
drun -d --name "$run-c" --network "container:$run-a" "$WHOAMI_IMAGE" -port "$MIG_PORT_C" -name backend-c >/dev/null
PROXY_HTTP=$(docker port "$run-a" 80/tcp | head -1 | sed 's/.*://')
PROXY_HTTPS=$(docker port "$run-a" 443/tcp | head -1 | sed 's/.*://')
MIG_PROXY_ALT=$(docker port "$run-a" 8443/tcp | head -1 | sed 's/.*://')
export MIG_PROXY_ALT

# Pebble: ACME test server for the gateway's certificates (every order valid:
# no DNS for the test names is needed).
docker create --label "$label" --name "$run-pebble" -p 127.0.0.1::14000 -p 127.0.0.1::15000 \
  -e PEBBLE_VA_ALWAYS_VALID=1 -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_WFE_NONCEREJECT=0 \
  "$PEBBLE_IMAGE" -config test/config/pebble-config.json >/dev/null
docker cp "$run-pebble:/test/certs/pebble.minica.pem" "$pki/minica.pem" >/dev/null
docker start "$run-pebble" >/dev/null
PEBBLE=$(docker port "$run-pebble" 14000/tcp | head -1 | sed 's/.*://')
PEBBLE_MGMT=$(docker port "$run-pebble" 15000/tcp | head -1 | sed 's/.*://')
for _ in $(seq 1 100); do grep -q "ACME directory available" <<<"$(docker logs "$run-pebble" 2>&1)" && break; sleep 0.2; done
for p in "$MIG_PORT_A" "$MIG_PORT_B" "$MIG_PORT_C"; do
  for _ in $(seq 1 50); do python3 -I -c 'import socket,sys; socket.create_connection(("127.0.0.1",int(sys.argv[1])),1)' "$p" 2>/dev/null && break; sleep 0.2; done
done

# ----- the gateway and its panel ----------------------------------------------
echo "== gateway and panel (debug builds)"
mkdir -p "$work/gw" "$work/panel" "$work/acme"
python3 -I -c 'import secrets,sys; open(sys.argv[1],"w").write(secrets.token_urlsafe(32))' "$work/secret/gw-token"
"$bin/ployrix-gateway" --admin "127.0.0.1:$GW_ADMIN" --admin-token-file "$work/secret/gw-token" \
  --state-dir "$work/gw" >"$work/gw/gateway.log" 2>&1 &
pids+=($!)
"$bin/ployrix-gateway-admin" serve --data-dir "$work/panel" --listen "127.0.0.1:$PANEL" \
  --public-url "https://127.0.0.1:$PANEL" --tls-cert "$pki/panel.crt" --tls-key "$pki/panel.key" \
  --gateway-admin "127.0.0.1:$GW_ADMIN" --gateway-token-file "$work/secret/gw-token" \
  --breached-passwords off >"$work/panel/panel.log" 2>&1 &
pids+=($!)
for _ in $(seq 1 150); do [ -s "$work/panel/setup-token" ] && break; sleep 0.2; done
[ -s "$work/panel/setup-token" ] || { tail -20 "$work/panel/panel.log" >&2; die "the panel wrote no setup token"; }
python3 -I "$here/scripts/panel_api.py" "$PANEL" "$pki/ca.pem" "$work/panel/setup-token" \
  "$work/secret/api-token" setup || die "panel setup failed"
cli() { "$bin/ployrix-gateway-admin" --url "https://127.0.0.1:$PANEL" --ca-file "$pki/ca.pem" \
  --token-file "$work/secret/api-token" "$@"; }

# Pebble's issuing root (new at every start): the gateway's chain ends there.
python3 -I - "$PEBBLE_MGMT" "$pki/minica.pem" "$pki/pebble-root.pem" <<'PY'
import http.client, ssl, sys
ctx = ssl.create_default_context(cafile=sys.argv[2])
ctx.check_hostname = False
c = http.client.HTTPSConnection("127.0.0.1", int(sys.argv[1]), context=ctx, timeout=10)
c.request("GET", "/roots/0"); open(sys.argv[3], "wb").write(c.getresponse().read())
PY

# The operator's own configuration before any import (version "before").
cat >"$work/conf/base.json" <<JSON
{"version": 1,
 "listeners": [{"name": "web", "address": "127.0.0.1:$GW_HTTP", "protocol": "http"},
               {"name": "websecure", "address": "127.0.0.1:$GW_HTTPS", "protocol": "https"}],
 "acme": {"directory_url": "https://localhost:$PEBBLE/dir", "agree_to_terms": true,
          "contact": ["mailto:ops@mig.test"], "storage_dir": "$work/acme",
          "ca_bundle": "$pki/minica.pem", "certificates": [{"name": "old", "hosts": ["old.mig.test"]}]},
 "upstreams": [{"id": "old", "tenant": "mig", "targets": [{"address": "127.0.0.1:$MIG_PORT_A"}]}],
 "routes": [{"id": "old", "tenant": "mig", "listeners": ["web", "websecure"], "hosts": ["old.mig.test"],
             "action": {"type": "forward", "upstream": "old"}},
            {"id": "own", "tenant": "mig", "listeners": ["web"], "hosts": ["behind.mig.test"], "path_prefix": "/own",
             "action": {"type": "forward", "upstream": "old"}}]}
JSON
before=$(cli --json config apply "$work/conf/base.json" --note "before the import" |
  python3 -I -c 'import json,sys; print(json.load(sys.stdin)["version"])') || die "the base configuration was not applied"
served=0
for _ in $(seq 1 50); do
  py record "$work/out/gw-before.json" "$GW_HTTP" "$GW_HTTPS" "$pki/pebble-root.pem" gateway
  if python3 -I -c 'import json,sys; a=json.load(open(sys.argv[1]))["old-http"][0]; sys.exit(0 if a.get("backend")=="backend-a" else 1)' \
    "$work/out/gw-before.json"; then served=1; break; fi
  sleep 0.2
done
[ "$served" = 1 ] || { tail -20 "$work/gw/gateway.log" >&2; die "the gateway does not serve the base configuration"; }

# ----- one proxy at a time --------------------------------------------------------
start_proxy() {
  case "$1" in
    nginx) drun -d --name "$run-proxy" --network "container:$run-a" \
             -v "$work/conf/nginx.conf:/etc/nginx/conf.d/default.conf:ro" \
             -v "$work/conf/htpasswd:/etc/nginx/htpasswd:ro" -v "$work/tls:/etc/nginx/tls:ro" \
             "$NGINX_IMAGE" >/dev/null ;;
    traefik) drun -d --name "$run-proxy" --network "container:$run-a" \
             -v "$work/conf/traefik.yml:/etc/traefik/dynamic.yml:ro" -v "$work/tls:/tls:ro" \
             "$TRAEFIK_IMAGE" --entrypoints.web.address=:80 --entrypoints.websecure.address=:443 \
             --providers.file.filename=/etc/traefik/dynamic.yml --log.level=ERROR >/dev/null ;;
    caddy) drun -d --name "$run-proxy" --network "container:$run-a" \
             -v "$work/conf/Caddyfile:/etc/caddy/Caddyfile:ro" -v "$work/tls:/tls:ro" \
             "$CADDY_IMAGE" >/dev/null ;;
  esac
  for _ in $(seq 1 100); do
    python3 -I "$work/mig.py" wait-tls "$PROXY_HTTPS" app.mig.test "$pki/ca.pem" 1 >/dev/null 2>&1 && return 0
    sleep 0.2
  done
  docker logs --tail 20 "$run-proxy" >&2 || true
  die "$1 did not start"
}

sources=(nginx traefik caddy)
[ -n "$only" ] && sources=("$only")
for src in "${sources[@]}"; do
  echo "== $src"
  start_proxy "$src"
  py record "$work/out/$src-proxy.json" "$PROXY_HTTP" "$PROXY_HTTPS" "$pki/ca.pem" proxy "$src"
  # What the import reads: NGINX's text, Traefik's JSON, `caddy adapt` of the Caddyfile.
  case "$src" in
    nginx) input="$work/conf/nginx.conf" ;;
    traefik) input="$work/conf/traefik.yml" ;;
    caddy) input="$work/conf/caddy.json"
           docker exec "$run-proxy" caddy adapt --config /etc/caddy/Caddyfile >"$input" 2>/dev/null \
             || die "caddy adapt failed" ;;
  esac
  docker rm -f "$run-proxy" >/dev/null

  py plan "$src" "$input" "$work/out/$src-plan.json" || die "the import plan failed"
  py check-plan "$src" "$work/out/$src-plan.json" || fails=$((fails + $?))
  if cli migrate "$src" "$input" --tenant mig >"$work/out/$src-apply.txt" 2>&1; then
    printf 'ok    %s: activated with the CLI (%s)\n' "$src" "$(tail -1 "$work/out/$src-apply.txt")"
  else
    cat "$work/out/$src-apply.txt" >&2; die "$src: the import was not applied"
  fi
  own=()
  case "$src" in
    nginx) own=(both.mig.test quic.mig.test relay.mig.test scheme.mig.test) ;;
    traefik) own=(header.mig.test) ;;
    caddy) own=(port.mig.test) ;;
  esac
  for h in app.mig.test www.app.mig.test ${own[@]+"${own[@]}"}; do
    py wait-tls "$GW_HTTPS" "$h" "$pki/pebble-root.pem" 90 || fails=$((fails + 1))
  done
  py record "$work/out/$src-gateway.json" "$GW_HTTP" "$GW_HTTPS" "$pki/pebble-root.pem" gateway "$src"
  py compare "$src" "$work/out/$src-proxy.json" "$work/out/$src-gateway.json" || fails=$((fails + $?))
  py security "$src" "$work/out/$src-proxy.json" "$work/out/$src-gateway.json" || fails=$((fails + $?))

  cli config rollback "$before" --yes >/dev/null || die "$src: rollback failed"
  py record "$work/out/$src-rolled-back.json" "$GW_HTTP" "$GW_HTTPS" "$pki/pebble-root.pem" gateway
  py same "$work/out/gw-before.json" "$work/out/$src-rolled-back.json" || fails=$((fails + $?))
done

if [ -n "${MIG_KEEP:-}" ]; then
  mkdir -p "$MIG_KEEP" && cp "$work/out"/*.json "$MIG_KEEP/" && echo "answers and plans kept in $MIG_KEEP"
fi
if [ "$fails" -eq 0 ]; then
  echo "migrate-e2e: all checks passed (${sources[*]})"
else
  echo "migrate-e2e: $fails check(s) failed"
  exit 1
fi
