#!/usr/bin/env python3
"""Soak of the access and routing settings added in 0.1.0-beta.2.

  scripts/soak-access.py [--minutes N] [--image IMAGE]

One gateway (2 CPUs) with 2,000 routes serves five loads at once for 50 s of
every minute, over HTTPS:
  mtls     client certificates, connections kept (16, 1,000 req/s)
  hello    client certificates, a new connection per request (8, 100 req/s)
  fauth    forward auth, HTTP/2 (16, 1,000 req/s: as many questions)
  sticky   sticky sessions on two backends, CORS, IP deny list and a query
           condition (16, 2,000 req/s)
  paths    the last of 2,000 paths of one host, HTTP/2 (8, 2,000 req/s)
Every 20 s another document is applied (SIGHUP): it revokes one certificate
and gives it back. After each, seven requests check who gets in; one of them
is on a connection open since the start of that minute. Backend b2 is
restarted at minute 7, 17, 27...: errors of `sticky` in those minutes are
expected, no others.
One JSON line per minute in bench/results; the exit status is 1 when a check
was answered wrongly or an unexpected request failed. Needs docker, openssl
and the image ployrix-gateway-bench:dev; removes what it started.
"""
import argparse, http.client, json, os, pathlib, shutil, socket, ssl
import subprocess as sp, sys, tempfile, threading, time

ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument("--minutes", type=int, default=120)
ap.add_argument("--restart-at", type=int, default=7, help="minute (of every 10) in which b2 is restarted")
ap.add_argument("--image", default="ployrix-gateway:dev")
args = ap.parse_args()
RUN = f"gwasoak-{int(time.time())}"
LABEL = f"dev.ployrix.gateway-bench={RUN}"
BENCH = "ployrix-gateway-bench:dev"
HOSTS = ["mtls.test", "fauth.test", "sticky.test", "paths.test"]
here = pathlib.Path(__file__).resolve().parent.parent
work = pathlib.Path(tempfile.mkdtemp(prefix=RUN))
work.chmod(0o755)
out = here / "bench/results" / f"{time.strftime('%Y-%m-%d')}-{RUN}.jsonl"
out.parent.mkdir(parents=True, exist_ok=True)


def sh(*a, ok=True, **k):
    r = sp.run([str(x) for x in a], capture_output=True, text=True, **k)
    if ok and r.returncode:
        raise SystemExit(f"soak: {' '.join(map(str, a))[:200]}\n{r.stderr[-800:]}")
    return r.stdout.strip()


def ssl_(*a):
    return sh("openssl", *a, cwd=work)


def certificates():
    (work / "ca.cnf").write_text(
        "[ca]\ndefault_ca=c\n[c]\ndatabase=index.txt\ncrlnumber=crlnumber\ndefault_md=sha256\n"
        "default_crl_days=30\ncertificate=ca.pem\nprivate_key=ca.key\n[srv]\nsubjectAltName="
        + ",".join(f"DNS:{h}" for h in HOSTS)
        + "\nextendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\n"
        "[cli]\nextendedKeyUsage=clientAuth\nauthorityKeyIdentifier=keyid\n")
    (work / "crlnumber").write_text("01\n")
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    for ca in ("ca", "other"):
        ssl_("req", "-x509", *ec, "-keyout", f"{ca}.key", "-out", f"{ca}.pem", "-days", "30",
             "-subj", f"/CN=soak {ca}",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    serial = 10
    for name, ca, ext in [("srv", "ca", "srv"), ("good", "ca", "cli"), ("gone", "ca", "cli"),
                          ("late", "ca", "cli"), ("stranger", "other", "cli")]:
        serial += 1
        ssl_("req", *ec, "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={name}")
        ssl_("x509", "-req", "-in", f"{name}.csr", "-CA", f"{ca}.pem", "-CAkey", f"{ca}.key",
             "-set_serial", serial, "-days", "30", "-extfile", "ca.cnf", "-extensions", ext,
             "-out", f"{name}.crt")
        (work / f"{name}.pem").write_text((work / f"{name}.crt").read_text() + (work / f"{name}.key").read_text())
    crl = {}
    for name in ("gone", "late"):
        (work / "index.txt").touch()
        ssl_("ca", "-config", "ca.cnf", "-revoke", f"{name}.crt")
        ssl_("ca", "-config", "ca.cnf", "-gencrl", "-out", f"{name}.crl")
        crl[name] = (work / f"{name}.crl").read_text()
    for f in work.iterdir():
        f.chmod(0o644)
    return crl


def run_container(name, *a):
    sh("docker", "run", "-d", "--label", LABEL, "--name", f"{RUN}-{name}", "--network", RUN,
       "--ulimit", "nofile=65535:65535", *a)
    return ip(name)


def ip(name):
    return sh("docker", "inspect", "-f", '{{(index .NetworkSettings.Networks "%s").IPAddress}}' % RUN, f"{RUN}-{name}")


def document(rev, crl, b1, b2):
    fwd = lambda u, **k: {"type": "forward", "upstream": u, **k}
    r = lambda i, host, action, **k: {"id": i, "tenant": "t", "listeners": ["web"], "hosts": [host], "action": action, **k}
    routes = [
        r("mtls", "mtls.test", fwd("one"), middlewares={"client_certificate": {
            "ca": (work / "ca.pem").read_text(), "crl": crl, "name_header": "X-Client-Name"}}),
        r("fauth", "fauth.test", fwd("one"), middlewares={"forward_auth": {
            "upstream": "one", "path": "/", "response_headers": ["Remote-User"]}}),
        r("sticky", "sticky.test", fwd("two"), query=[{"name": "v", "value": "2"}], middlewares={
            "ip_denylist": ["203.0.113.0/24"], "cors": {"allow_origins": ["https://app.test"]}}),
        r("sticky-else", "sticky.test", {"type": "respond", "status": 404}),
    ] + [r(f"p{i}", "paths.test", fwd("one", rewrite={"type": "replace", "path": "/"}), path_prefix=f"/p{i}") for i in range(2000)]
    return {"version": 1, "revision": rev, "limits": {"max_connections_per_client": 0},
            "listeners": [{"name": "web", "address": "0.0.0.0:8443", "protocol": "https"}],
            "certificates": [{"name": "srv", "hosts": HOSTS, "cert_path": "/w/srv.crt", "key_path": "/w/srv.key"}],
            "upstreams": [{"id": "one", "tenant": "t", "targets": [{"address": f"{b1}:8080"}]},
                          {"id": "two", "tenant": "t", "sticky": {},
                           "passive_health": {"max_failures": 3, "ejection_seconds": 5},
                           "targets": [{"address": f"{b1}:8080"}, {"address": f"{b2}:8080"}]}],
            "routes": routes}


def apply(doc):
    tmp = work / "cfg/gateway.tmp"
    tmp.write_text(json.dumps(doc))
    tmp.chmod(0o644)
    tmp.rename(work / "cfg/gateway.json")


class Conn(http.client.HTTPSConnection):
    def __init__(self, host, cert=None):
        c = ssl.create_default_context(cafile=work / "ca.pem")
        if cert:
            c.load_cert_chain(work / f"{cert}.pem")
        super().__init__(host, PORT, timeout=10, context=c)

    def connect(self):
        self.sock = self._context.wrap_socket(socket.create_connection(("127.0.0.1", PORT), 10), server_hostname=self.host)

    def status(self, path="/", **headers):
        self.request("GET", path, headers=headers)
        a = self.getresponse()
        a.read()
        return a


def checks(late, kept):
    """What came back other than it should; `late`: what that certificate gets now."""
    wrong = []

    def want(what, code, f):
        try:
            got = f()
        except Exception as e:  # noqa: BLE001 - a failed check is the result
            got = repr(e)
        if got != code:
            wrong.append(f"{what}: {got}, not {code}")

    want("good", 200, lambda: Conn("mtls.test", "good").status().status)
    want("revoked", 403, lambda: Conn("mtls.test", "gone").status().status)
    want("stranger", 403, lambda: Conn("mtls.test", "stranger").status().status)
    want("no certificate", 403, lambda: Conn("mtls.test").status().status)
    want("late", late, lambda: Conn("mtls.test", "late").status().status)
    want("late, connection kept", late, lambda: kept.status().status)
    want("cors", "https://app.test", lambda: Conn("sticky.test").status("/?v=2", Origin="https://app.test")
         .getheader("access-control-allow-origin"))
    return wrong


def load(gw, name, host, path, conns, rps, res, **env):
    e = {"LOADGEN_TLS_CA": "/w/ca.pem", "LOADGEN_TARGET_RPS": rps, "LOADGEN_EXPECT_BYTES": 13, **env}
    r = sh("docker", "run", "--rm", "--label", LABEL, "--network", RUN, "--cpus", "2", "-v", f"{work}:/w:ro",
           *[x for k, v in e.items() for x in ("-e", f"{k}={v}")], BENCH,
           "/loadgen", f"{gw}:8443", host, path, conns, 50, 0, ok=False)
    try:
        j = json.loads(r)
        res[name] = {k: j[k] for k in ("requests", "errors", "timeouts", "p50_us", "p99_us", "max_us")}
    except ValueError:
        res[name] = {"requests": 0, "errors": 1, "timeouts": 0, "failed": r[-300:]}


def process():
    o = sh("docker", "run", "--rm", "--label", LABEL, "--pid", f"container:{RUN}-gw", "--cap-add", "SYS_PTRACE", "busybox:1.37",
           "sh", "-c", "grep -E 'VmRSS|RssAnon' /proc/1/status; ls /proc/1/fd | wc -l", ok=False).split()
    try:
        return {"rss_mib": round(int(o[1]) / 1024, 1), "anon_mib": round(int(o[4]) / 1024, 1), "open_files": int(o[6])}
    except (IndexError, ValueError):
        return {}


bad = 0
try:
    crl = certificates()
    (work / "cfg").mkdir(mode=0o755)
    sh("docker", "network", "create", "--label", LABEL, RUN)
    b1, b2 = (run_container(b, "--cpus", "2", BENCH, "/bench-backend", "0.0.0.0:8080") for b in ("b1", "b2"))
    docs = [document("a", crl["gone"], b1, b2), document("b", crl["late"], b1, b2)]
    apply(docs[0])
    gw = run_container("gw", "--cpus", "2", "-e", "RUST_LOG=warn,ployrix_gateway=info", "-p", "127.0.0.1::8443", "-v", f"{work}:/w:ro",
                       "--entrypoint", "/ployrix-gateway", args.image, "--config", "/w/cfg/gateway.json")
    PORT = int(sh("docker", "port", f"{RUN}-gw", "8443").rsplit(":", 1)[1])
    for _ in range(50):
        try:
            Conn("mtls.test", "good").status()
            break
        except OSError as e:
            why = e
            time.sleep(0.2)
    else:
        raise SystemExit(f"soak: the gateway does not answer: {why}\n" + sh("docker", "logs", "--tail", "5", f"{RUN}-gw", ok=False))
    turn = turns = 0
    for minute in range(1, args.minutes + 1):
        began, res, wrong = time.time(), {}, []
        kept = Conn("mtls.test", "late")
        kept.status()
        used = time.time()
        cert = {"LOADGEN_TLS_CLIENT": "/w/good.pem"}
        ts = [threading.Thread(target=load, args=a, kwargs=k) for a, k in [
            ((gw, "mtls", "mtls.test", "/", 16, 1000, res), cert),
            ((gw, "hello", "mtls.test", "/", 8, 100, res), {**cert, "LOADGEN_CLOSE": 1}),
            ((gw, "fauth", "fauth.test", "/", 16, 1000, res), {"LOADGEN_PROTO": "h2"}),
            ((gw, "sticky", "sticky.test", "/?v=2", 16, 2000, res), {"LOADGEN_HEADERS": "Origin: https://app.test"}),
            ((gw, "paths", "paths.test", "/p1999/x", 8, 2000, res), {"LOADGEN_PROTO": "h2"})]]
        for t in ts:
            t.start()
        fault = minute % 10 == args.restart_at % 10
        for step in (12, 32):
            while time.time() < began + step:  # an idle connection is closed
                time.sleep(2)
                try:
                    kept.status()
                    used = time.time()
                except (OSError, http.client.HTTPException) as e:
                    wrong.append(f"kept connection, {time.time() - used:.1f} s after its last request: {e!r}")
                    kept.close()  # opened again by the next request
            turn ^= 1
            turns += 1
            apply(docs[turn])
            sh("docker", "kill", "--signal", "HUP", f"{RUN}-gw")
            time.sleep(2)
            wrong += checks(403 if turn else 200, kept)
            if fault and step == 12:
                restart = threading.Thread(target=sh, args=("docker", "restart", "-t", "0", f"{RUN}-b2"))
                restart.start()
                ts.append(restart)
        mem = process()
        for t in ts:
            t.join()
        kept.close()
        failed = sum(r["errors"] + r["timeouts"] for n, r in res.items() if not (fault and n == "sticky"))
        bad += len(wrong) + failed
        line = {"minute": minute, "fault": fault, **mem, "wrong": wrong, "loads": res,
                "restarts": int(sh("docker", "inspect", "-f", "{{.RestartCount}}", f"{RUN}-gw")),
                "running": sh("docker", "inspect", "-f", "{{.State.Running}}", f"{RUN}-gw") == "true"}
        with out.open("a") as f:
            f.write(json.dumps(line) + "\n")
        print(minute, mem, "wrong", wrong, {n: (r["requests"], r["errors"], r.get("p99_us")) for n, r in res.items()}, flush=True)
        if not line["running"]:
            bad += 1
            break
        time.sleep(max(0, began + 60 - time.time()))
    time.sleep(100)  # longer than an idle backend connection is kept
    print("after the load:", process())
    r = sp.run(["docker", "logs", f"{RUN}-gw"], capture_output=True, text=True)
    log = r.stdout + r.stderr
    began = time.time()
    sh("docker", "stop", "-t", "30", f"{RUN}-gw")
    print(f"stopped in {time.time() - began:.1f} s with status", sh("docker", "inspect", "-f", "{{.State.ExitCode}}", f"{RUN}-gw"),
          "| log lines with panic or ERROR:", sum("panic" in l or "ERROR" in l for l in log.splitlines()))
    # A document that was not applied is a warning, not an error.
    skipped = [l for l in log.splitlines() if "reload skipped" in l]
    again = sum("reading it again" in l for l in log.splitlines())
    print("reloads:", turns, "| file read again:", again, "times | skipped:", len(skipped), *skipped[:3], sep=" ")
    print("results:", out, "| unexpected:", bad)
finally:
    ids = sh("docker", "ps", "-aq", "--filter", f"label={LABEL}", ok=False).split()
    if ids:
        sh("docker", "rm", "-f", *ids, ok=False)
    sh("docker", "network", "rm", RUN, ok=False)
    shutil.rmtree(work, ignore_errors=True)
sys.exit(1 if bad else 0)
