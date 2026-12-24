#!/usr/bin/env python3
"""The panel's API for test scripts (ha-docker.sh, soak-integrated.sh):
first-run setup with a second factor and an API token, then node invites.
Standard library only. Usage:
  panel_api.py <port> <ca.pem> <setup-token-file> <token-out> setup
  panel_api.py <port> <ca.pem> - <token-out> invite <name> <host:port> <code-out>
  panel_api.py <port> <ca.pem> - <token-out> get <interval-s> <path>...   (until killed)
The password is random and never printed; the session is kept next to the
token file (mode 0600, umask of the caller) for later calls."""
import base64, hashlib, hmac, http.client, json, secrets, ssl, struct, sys, time

port, ca, setup_file, out = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
ctx = ssl.create_default_context(cafile=ca)
state = {"cookie": None, "csrf": None}

def call(method, path, body=None, expect=(200, 201)):
    c = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=30)
    h = {"content-type": "application/json"}
    if state["cookie"]: h["cookie"] = state["cookie"]
    if state["csrf"]: h["x-csrf-token"] = state["csrf"]
    c.request(method, path, json.dumps(body) if body is not None else None, h)
    r = c.getresponse()
    raw = r.read()
    for k, v in r.getheaders():
        if k.lower() == "set-cookie":
            pair = v.split(";")[0]
            state["cookie"] = None if pair.endswith("=") else pair
    v = json.loads(raw) if raw else None
    if isinstance(v, dict) and v.get("csrf"): state["csrf"] = v["csrf"]
    if r.status not in expect:
        sys.exit(f"{method} {path}: {r.status} {raw[:300]!r}")
    return v

def totp(secret):
    k = base64.b32decode(secret + "=" * (-len(secret) % 8))
    h = hmac.new(k, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)

cmd = sys.argv[5]
if cmd == "setup":
    password = secrets.token_urlsafe(24)
    call("POST", "/api/v1/auth/setup", {"setup_token": open(setup_file).read().strip(),
         "email": "owner@ha.test", "password": password})
    v = call("POST", "/api/v1/auth/enroll/begin", {})
    call("POST", "/api/v1/auth/enroll/confirm", {"code": totp(v["secret"])})
    v = call("POST", "/api/v1/tokens", {"name": "ha-test", "scopes": ["read", "config_write", "certificates", "settings"], "days": 1})
    with open(out, "w") as f: f.write(v["token"])
    with open(out + ".session", "w") as f: json.dump(state, f)
else:
    state.update(json.load(open(out + ".session")))
    if cmd == "invite":
        name, addr = sys.argv[6], sys.argv[7]
        v = call("POST", "/api/v1/nodes/invites", {"name": name, "address": addr})
        with open(sys.argv[8], "w") as f: f.write(v["code"] + "\n")
    elif cmd == "get":
        interval, paths = float(sys.argv[6]), sys.argv[7:]
        while True:
            for p in paths:
                call("GET", p)
            time.sleep(interval)
