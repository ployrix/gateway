---
title: HTTP/2 and HTTP/3
description: "Which protocols clients and backends speak, how to turn on HTTP/3, how to reach gRPC backends, and how to forward raw TCP and TLS passthrough."
---

A protocol is the language a client and a server use to talk. Browsers speak HTTP/1.1, HTTP/2 and, increasingly, HTTP/3. Your backends may speak something else, such as gRPC (which runs on HTTP/2). The gateway sits between them and translates, so each side uses what suits it.

Read this page to know which protocols work without setup, how to switch on HTTP/3, how to reach a gRPC backend, and how to forward traffic the gateway should not read at all (databases, or TLS you want to end elsewhere). At the end you will have a configuration that serves HTTPS with HTTP/2, reaches a gRPC backend, and forwards raw TCP.

## What clients speak

| Listener | Protocols | What you must do |
|---|---|---|
| `http` | HTTP/1.1, and h2c (HTTP/2 without TLS) when the client knows the server speaks it. | Nothing. |
| `https` | TLS with ALPN `h2` and `http/1.1`. The browser and gateway agree on HTTP/2 when both can. | Nothing. A certificate is needed. |
| `https` with `http3` | Also HTTP/3 over QUIC on the same port number, over UDP. | Build with the `http3` feature, add the `http3` object, open `443/udp`. |

One HTTP/2 connection carries at most 100 requests at once. Check what a client negotiated:

```bash
curl -skI --resolve example.com:443:127.0.0.1 https://example.com/ | head -1
```

```text
HTTP/2 200
```

## What backends speak

An upstream speaks HTTP/1.1 by default, and WebSocket upgrades work there. Set `"protocol": "h2c"` for backends that speak HTTP/2 without TLS, such as gRPC servers, or `"protocol": "h2"` for those that speak it over TLS (`https://` targets). Neither supports upgrades. See [HTTPS to the application](/configure/upstreams/#https-to-the-application).

A complete example: HTTPS with HTTP/2 to browsers, a normal backend, and a gRPC backend (the certificate files must exist):

```json
{
  "version": 1,
  "listeners": [
    {"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
    {"name": "websecure", "address": "0.0.0.0:443", "protocol": "https"}
  ],
  "certificates": [{
    "name": "site", "hosts": ["example.com"],
    "cert_path": "/etc/ployrix-gateway/tls/site.pem",
    "key_path": "/etc/ployrix-gateway/tls/site.key"
  }],
  "upstreams": [
    {"id": "web-app", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}]},
    {"id": "grpc", "tenant": "me", "protocol": "h2c", "targets": [{"address": "127.0.0.1:50051"}]}
  ],
  "routes": [
    {"id": "app", "tenant": "me", "listeners": ["websecure"], "hosts": ["example.com"],
     "action": {"type": "forward", "upstream": "web-app"}},
    {"id": "rpc", "tenant": "me", "listeners": ["websecure"], "hosts": ["rpc.example.com"],
     "action": {"type": "forward", "upstream": "grpc"}}
  ]
}
```

What this does: browsers reach `example.com` over HTTPS and use HTTP/2. gRPC clients reach `rpc.example.com` over HTTPS and the gateway talks plain HTTP/2 (h2c) to the gRPC server on port 50051. Check: `ployrix-gateway --check-config gateway.json` prints `ok (2 listeners, 2 routes, 2 upstreams, 1 certificates)`.

If a gRPC call fails with an HTTP error, the upstream is probably missing `"protocol": "h2c"`.

## HTTP/3

HTTP/3 is a build option (the `http3` feature, off by default). Build the gateway with it ([From source](/install/from-source/)), then add `http3` to an `https` listener:

```json
{"name": "websecure", "address": "0.0.0.0:443", "protocol": "https", "http3": {}}
```

| Field | Default | Meaning | If set badly |
|---|---|---|---|
| `http3` | absent | An object that turns HTTP/3 on. Only on `https` listeners. | A build without the feature refuses the document. |
| `http3.advertise_port` | the listener's port | The UDP port clients should use, when it differs (for example behind a port mapping). Not `0`. | Clients try a port nothing listens on and fall back to HTTP/2. |

Rules:

- HTTP/3 is served on the same port number over UDP. Open `443/udp` in your firewall.
- HTTPS responses on TCP advertise it with an `Alt-Svc` header, so browsers learn they may switch.
- A client that cannot use HTTP/3 keeps using HTTP/2. Nothing breaks.

## Raw TCP and TLS passthrough

Some traffic is not HTTP: a database, a message queue, or TLS you want to end at the backend (the gateway then cannot read it). A `tcp` listener with `tcp_routes` forwards bytes unread.

```json
{
  "version": 1,
  "listeners": [
    {"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
    {"name": "db-in", "address": "0.0.0.0:5432", "protocol": "tcp"}
  ],
  "upstreams": [{"id": "db", "tenant": "me", "targets": [{"address": "10.0.0.9:5432"}]}],
  "tcp_routes": [{"id": "db", "tenant": "me", "listeners": ["db-in"], "upstream": "db",
                  "idle_timeout_seconds": 3600}]
}
```

What this does: every connection to port 5432 is sent to `10.0.0.9:5432`, byte for byte. Check: `ok (2 listeners, 1 routes, 1 upstreams, 0 certificates)`.

| Field | Default | Meaning | If set badly |
|---|---|---|---|
| `id`, `tenant` | required | Names, unique among TCP routes. | |
| `listeners` | required | At least one existing `tcp` listener. | An HTTP route cannot attach to a `tcp` listener and the reverse. |
| `upstream` | required | An upstream of the same tenant. | |
| `sni` | `[]` | TLS server names read from the first bytes of the connection, to pick a route. At most 256. | Empty is the catch-all for the listener. Each name (and the catch-all) may be taken by one route per listener. |
| `send_proxy_protocol` | none | `v1` or `v2`: tells the backend who the client is. | The backend must understand it, or it sees garbage. |
| `idle_timeout_seconds` | `3600` | 1 to 86,400. Closes the connection after this long without a byte either way. | Too low cuts quiet database connections. |

With `sni` names, the gateway reads the TLS ClientHello to pick the route and **never ends that TLS**:

```json
{"id": "db", "tenant": "me", "listeners": ["db-in"], "sni": ["db.example.com"], "upstream": "db"}
```

Connections on such a listener must start with a TLS ClientHello. Raw TCP is not protected by the HTTP middlewares: use a firewall, or backend authentication.

## If it does not work

| Symptom | Likely cause |
|---|---|
| gRPC calls fail | The upstream lacks `"protocol": "h2c"`, or the backend speaks TLS: then use `"protocol": "h2"` and an `https://` target. |
| HTTP/3 never used | The build lacks the feature, `443/udp` is closed, or the client has not yet seen `Alt-Svc`. |
| A TCP route is refused | Its listener is not of protocol `tcp`, or two routes claim the same SNI name. |
