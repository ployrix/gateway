---
title: HTTP/2 and HTTP/3
description: "Which protocols clients and backends speak, how to turn on HTTP/3, how to reach gRPC backends, and how to forward TCP and UDP services, with TLS ended at the gateway or passed through."
---

A protocol is the language a client and a server use to talk. Browsers speak HTTP/1.1, HTTP/2 and, increasingly, HTTP/3. Your backends may speak something else, such as gRPC (which runs on HTTP/2). The gateway sits between them and translates, so each side uses what suits it.

Read this page to know which protocols work without setup, how to switch on HTTP/3, how to reach a gRPC backend, and how to forward traffic the gateway should not read at all (databases, or TLS you want to end elsewhere). At the end you will have a configuration that serves HTTPS with HTTP/2, reaches a gRPC backend, and forwards raw TCP.

## What clients speak

| Listener | Protocols | What you must do |
|---|---|---|
| `http` | HTTP/1.1, and h2c (HTTP/2 without TLS) when the client knows the server speaks it. | Nothing. |
| `https` | TLS with ALPN `h2` and `http/1.1`. The browser and gateway agree on HTTP/2 when both can. | Nothing. A certificate is needed. |
| `https` with `http3` | Also HTTP/3 over QUIC on the same port number, over UDP. | Add the `http3` object, open `443/udp`. |

One HTTP/2 connection carries at most 100 requests at once. Check what a client negotiated:

```bash
curl -skI --resolve example.com:443:127.0.0.1 https://example.com/ | head -1
```

```text
HTTP/2 200
```

## What backends speak

An upstream speaks HTTP/1.1 by default, and WebSocket upgrades work there. Set `"protocol": "h2c"` for backends that speak HTTP/2 without TLS, such as gRPC servers, or `"protocol": "h2"` for those that speak it over TLS (`https://` targets). Neither supports upgrades. Stay with HTTP/1.1 unless the application needs HTTP/2, as gRPC does. Browsers get HTTP/2 from the gateway either way, and between the gateway and the application HTTP/2 only costs more memory and processor time. See [HTTPS to the application](/configure/upstreams/#https-to-the-application).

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

## gRPC from a browser (gRPC-Web)

A script in a browser cannot speak gRPC. It speaks **gRPC-Web**, a form of it made for browsers. The gateway translates between the two by itself, for every upstream with `"protocol": "h2c"` or `"h2"`. There is nothing to turn on, and you need no extra proxy.

When the page and the gRPC server have different names (`app.example.com` calls `rpc.example.com`), the browser also asks for permission. Give it with `cors` on the route:

```json
{"id": "rpc", "tenant": "me", "listeners": ["websecure"], "hosts": ["rpc.example.com"],
 "middlewares": {"cors": {
   "allow_origins": ["https://app.example.com"],
   "allow_methods": ["POST"],
   "allow_headers": ["content-type", "x-grpc-web", "x-user-agent", "grpc-timeout", "authorization"]
 }},
 "action": {"type": "forward", "upstream": "grpc"}}
```

- Add the names of your own metadata to `allow_headers`, and to `expose_headers` those the script reads from the answer. How a call ended (`grpc-status`, `grpc-message`) needs no entry: it is part of the answer.
- Both forms work: binary (`application/grpc-web+proto`) and text (`application/grpc-web-text`). Streams from the server arrive message by message. A browser cannot stream to the server; that is a limit of gRPC-Web.
- An upstream with `"protocol": "http1"` gets the calls as they came, for a server that speaks gRPC-Web itself.
- A web application firewall on the route sees what the browser sent. In the text form that is base64.

## HTTP/3

HTTP/3 is in the released programs and images and is turned on for each listener. Add `http3` to an `https` listener:

```json
{"name": "websecure", "address": "0.0.0.0:443", "protocol": "https", "http3": {}}
```

| Field | Default | Meaning | If set badly |
|---|---|---|---|
| `http3` | absent | An object that turns HTTP/3 on. Only on `https` listeners. | Your own build without the `http3` feature refuses the document. |
| `http3.advertise_port` | the listener's port | The UDP port clients should use, when it differs (for example behind a port mapping). Not `0`. | Clients try a port nothing listens on and fall back to HTTP/2. |

Rules:

- HTTP/3 is served on the same port number over UDP. Open `443/udp` in your firewall.
- HTTPS responses on TCP advertise it with an `Alt-Svc` header, so browsers learn they may switch.
- A client that cannot use HTTP/3 keeps using HTTP/2. Nothing breaks.

## TCP services

Some traffic is not HTTP: a database, a message queue, or TLS you want to end at the backend (the gateway then cannot read it). A `tcp` listener with `tcp_routes` forwards the bytes of a connection.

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
| `tls` | none | `{}` ends TLS at the gateway, see below. `alpn` in it lists the protocol names the backend speaks. | |
| `send_proxy_protocol` | none | `v1` or `v2`: tells the backend who the client is. | The backend must understand it, or it sees garbage. |
| `idle_timeout_seconds` | `3600` | 1 to 86,400. Closes the connection after this long without a byte either way. | Too low cuts quiet database connections. |

### TLS passthrough

With `sni` names, the gateway reads the TLS ClientHello to pick the route. Without `tls` it **never ends that TLS**: the backend shows its own certificate.

```json
{"id": "db", "tenant": "me", "listeners": ["db-in"], "sni": ["db.example.com"], "upstream": "db"}
```

Connections on such a listener must start with a TLS ClientHello. Raw TCP is not protected by the HTTP middlewares: use a firewall, or backend authentication.

### End TLS at the gateway

A backend without TLS of its own, such as a PostgreSQL server on the same machine, can get it from the gateway:

```json
{"id": "db", "tenant": "me", "listeners": ["db-in"], "sni": ["db.example.com"],
 "upstream": "db", "tls": {"alpn": ["postgresql"]}}
```

The gateway shows the certificate of `db.example.com` (from `certificates` or ACME) and sends what was inside to the backend. Check it with a client that verifies the name:

```bash
psql "host=db.example.com user=app sslmode=verify-full sslrootcert=system"
```

- Name the protocol in `alpn` when you can. Clients that offer only another protocol are refused, so nobody can lead a browser's HTTPS request into your database. A client that offers none is served.
- PostgreSQL clients work as they are. MySQL and protocols with STARTTLS do not, because they start without TLS: pass those through to a backend that has TLS.
- With `https://` targets the gateway opens TLS of its own to the backend.
- Routes with and without `tls` can share one listener, each for its own names.

## UDP services

DNS, game servers, VoIP and WireGuard use UDP: single datagrams, no connection. A `udp` listener has one route:

```json
{
  "version": 1,
  "listeners": [
    {"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
    {"name": "game", "address": "0.0.0.0:27015", "protocol": "udp"}
  ],
  "upstreams": [{"id": "game", "tenant": "me", "targets": [{"address": "10.0.0.7:27015"}]}],
  "udp_routes": [{"id": "game", "tenant": "me", "listeners": ["game"], "upstream": "game"}]
}
```

A client keeps its target while datagrams go either way, and is forgotten after `idle_timeout_seconds` (default 60) without one. If nothing listens at a target any more, its clients move to another. For a target that hangs, give the upstream a `health_check` with the `port` of something that answers over HTTP or TCP there.

- The backend sees the gateway's address, not the client's.
- Sender addresses of datagrams can be false, and UDP has no way to tell. Clients that have not sent again after an answer are kept for 30 seconds at most and make room first. A flood of false ones can still push a real client out for a moment; its next datagram starts it again. One that keeps sending from many addresses can keep new clients out while it lasts. A quarter of `max_connections` stays free for your websites. Filter floods in front of the gateway.
- Do not offer services with large answers to small questions to the whole internet, such as an open DNS resolver: they are used to attack others.
- A target of a UDP route cannot be a client of a `udp` listener from the same address and port: the two could answer each other for ever.
- Open the port for UDP in your firewall. In Docker, publish it with `-p 27015:27015/udp`.

## If it does not work

| Symptom | Likely cause |
|---|---|
| gRPC calls fail | The upstream lacks `"protocol": "h2c"`, or the backend speaks TLS: then use `"protocol": "h2"` and an `https://` target. |
| HTTP/3 never used | The build lacks the feature, `443/udp` is closed, or the client has not yet seen `Alt-Svc`. |
| A TCP route is refused | Its listener is not of protocol `tcp`, or two routes claim the same SNI name. |
