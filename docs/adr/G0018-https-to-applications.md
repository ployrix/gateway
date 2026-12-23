# ADR-G0018: HTTPS to the applications (TLS on the upstream hop)

**Status:** accepted, 2026-12-23. Reference in `docs/CONFIGURATION.md`.

## Context

The gateway spoke only cleartext to the applications behind it (`http1`, `h2c`). On one host, over loopback or a Unix socket, that is right. To an application on another machine the traffic, with its cookies and credentials, crossed the network readable by anyone on the path. NGINX, Traefik and Caddy can all use HTTPS there.

Two of them make it easy to get encryption without knowing who is at the other end: NGINX does not check the application's certificate unless told to, and Traefik and Caddy have a switch that turns the check off. Such a connection is open to anyone who can stand in the middle, and looks safe.

## Decision

1. **The address says it.** A target written `https://name:port` (443 when left out) is reached over TLS. Nothing else has to be set. All targets of an upstream speak the same way; a mix is refused.
2. **The certificate is always checked:** its chain, its dates and the name. There is no setting that turns this off. By default the system's certificate authorities are trusted and the name is the one in the address; for an address that is an IP, the certificate has to name that IP.
3. **What a private application needs is stated, not skipped** (`tls` on the upstream):
   - `ca`: the authority that signed it, as PEM in the document (ADR G0016, point 6), in place of the system's.
   - `server_name`: the name to ask for and to check, when the address is not it.
   - `pins`: SHA-256 fingerprints of the certificate itself. A self-signed certificate, which no authority vouches for, is recognized by it. The pinned certificate is accepted whatever its name and dates, and no other is.
   - `client_certificate`: what the gateway shows to an application that asks (files, reloaded when they change).
4. **A connection belongs to one name.** Two targets that resolve to the same address but have different names never share a pooled connection: it was checked for one of them only. (Within one upstream they are one target, by the name written first: the gateway counts and probes an address once.)
5. **A failed handshake is a failed connect.** Nothing of the request has been sent, so it may go to the next target, counts for the passive health of this one, and ends in what a refused connection gives (`502`, or `503` when no other target is left). The log and the target's state in the panel say why (expired, unknown authority, wrong name).
6. **The connect timeout covers both** the TCP connection and the handshake.
7. **`protocol: h2` is HTTP/2 over TLS** (gRPC). `h2c` stays the cleartext one; each is refused with the other kind of address. Without either the gateway offers HTTP/1.1 only, which WebSocket needs.
8. **Health checks go the same way** as requests: over TLS, with the same checks. A target whose certificate has expired is unhealthy before a visitor finds out. They never resume a session, which would not look at the certificate again. Requests do, and what a resumed session is good for is bounded: every hour all sessions are forgotten and the next connection is checked in full.
9. **`tcp` routes refuse such an upstream.** They pass bytes on as they are; wrapping them would be a different feature.
10. **Imports turn the check on** also where the source had it off, and say so for each upstream with what to set (`ca` or `pins`) if its certificate is a private one.
11. **Who may change it.** The files of `client_certificate` are the owner's to name, and so, from then on, is where that upstream leads: its targets, its `tls` and the port of its checks. Otherwise an operator could have the gateway present the owner's certificate to another application that trusts it. An address is judged as the gateway's own parser reads it, so that it cannot mean one thing to the panel and another to the gateway.

## Consequences

- An application with an expired or wrong certificate is not reachable until that is fixed or pinned. That is the point.
- Without `https://` nothing changes, and nothing is added to the path of a cleartext request.
- TLS costs CPU on both ends. Connections are kept and reused as before, and sessions resumed, so it is paid per connection, not per request.
