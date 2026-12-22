# ADR-G0016: Client certificates on routes (mutual TLS)

**Status:** accepted, 2026-12-22. Implementation: `crates/config/src/client_certificate.rs`, `crates/gateway/src/client_cert.rs`; reference in `docs/CONFIGURATION.md`.

## Context

Only the admin connection could ask for a client certificate (ADR G0013). A site for machines or for a company's own devices could not, and the import read an NGINX server with `ssl_verify_client on` as an open one.

The usual design, a TLS setting per server name that is checked in the handshake, has a known hole: the name in the handshake and the `Host` of a request are two things. A connection opened for an unprotected name can carry requests for the protected one, over HTTP/2 even in good faith.

## Decision

A route middleware, `middlewares.client_certificate`:

1. **The route decides, for every request.** The handshake only asks for a certificate and proves that the client holds its key. Whether the certificate chains to the route's authority, is in its validity period and is meant for clients is checked when a request reaches the route, whatever name the connection was opened for.
2. **Only names that need one are asked.** A browser shows a dialog when it is asked, so handshakes for other names stay as they were. A handshake without a server name is asked if any route of the listener wants a certificate. Without such a route nothing changes for any connection.
3. **A connection that was never asked gets 421** (as does a refusal on a connection made for another name, which may have been asked for another authority's certificate) and not 403: browsers and other HTTP/2 clients then repeat the request on a connection of its own. So does one opened before the route wanted a certificate.
4. **No certificate, or one that is not accepted: 403** with the route's error page. The handshake itself does not fail, so the visitor sees a page and not a connection error.
5. **The answer is kept for a minute per connection** and authority. A certificate that expires while its connection stays open is refused at most that much later; a new document counts from the next request on.
6. **The authority is in the document, as PEM.** It is no secret. A path would have to exist on every node, be watched, and be readable by tenants' routes. A private key pasted by mistake is refused.
7. **`allow` narrows it down** to common names, alternative names or fingerprints, compared whole. No patterns.
8. **It runs after the access checks and CORS preflights and before every other kind of authentication**, which it can be combined with: a certificate for the device, a login for the person. The response cache never serves its answers to others without the check, as the check comes first; answers are stored by the rules for authenticated requests.
9. **What the application is told** is set by the gateway only after the check. The client's own copies of the two headers are always removed, also spelled with `_` or `.`, and cannot be dropped through `Connection`. The name is percent-encoded, so no name can look like two values. A certificate with no common name, or several, gives no name header.
10. **Revocation has two forms.** `deny` names certificates and works at once with any authority. `crl` holds the authority's lists; a certificate that no list covers is refused, as nothing is known of it. A list past its next update still counts, with a warning in the log: refusing everyone would turn a late list into an outage, and what it names stays revoked.
11. **Listeners must be `https` without `http3`.** Elsewhere nobody could show a certificate; the document is refused rather than the route closed.

## Not included

- OCSP and fetching revocation lists. The gateway would call an address a certificate names, and an authority that is down would decide who gets in.
- Certificates a load balancer in front has checked and passed on in a header.
- HTTP/3.
- Conversion of NGINX, Traefik and Caddy settings: they name files on that server. The import closes what they guard (403) and says so. Traefik's default TLS options, when the pasted configuration does not have them, can only be reported: closing every HTTPS router for them would make the import useless.
