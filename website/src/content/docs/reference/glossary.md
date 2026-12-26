---
title: Glossary
description: The words used in this guide, in plain language, in alphabetical order.
---

**ACME.** The protocol that Let's Encrypt and similar authorities use to issue certificates automatically. The gateway speaks it. See [TLS and ACME](/configure/tls-acme/).

**Admin API.** The management interface of the gateway: read the state, apply a configuration, renew certificates. On an installed gateway it listens on a Unix socket, never on a network port.

**Admin panel.** The web interface for managing the gateway, with accounts and two-factor sign-in. Panel mode installs it.

**API token.** A secret that lets a script or the CLI use the management API. It has scopes. See [Use the CLI with an API token](/guides/cli-token/).

**Backend.** The application behind the gateway. In the configuration it is an upstream.

**Burst.** In a rate limit, how many requests a client may send at once before the average rate applies.

**Cache.** Copies of responses kept by the gateway, so repeated requests need no work from your application. See [Caching](/configure/caching/).

**Certificate.** A file that proves a server is who it says it is, so browsers trust HTTPS. A private key goes with it.

**Configuration document.** The JSON file (`gateway.json`) that describes listeners, routes, upstreams and everything else. It has `"version": 1`.

**Drain.** Stopping gracefully: the gateway stops accepting new connections and waits for open ones to finish.

**Health check.** A regular request the gateway sends to a target to see if it works. A target that fails is left out until it works again.

**Host.** The domain name in a request, such as `example.com`. A route lists the hosts it serves.

**HSTS.** A header that tells browsers to use only HTTPS for your site for a given time.

**HTTP-01, TLS-ALPN-01 and DNS-01.** The three ways to prove to Let's Encrypt that you control a name. HTTP-01 answers a request on port 80. TLS-ALPN-01 answers a TLS handshake on port 443. DNS-01 sets a DNS record, and is needed for wildcard names.

**Last known good.** The most recent configuration that loaded. The gateway keeps it, and uses it when a new file is invalid.

**Listener.** An address and port where the gateway accepts connections, and the protocol it speaks there (`http` or `https`).

**Load balancing.** Sharing requests between several targets of an upstream.

**Middleware.** A step that runs on a route before the request goes to the backend: rate limit, allow list, redirect, cache, authentication. See [How a request travels](/start/request-flow/).

**Passive health.** Judging a target by the real requests that fail, as opposed to a health check.

**Path.** The part of the address after the host, such as `/api/users`.

**PROXY protocol.** A way for a load balancer to pass the real client address to the next server.

**Rate limit.** A cap on how many requests a client may send in a time. Over the cap, the answer is `429`.

**Redirect.** An answer that sends the browser to another address (`301`, `302`, `307`, `308`).

**Reload.** Applying a changed configuration without restarting the program.

**Route.** A rule: requests for these hosts and paths on these listeners get this action. See [Concepts](/start/concepts/#host-path-and-route).

**Scope.** A permission of an API token, such as `read` or `config_write`.

**SNI.** The host name a browser sends at the start of an HTTPS connection, so the gateway can choose the right certificate before it reads the request.

**Static site.** A site of plain files with no program behind it.

**Target.** One address of an upstream (`10.0.0.5:8080`).

**Tenant.** A name that groups routes, upstreams and certificates.

**TLS.** The encryption used by HTTPS.

**Upstream.** A named group of targets that routes forward to. See [Upstreams](/configure/upstreams/).

**WAF.** Web application firewall: inspects requests and refuses the ones that look like attacks. See [Turn on the WAF](/guides/waf/).

**Weight.** How big a share of requests a target gets compared with the others.
