---
title: Concepts
description: The words this guide uses, each with a short definition and a small example. Read it once, come back when a word is new.
---

This page explains the words you will meet in the rest of the guide: listener, route, upstream, target, tenant, middleware, health check, certificate, ACME, WAF, admin token and more. Each one has a short definition and a small example.

You do not need to remember them all. Other pages link back here the first time they use a word. When you finish this page you will be able to read a `gateway.json` file and say what each part does.

If you have never used a reverse proxy: it is a program that sits between the internet and your applications. Visitors talk to the proxy. The proxy talks to your applications. Your applications can stay on a private port, with no certificate and no public address.

## The configuration document

The gateway is configured with one JSON document, usually a file called `gateway.json`. It lists everything the gateway does: where it listens, which sites it knows, where the traffic goes.

- `version` must be `1`.
- Unknown fields are rejected. A misspelled key is an error. It is never ignored.
- Names (`name`, `id`, `tenant`) use 1 to 128 characters of `a-z`, `0-9`, `.`, `_` and `-`. They start with a letter or a digit. Upper case letters are not allowed.
- The gateway checks the whole document before it uses it. If anything is wrong, nothing changes and traffic keeps flowing on the old configuration.

A complete document, as small as it can be:

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "backend:80"}]}],
  "routes": [{"id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["*"],
              "action": {"type": "forward", "upstream": "app"}}]
}
```

What this does: the gateway accepts plain HTTP on port 80 (the listener `web`). Every request, for any host name (`"*"`), is sent to the group of backends called `app` (the route `site`). The group has one backend, `backend:80`. The next sections explain each word.

## Listener

A listener is a socket the gateway accepts connections on: an address and a port, plus the kind of traffic it expects.

```json
{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}
```

| Field | Meaning | Values |
|---|---|---|
| `name` | The name routes use to refer to it. | A name as above. |
| `address` | IP address and port. `0.0.0.0` means "every IPv4 address of this machine". | `ip:port`, for example `0.0.0.0:443` |
| `protocol` | What the listener speaks. | `http` (plain), `https` (TLS), `tcp` (other services), `udp` (datagrams) |

An `https` listener ends TLS: it decrypts the traffic and picks a certificate by SNI (see [Certificate, SNI and TLS](#certificate-sni-and-tls)). A `tcp` listener is for services that do not speak HTTP, such as databases, a `udp` listener for those that use datagrams, such as DNS. If another program already uses the port, the gateway cannot bind it and refuses the configuration: see [Troubleshooting](/operate/troubleshooting/).

## Host, path and route

A request has a **host** (the site name the visitor typed, such as `example.com`) and a **path** (the part after it, such as `/blog/1`). A route says: for requests with this host and path, do this.

```json
{"id": "api", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
 "path_prefix": "/api", "action": {"type": "forward", "upstream": "api"}}
```

A route names:

- the `listeners` it applies to,
- the `hosts` it matches: an exact name (`example.com`), a one-level wildcard (`*.example.com`), or `*` for every host that no other route takes,
- optionally a `path_prefix` (default `/`),
- an `action`: what to do. The main ones are `forward` (send to an upstream), `redirect_https`, `redirect` (to one fixed address), `respond` (a fixed status), `static` (files from a folder), `php` and `ai`.

If several routes could match, the most specific one wins. See [Routing](/configure/routing/).

## Upstream and target

An **upstream** is a group of backends that can answer the same requests. A **target** is one backend in that group: an address such as `10.0.0.5:8080`, or a name such as `backend:80`.

```json
{"id": "app", "tenant": "me",
 "targets": [{"address": "10.0.0.5:8080", "weight": 2}, {"address": "10.0.0.6:8080"}]}
```

A route with a `forward` action names one upstream. When the upstream has several targets the gateway shares the requests among them. This is **load balancing**. `weight` says how big a share a target gets. See [Upstreams](/configure/upstreams/).

## Health check

A health check asks a target "are you alive?" so the gateway stops sending requests to one that is not.

- An **active** health check is a request the gateway sends on a timer, for example `GET /health` every 5 seconds. A target gets traffic only after it passed.
- A **passive** health setting (`passive_health`) watches real requests. A target that fails several times in a row is left out for a while.

```json
"health_check": {"path": "/health"}
```

## Tenant

Every route and upstream has a `tenant`. A route may only forward to an upstream of its own tenant. A host name belongs to one tenant. This keeps teams apart when many of them share one gateway. If you are the only user, use one name such as `me` everywhere.

## Middleware

A middleware is a check or a change that runs on a route: an IP allow list, a rate limit, headers, compression, a cache, a login guard, authentication. They live under a route's `middlewares` key and run in a fixed order: see [How a request travels](/start/request-flow/).

```json
"middlewares": {"rate_limit": {"average": 20, "burst": 40}}
```

## Certificate, SNI and TLS

TLS is what makes `https://` safe: it encrypts the traffic and proves that the site is the one it says it is. The proof is a **certificate**: a file that says "this key belongs to `example.com`", signed by an authority the browser trusts. The matching **private key** is a second file and must stay secret.

One server often holds several sites. The browser therefore tells the server which name it wants at the start of the connection. This is **SNI** (Server Name Indication). The gateway uses it to pick the right certificate.

You can give the gateway certificate files (`certificates`), or let it get certificates itself (`acme`).

## ACME, HTTP-01, DNS-01 and wildcards

**ACME** is the protocol that certificate authorities such as Let's Encrypt use to issue certificates automatically. The gateway speaks it. You say which names you want, and the gateway gets and renews the certificates.

The authority must first see that you control the name. It sets a challenge:

- **HTTP-01**: the authority fetches a small file from your site over plain HTTP. The gateway answers on an `http` listener. This needs port 80 reachable from the internet and public DNS that points at the gateway. It cannot issue wildcards.
- **TLS-ALPN-01**: the authority opens a TLS connection to port 443 and the gateway answers in the handshake. This is for servers whose port 80 is closed. It cannot issue wildcards.
- **DNS-01**: the gateway publishes a TXT record in the name's DNS zone, through your DNS provider's API. It works behind a firewall and is the way to get a **wildcard** certificate (`*.example.com`, valid for every one-level subdomain).

```json
"certificates": [{"name": "site", "hosts": ["example.com", "*.example.com"], "challenge": "dns-01"}]
```

See [TLS and ACME](/configure/tls-acme/).

## Web application firewall (WAF)

A WAF reads requests and blocks the ones that look like attacks, for example SQL injection. The gateway does not inspect requests itself. A route with a `waf` policy is sent through a separate WAF program (an OWASP Core Rule Set engine) that runs next to the gateway. Routes without a policy are not touched. See [Turn on the WAF](/guides/waf/).

## Admin API, admin token and panel

The gateway has a small **admin API**: a local HTTP interface to read the status and to replace the configuration. By default it listens on `127.0.0.1:9901`. Most of its endpoints need an **admin token**: a long secret (at least 32 characters) kept in a file. You send it as `Authorization: Bearer <token>`. See [The admin API listener](/manage/admin-api/).

The **admin panel** is a separate program, `ployrix-gateway-admin`, with a web interface. It keeps every applied document as a numbered version, so you can compare and roll back. The installer sets it up in panel mode.

## Roles, API tokens and scopes

In the panel every person has an account with a **role**:

| Role | In short |
|---|---|
| Viewer | Reads. |
| Operator | Reads and changes routes, upstreams, middlewares and certificates, and watches live requests. |
| Administrator | Also manages accounts and settings, and reads the audit log. |
| Owner | Everything, including backups. |

An **API token** lets a script act for an account. A **scope** is one permission on a token: `read`, `config_write`, `certificates`, `users`, `settings`, `backups`, `audit` or `requests`. A token gets only the scopes you give it. See [The admin panel](/manage/admin-panel/) and [Use the CLI with an API token](/guides/cli-token/).

## Configuration versions and last known good

With the panel, every applied document is saved as a numbered **version**. You can compare two versions and roll back to an older one. The gateway also keeps its own copy of the last valid document in its state directory (`last-known-good.json`). If the file is broken when the gateway starts, it uses that copy.

## Release key and signature

Every release is signed. The release's `manifest.json` lists each program with its SHA-256 hash, and `manifest.json.sig` is an Ed25519 signature over it. The **release key** is the public key that checks the signature. The installer has it built in and refuses anything it did not sign. See [Installation](/install/).

## Reload, drain and state directory

- **Reload** (`SIGHUP`, or `systemctl reload ployrix-gateway`): the gateway re-reads its file and switches to it without dropping connections.
- **Drain**: on `SIGTERM` the gateway stops accepting new connections and waits for open ones to finish, up to `--drain-seconds` (default 30).
- **State directory** (`--state-dir`): where the gateway keeps `last-known-good.json`. ACME accounts and certificates go to the `storage_dir` of the `acme` section.

## Where next

- See how the pieces work together: [How a request travels](/start/request-flow/).
- Try it: [Quick start](/start/quick-start/).
- A word you cannot find here: [Glossary](/reference/glossary/).
