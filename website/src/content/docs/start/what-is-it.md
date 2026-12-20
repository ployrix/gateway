---
title: What is Ployrix Gateway
description: What a reverse proxy is, when you need one, and what Ployrix Gateway does and does not do.
---

Ployrix Gateway is a reverse proxy. It sits in front of your web applications. Visitors connect to the gateway, and the gateway forwards each request to the right application. It also handles HTTPS for you, including getting and renewing the certificates.

You need a reverse proxy when you want more than one site on one server, when you want HTTPS without changing your application, or when you want to share the load between several copies of an application. At the end of this section you will know what the gateway does and what it leaves to other tools.

It is one static program written in Rust. It is licensed under Apache-2.0.

## A reverse proxy in one picture

```text
  Visitor  --https-->  GATEWAY  --http-->  your app on a private port
  (internet)           (ports 80, 443)     (for example 127.0.0.1:3000)
```

Without a proxy, every application needs its own public port, its own certificate and its own security settings. With one, the applications stay private. The gateway is the only program the internet talks to. This is also why it is called "reverse": a normal proxy works for the visitor, a reverse proxy works for the server.

## What it does

- Proxies HTTP/1.1 and HTTP/2. HTTP/3 is a build option.
- Balances the load across several copies (targets) of an application and checks that they are alive.
- Ends TLS and gets certificates from an ACME certificate authority such as Let's Encrypt. See [TLS and ACME](/configure/tls-acme/).
- Serves static files and PHP (through FastCGI).
- Caches responses, limits rates and connections, and adds security headers.
- Can read routes from Docker labels, Swarm, Consul, Nomad and the Kubernetes Gateway API.
- Exposes Prometheus metrics and JSON access logs.

## What it does not do

- It does not run your application. It forwards to it.
- It does not inspect requests for attacks by itself. A separate WAF program does that for routes you choose: see [Turn on the WAF](/guides/waf/).
- It does not change your firewall. The installer only suggests rules.

## The three programs

| Program | Purpose |
|---|---|
| `ployrix-gateway` | The proxy itself. |
| `ployrix-gateway-admin` | The admin panel, the management API and the management command line. |
| `ployrix-gateway-installer` | Installs, upgrades and removes the gateway on a Linux server. Also runs the terminal UI. |

You can run only the proxy and edit a file, or add the panel or the terminal UI to manage it with history and rollback. The installer asks which you want: see [Install on a server](/guides/install-server/).

## How configuration works

You describe the gateway in one JSON document. The gateway checks the whole document. If it is valid, the gateway replaces the running configuration in one step. If it is not valid, nothing changes and traffic keeps flowing. There is no half-applied state.

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "127.0.0.1:3000"}]}],
  "routes": [{"id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
              "action": {"type": "forward", "upstream": "app"}}]
}
```

What this does: requests for `example.com` on port 80 go to the application on `127.0.0.1:3000`. The words in it are explained in [Concepts](/start/concepts/).

## Where to go next

1. Try it in five minutes: [Quick start](/start/quick-start/).
2. Learn the words: [Concepts](/start/concepts/) and [How a request travels](/start/request-flow/).
3. Put a real site online: [Put a site behind HTTPS](/guides/https-lets-encrypt/).
4. Look up a field: [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md) on GitHub.
