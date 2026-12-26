---
title: FAQ
description: Short answers to the questions new users ask most often.
---

## Basics

### Do I need a domain name?

Not to try it. The [quick start](/start/quick-start/) works on `localhost`. For HTTPS from Let's Encrypt you need a real domain whose DNS points at your server.

### What does the gateway do that my application does not?

It sits in front of your applications. It accepts connections, handles HTTPS, picks the right application by host name and path, and can limit, cache or refuse requests before your application sees them. Read [What is Ployrix Gateway](/start/what-is-it/) and [How a request travels](/start/request-flow/).

### Is it free?

Yes. It is open source under the Apache License 2.0.

### Which systems does it run on?

The installer supports Linux on x86_64 and aarch64 with systemd. There is also a container image and you can build it from source. See [Installation](/install/).

## Configuration

### Where is the configuration file?

With the installer in headless mode: `/etc/ployrix-gateway/gateway.json`. In panel and terminal mode the configuration lives in the panel's database, with a history, and you change it through the panel, the terminal UI or the CLI. You can always export the running one: `ployrix-gateway config export`.

### How do I check a file without applying it?

`ployrix-gateway --check-config gateway.json`. It prints `ok` or the path of the first problems.

### Does a reload drop connections?

A reload with `systemctl reload ployrix-gateway` (which sends `SIGHUP`) re-reads the file. If the file is invalid, the gateway logs `reload skipped; previous configuration stays live` and keeps the old configuration. A restart is different: it closes the listening sockets for the moment the new process needs to start.

### What is a tenant? Do I need more than one?

A tenant is a name that groups routes and upstreams. If you are the only user, use the same name (for example `me`) everywhere. See [Concepts](/start/concepts/#tenant).

### Why is there no default route or catch-all?

A request whose host and path match no route gets `404`. That is on purpose: nothing is served that you did not write.

## HTTPS

### Why must port 80 be open when I only want HTTPS?

Let's Encrypt checks your server with an HTTP request on port 80 (the HTTP-01 challenge). If port 80 cannot be open, set `"challenge": "tls-alpn-01"` on the certificate: the check then happens on port 443. Wildcard certificates use the DNS-01 challenge instead. See [TLS and ACME](/configure/tls-acme/).

### How often are certificates renewed?

The gateway renews a certificate when about 30 days are left (`renew_before_days`), and one that lives less than twice that long at half its lifetime. A failed order is retried by itself.

### Can I use my own certificate?

Yes. Put the files on disk and list them under `certificates`. See [TLS and ACME](/configure/tls-acme/).

## Running it

### Where are the logs?

With the installer, what the gateway itself says is in the system journal (`sudo journalctl -u ployrix-gateway -f`), and the requests are in `/var/log/ployrix-gateway/access.log`. In a container both are in `docker logs`. See [Logs, metrics and tracing](/operate/observability/).

### How do I know which version runs?

`ployrix-gateway --version`.

### How do I go back after a bad change?

In the panel, History. In the CLI, `ployrix-gateway config rollback <version> --yes`. In the terminal UI, `Z` right after a change or `R` on the History screen. See [Update and roll back](/manage/updates/).

### Can I run it behind a load balancer or CDN?

Yes. Put the balancer's addresses in the listener's `trusted_proxies` so the gateway uses the client address the balancer forwards. See [Security settings](/configure/security/#trusted-proxies).

### Is the panel reachable from the internet?

By default it listens on `127.0.0.1:9443` only. Reach it with `ssh -L 9443:127.0.0.1:9443 server`, or give it a host name and certificate during installation.

### How do I reset a forgotten password or two-factor device?

On the server: `sudo ployrix-gateway-admin user reset-password <email> --data-dir /var/lib/ployrix-gateway-admin` and `user reset-2fa <email>`.

## Safety

### How do I know the installer is genuine?

The release is signed. The installer and the one-line script verify an Ed25519 signature of the release's manifest and the SHA-256 of every program before anything runs. See [Installation](/install/#verify-the-release).

### Does the installer change my firewall?

Never. It shows the commands you may run yourself.

### Where do I report a security problem?

See [Security policy](/develop/security-policy/).

More answers: [Troubleshooting](/operate/troubleshooting/) and the [Glossary](/reference/glossary/).
