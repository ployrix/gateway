---
title: Put a site behind HTTPS
description: Serve a site over HTTPS with a free Let's Encrypt certificate that the gateway gets and renews by itself.
---

In this guide you put one site, `example.com`, on the internet with HTTPS. The gateway gets a free certificate from Let's Encrypt, renews it before it expires, sends visitors from `http://` to `https://`, and forwards the traffic to your application.

You need a server where the gateway is installed ([Install on a server](/guides/install-server/)), a domain name, and an application listening on a private port. In this guide the application listens on `127.0.0.1:8080` and the domain is `example.com`. Replace both with yours. If a word is new, see [Concepts](/start/concepts/#acme-http-01-dns-01-and-wildcards).

## What you need first

1. **DNS.** The records for `example.com` and `www.example.com` (type `A`, and `AAAA` if you use IPv6) must point at this server's public address. The authority checks this over the internet. Check it from another machine: `dig +short example.com`.
2. **Ports.** Ports 80 and 443 must be reachable from the internet. Port 80 is needed even if you only want HTTPS: the authority fetches its challenge there. If you use a firewall, allow both (for example `sudo ufw allow 80/tcp` and `sudo ufw allow 443/tcp`). The installer never changes your firewall.
3. **A working application** on a private address. Test it: `curl -i http://127.0.0.1:8080/`.

## 1. Try with the staging authority first

Let's Encrypt allows only a limited number of certificates per name per week. If you make a mistake and retry many times, you can lock yourself out for a while. Use the staging authority while you test: it has generous limits and issues certificates that browsers do not trust. Once everything works, you switch to the real one in step 6.

## 2. Write the configuration

This is a complete `gateway.json`, set up for the staging authority:

```json
{
  "version": 1,
  "listeners": [
    {"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
    {"name": "websecure", "address": "0.0.0.0:443", "protocol": "https"}
  ],
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}]}],
  "routes": [
    {"id": "to-https", "tenant": "me", "listeners": ["web"],
     "hosts": ["example.com", "www.example.com"], "action": {"type": "redirect_https"}},
    {"id": "site", "tenant": "me", "listeners": ["websecure"],
     "hosts": ["example.com", "www.example.com"],
     "action": {"type": "forward", "upstream": "app"}}
  ],
  "acme": {
    "directory_url": "https://acme-staging-v02.api.letsencrypt.org/directory",
    "agree_to_terms": true,
    "contact": ["mailto:ops@example.com"],
    "storage_dir": "/var/lib/ployrix-gateway/acme",
    "certificates": [{"name": "site", "hosts": ["example.com", "www.example.com"]}]
  }
}
```

What each part does:

- Two listeners: `web` on port 80 for plain HTTP, and `websecure` on port 443 for HTTPS.
- The upstream `app` is your application.
- The route `to-https` catches every plain-HTTP request for your two names and sends it to HTTPS. The gateway answers the authority's challenge itself, so the redirect does not get in its way.
- The route `site` forwards HTTPS requests to your application.
- `acme` tells the gateway to get one certificate named `site`, valid for both names. `agree_to_terms` must be `true`: it means you accept Let's Encrypt's subscriber agreement. `contact` is where Let's Encrypt can write if something is wrong. `storage_dir` is where the account key and the certificate are kept.

Replace `example.com`, `www.example.com`, `ops@example.com` and the target address.

If you installed in headless mode, the installer already created `/etc/ployrix-gateway/gateway.json` with the listener `web`. Keep it, add `websecure` and the rest.

## 3. Check the file

```bash
ployrix-gateway --check-config gateway.json
```

Expected output:

```text
gateway.json: ok (2 listeners, 2 routes, 1 upstreams, 0 certificates)
```

ACME certificates do not exist yet, so the count of certificates is `0`. A problem prints a path, for example `routes[1].action.upstream: unknown upstream 'app'`.

## 4. Apply it

**Headless mode:**

```bash
sudo cp gateway.json /etc/ployrix-gateway/gateway.json
sudo systemctl reload ployrix-gateway
```

**Panel or terminal mode:** use the CLI (see [Use the CLI with an API token](/guides/cli-token/)):

```bash
ployrix-gateway config apply gateway.json --dry-run
ployrix-gateway config apply gateway.json
```

The `--dry-run` form shows what would change and applies nothing. Without a token on a server in terminal mode, `sudo ployrix-gateway config apply gateway.json` works as is.

Watch the log while the gateway asks for the certificate:

```bash
sudo journalctl -u ployrix-gateway -f
```

## 5. Check the result

Plain HTTP must redirect:

```bash
curl -i http://example.com/
```

Expected output (the first lines):

```text
HTTP/1.1 308 Permanent Redirect
location: https://example.com/
```

With the staging authority, `https://` shows a certificate warning in the browser, and `curl` refuses unless you pass `-k`. That is expected:

```bash
curl -ik https://example.com/
```

Look at the certificate list. With the panel or terminal mode:

```bash
ployrix-gateway certificate list
```

It shows each certificate, its source, its state, the days left and a problem if there is one. Without the panel, ask the admin API over its socket:

```bash
sudo curl --unix-socket /run/ployrix-gateway/admin.sock \
  -H "Authorization: Bearer $(sudo cat /etc/ployrix-gateway/admin-token)" \
  http://localhost/certificates
```

## 6. Switch to the real authority

When the staging certificate works, change `directory_url` to `https://acme-v02.api.letsencrypt.org/directory` and apply again (step 4). The gateway orders a new certificate from the production directory at once and keeps serving the staging one until it is issued. Until then `certificate list` shows the certificate as `reorder pending`, with the directory it was issued by. Browsers trust the new one.

## If it does not work

| Symptom | Likely cause | What to do |
|---|---|---|
| The certificate never appears and the state is `failing`. | DNS does not point here, or port 80 is closed from the internet. | Check `dig +short example.com` and test port 80 from another machine. |
| Port 80 or 443 is in use. | Another web server holds it. | `sudo ss -ltnp 'sport = :80'` shows who. Stop it. |
| `an https listener needs at least one certificate` | An `https` listener but no `certificates` or `acme.certificates`. | Add the `acme` section. |
| The browser warns after switching to the real authority. | The old staging certificate is still served, because the order failed. | Look at the certificate list and the log for the reason. |

The gateway retries a failed order after 5 minutes, then waits longer each time, up to 24 hours. To retry at once: `ployrix-gateway certificate renew site`, or `POST /acme/renew/site` on the admin API. More in [Troubleshooting](/operate/troubleshooting/#https-and-certificates).

## Without a file: one line

For a quick test you can skip the file:

```bash
sudo ployrix-gateway --proxy example.com=127.0.0.1:8080 --email ops@example.com --acme-staging
```

Remove `--acme-staging` to use the real authority. Add `--print-config` to print the document these flags make, and keep it as a starting file.

## Next

- [Add a second site](/guides/add-second-site/)
- [Redirect www and HTTP](/guides/redirects/)
- [TLS and ACME](/configure/tls-acme/), for wildcards and your own certificates.
