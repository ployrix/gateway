---
title: Put a site behind HTTPS
description: Serve a site over HTTPS with a free Let's Encrypt certificate that the gateway gets and renews by itself.
---

In this guide you put one site, `example.com`, on the internet with HTTPS. The gateway gets a free certificate from Let's Encrypt, renews it before it expires, sends visitors from `http://` to `https://`, and forwards the traffic to your application.

You need a server where the gateway is installed ([Install on a server](/guides/install-server/)), a domain name, and an application listening on a private port. In this guide the application listens on `127.0.0.1:8080` and the domain is `example.com`. Replace both with yours. If a word is new, see [Concepts](/start/concepts/#acme-http-01-dns-01-and-wildcards).

## What you need first

1. **DNS.** The records for `example.com` and `www.example.com` (type `A`, and `AAAA` if you use IPv6) must point at this server's public address. The authority checks this over the internet. Check it from another machine: `dig +short example.com`.
2. **Ports.** Ports 80 and 443 must be reachable from the internet. Port 80 is needed even if you only want HTTPS: the authority fetches its challenge there. If it cannot be opened, see [Without port 80](/configure/tls-acme/#without-port-80-tls-alpn-01). If you use a firewall, allow both (for example `sudo ufw allow 80/tcp` and `sudo ufw allow 443/tcp`). The installer never changes your firewall.
3. **A working application** on a private address. Test it: `curl -i http://127.0.0.1:8080/`.

:::tip[One form or one command]
With the panel or the terminal UI you need no configuration file. In the panel choose **Routes**, then **Add a domain**: enter `example.com` and `127.0.0.1:8080`, agree to Let's Encrypt's terms, look at the preview and apply it. The command does the same (as root on the server, or with a token):

```bash
sudo ployrix-gateway domain add example.com --target 127.0.0.1:8080 --agree-tos
```

It brings the HTTPS listener, the certificates for both names, and the redirects from HTTP and `www.`, and says when the certificate is there, and what may still keep visitors away. More in [Redirect www and HTTP](/guides/redirects/#with-the-panel-or-the-command-line). The rest of this page makes the same by hand, as you do in headless mode.
:::

## 1. Try with the staging authority first

Let's Encrypt allows only a limited number of certificates per name per week. If you make a mistake and retry many times, you can lock yourself out for a while. Use the staging authority while you test: it has generous limits and issues certificates that browsers do not trust. Once everything works, you switch to the real one in step 6.

## 2. Write the configuration

This is a complete `gateway.json`, set up for the staging authority. In panel or terminal mode you need only its parts, see [step 4](#4-apply-it):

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

**Headless mode:** if the gateway serves nothing else yet, copy the file to its place. Otherwise add its parts to the file that is there, as listed below.

```bash
sudo cp gateway.json /etc/ployrix-gateway/gateway.json
sudo systemctl reload ployrix-gateway
```

**Panel or terminal mode:** there is no such file, and `config apply` replaces the whole configuration, your other sites included. So the parts of step 2 go into what runs now:

- The upstream and the two routes.
- The listener on port 443, unless there is one. A panel with a host name on another port (such as 8443) has a listener `websecure` too. Then give yours another name, for example `https`, and put that name into the route `site`: visitors come to port 443.
- The certificate, in every case: `{"name": "site", "hosts": ["example.com", "www.example.com"]}` goes into the list `acme.certificates`. A section `acme` that is there stays as it is and only gets this entry, because other certificates, such as the panel's, come from it. If it names the real authority, your site gets its real certificate at once, and you can skip step 6. Where there is no such section, add the one of step 2.

Use the CLI, on the server with `sudo` or from elsewhere [with an API token](/guides/cli-token/):

```bash
ployrix-gateway config export --output running.json
# edit running.json and add the parts shown in step 2
ployrix-gateway config apply running.json --dry-run
ployrix-gateway config apply running.json --note "example.com"
```

The `--dry-run` form shows what would change and applies nothing: a line that starts with `-` is something that goes. A file that leaves out what leads to the panel (its routes, their listener or their certificate) is refused. `ployrix-gateway config history` lists the earlier versions, and `ployrix-gateway config rollback <version> --yes` brings one back.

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

When the staging certificate works, change `directory_url` in the same file to `https://acme-v02.api.letsencrypt.org/directory` and apply it again (step 4). The gateway orders a new certificate from the production directory at once and keeps serving the staging one until it is issued. Until then `certificate list` shows the certificate as `reorder pending`, with the directory it was issued by. Browsers trust the new one.

## If it does not work

| Symptom | Likely cause | What to do |
|---|---|---|
| The certificate never appears and the state is `failing`. | DNS does not point here, or port 80 is closed from the internet. | Check `dig +short example.com` and test port 80 from another machine. |
| Port 80 or 443 is in use. | Another web server holds it. | `sudo ss -ltnp 'sport = :80'` shows who. Stop it. |
| `an https listener needs at least one certificate` | An `https` listener but no `certificates` or `acme.certificates`. | Add the `acme` section. |
| The browser warns after switching to the real authority. | The old staging certificate is still served, because the order failed. | Look at the certificate list and the log for the reason. |

The gateway retries a failed order after 5 minutes, then waits longer each time, up to 24 hours. To retry at once: `ployrix-gateway certificate renew site`, or `POST /acme/renew/site` on the admin API. More in [Troubleshooting](/operate/troubleshooting/#https-and-certificates).

## Without a file: one line

With the panel or the terminal mode one command adds the site (put your own domain in place of `example.com`, which no authority certifies):

```bash
sudo ployrix-gateway domain add example.com --target 127.0.0.1:8080 --agree-tos
```

In headless mode the program can serve a site from its flags, for a quick test. The installed service has ports 80 and 443, so stop it first. Its sites are down until you start it again:

```bash
sudo systemctl stop ployrix-gateway
sudo ployrix-gateway --proxy example.com=127.0.0.1:8080 --email ops@example.com --acme-staging
```

If the application does not answer yet, the log says so at the start. `Ctrl+C` ends the test, and `sudo systemctl start ployrix-gateway` starts the service again. Remove `--acme-staging` to use the real authority. With `--print-config` the program does not start: it prints the document these flags make, a good start for your `gateway.json`.

## Next

- [Add a second site](/guides/add-second-site/)
- [Redirect www and HTTP](/guides/redirects/)
- [TLS and ACME](/configure/tls-acme/), for wildcards and your own certificates.
