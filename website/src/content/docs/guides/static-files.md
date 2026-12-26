---
title: Serve static files
description: Serve a folder of HTML, CSS and images, or a single-page application, straight from the gateway with no backend program.
---

In this guide the gateway serves a website that is just a folder of files. There is no application behind it. You need this for a documentation site, a landing page, or the built output of a single-page application (React, Vue, Svelte and similar).

You need a gateway with a listener and a folder with your files. At the end `docs.example.com` shows the folder's `index.html`, and every other path either returns its file or falls back to your application's entry page. All options are in [Static sites and PHP](/configure/static-php/).

:::tip[Only a look]
One line serves a folder without a configuration file. Open `http://localhost:8080` after it:

```bash
ployrix-gateway --proxy :8080=./public
```

With a domain, `--proxy docs.example.com=/srv/docs` also gets the certificate.
:::

:::tip[One form or one command]
With the panel or the terminal UI, **Add a domain** takes the folder instead of an application's address, and so does the command. The site gets HTTPS too:

```bash
sudo ployrix-gateway domain add docs.example.com --target /srv/docs --agree-tos
```

The steps below make a site without HTTPS by hand, with a page for paths that match no file and a time for browsers to keep the files.
:::

## 1. Put the files in place

```bash
sudo mkdir -p /srv/docs
echo '<h1>Hello docs</h1>' | sudo tee /srv/docs/index.html
sudo chmod -R a+rX /srv/docs
```

The folder and its files must be readable by the account that runs the gateway. With the installer that account is `ployrix-gateway`. Check: `sudo -u ployrix-gateway cat /srv/docs/index.html`.

## 2. Write the configuration

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "routes": [{
    "id": "docs", "tenant": "me", "listeners": ["web"], "hosts": ["docs.example.com"],
    "action": {"type": "static", "root": "/srv/docs", "fallback": "/index.html",
               "cache_control": "public, max-age=300"}
  }]
}
```

What this does: `root` is the folder. `fallback` is the file sent (with status 200) when a path matches no file: a single-page application needs it, because its links such as `/settings` exist only in the browser. For a plain site, leave `fallback` out: a missing file then gives a real `404`. `cache_control` tells browsers to keep each file for five minutes. This example has no upstream: the gateway answers by itself.

## 3. Check and apply

```bash
ployrix-gateway --check-config gateway.json
sudo systemctl reload ployrix-gateway
```

This is for a gateway that reads a file (headless mode, or one you started with `--config`). In panel and terminal mode there is no such file, and `config apply` replaces the whole configuration, the panel's own routes included. Start from the current configuration, add the parts of this guide to it, then check and apply. On the server itself use `sudo`; from another computer the command needs an API token ([Use the CLI with an API token](/guides/cli-token/)):

```bash
ployrix-gateway config export --output running.json
# edit running.json and add the parts shown above
ployrix-gateway config validate running.json
ployrix-gateway config apply running.json --note "what you changed"
```

Expected output of the check:

```text
gateway.json: ok (1 listeners, 1 routes, 0 upstreams, 0 certificates)
```

## 4. Test

```bash
curl -i -H 'Host: docs.example.com' http://localhost/
```

Expected output (first lines and body):

```text
HTTP/1.1 200 OK
cache-control: public, max-age=300
content-type: text/html; charset=utf-8
...
<h1>Hello docs</h1>
```

Other checks:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: docs.example.com' http://localhost/.env        # 404: hidden files are never served
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: docs.example.com' http://localhost/no/such/page # 200: the fallback page
```

The content type comes from the file's extension. Nothing outside the folder can be reached, and files that start with a dot are never served (except `/.well-known/`).

## Add HTTPS

Static sites get a certificate like any other site. Add an `https` listener and the `acme` section, and use `redirect_https` on the HTTP listener. See [Put a site behind HTTPS](/guides/https-lets-encrypt/). The route that serves the files moves to the `websecure` listener.

## Update the site

For a folder, put the new files in it: the next request gets them. Write a new file beside the old one and rename it into place (`rsync` and most deploy tools do), so that nobody downloads one that is half written. For release-style deploys, upload an archive and point the route at it in one step:

```bash
ployrix-gateway site upload docs docs-2026-12-19.tar.gz
ployrix-gateway site serve docs <release> docs
```

`site list` shows the release names. Going back is `site serve` with the earlier release.

Uploads are off by default, because they let the panel write files that the gateway serves. Turn them on once, in one of three ways:

- Interactive install (panel mode): answer yes to "Static site uploads".
- Unattended install: add `"site_uploads": true` to `answers.json`.
- An existing installation (panel or terminal mode, not headless): `sudo ployrix-gateway-installer site-uploads --on`. Without a flag the command shows the setting, and `--off` turns it off.

Turning it on makes the folder `/srv/ployrix-sites` (owner `ployrix-gw-admin`, group `ployrix-gateway`, mode `2750`; the setgid bit gives everything made inside the gateway's group), starts the panel with `--sites-dir /srv/ployrix-sites` and restarts the panel. `upgrade` and `repair` keep the setting. `--off` keeps the folder and its files.

If `/srv/ployrix-sites` exists already, it is used only when it is empty or already owned by `ployrix-gw-admin`. A folder with someone else's files is refused and left as it is: move it away, or leave uploads off. An empty folder is taken over with a note, and `uninstall --purge` leaves it in place because the installer did not make it.

## If it does not work

| Symptom | Likely cause |
|---|---|
| `404` for everything | The gateway's account cannot read the folder, or `root` is wrong. |
| `404` for `/` only | There is no `index.html` in the folder. |
| An old page after you changed it | The browser keeps it for `max-age`. Lower the value, or reload with `Ctrl+Shift+R`. |
| A single-page application's deep link gives `404` | Add `"fallback": "/index.html"`. |

## Next

- [Cache responses](/guides/cache-responses/)
- [Static sites and PHP](/configure/static-php/)
