---
title: Add a second site
description: "Serve several sites from one gateway: a new host name, a new application, and how to check that each request goes to the right place."
---

In this guide you add a second site to a gateway that already serves one. Both sites share the same ports (80 and 443). The gateway reads the host name of each request and sends it to the right application.

You need a gateway with one working site ([Put a site behind HTTPS](/guides/https-lets-encrypt/)), a second domain name that points at the same server (`shop.example.org` in this guide), and the second application running on its own private port (`127.0.0.1:9090`). Words used here: [route, host and upstream](/start/concepts/#host-path-and-route).

At the end `example.com` goes to the first application and `shop.example.org` to the second, each with its own certificate.

## 1. Point DNS at the server

Make an `A` record (and `AAAA` if you use IPv6) for `shop.example.org` with the same address as `example.com`. Check it: `dig +short shop.example.org`.

:::tip[One form or one command]
With the panel or the terminal UI you are nearly done. In the panel choose **Routes**, then **Add a domain**, or use the command (as root on the server, or with a token), then go on with [step 4](#4-test-each-site):

```bash
sudo ployrix-gateway domain add shop.example.org --target 127.0.0.1:9090
```

Steps 2 and 3 do the same by hand, as you do in headless mode.
:::

## 2. Add an upstream, a route and a certificate

Take your current `gateway.json` and add three things: a new upstream, two new routes (one for HTTP, one for HTTPS), and the new name in the `acme` section. In panel and terminal mode this command writes the current one:

```bash
ployrix-gateway config export --output gateway.json
```

This is the complete result for the two sites of this guide:

```json
{
  "version": 1,
  "listeners": [
    {"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
    {"name": "websecure", "address": "0.0.0.0:443", "protocol": "https"}
  ],
  "upstreams": [
    {"id": "app", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}]},
    {"id": "shop", "tenant": "me", "targets": [{"address": "127.0.0.1:9090"}]}
  ],
  "routes": [
    {"id": "app-http", "tenant": "me", "listeners": ["web"],
     "hosts": ["example.com", "www.example.com"], "action": {"type": "redirect_https"}},
    {"id": "app", "tenant": "me", "listeners": ["websecure"],
     "hosts": ["example.com", "www.example.com"],
     "action": {"type": "forward", "upstream": "app"}},
    {"id": "shop-http", "tenant": "me", "listeners": ["web"],
     "hosts": ["shop.example.org"], "action": {"type": "redirect_https"}},
    {"id": "shop", "tenant": "me", "listeners": ["websecure"],
     "hosts": ["shop.example.org"],
     "action": {"type": "forward", "upstream": "shop"}}
  ],
  "acme": {
    "directory_url": "https://acme-v02.api.letsencrypt.org/directory",
    "agree_to_terms": true,
    "contact": ["mailto:ops@example.com"],
    "storage_dir": "/var/lib/ployrix-gateway/acme",
    "certificates": [
      {"name": "site", "hosts": ["example.com", "www.example.com"]},
      {"name": "shop", "hosts": ["shop.example.org"]}
    ]
  }
}
```

What this does:

- Both sites share the listeners. The gateway picks the route by the host name in the request.
- Each site has its own upstream, so you can scale or restart one without touching the other.
- Each site has its own certificate (`site` and `shop`). A certificate may cover several names, as `site` does, or just one.
- Route `id`s must be unique. Reusing `app` for the second route would be refused.

Using one `tenant` for everything is fine when you are the only user. A tenant is a name that groups routes, and a host belongs to one tenant.

## 3. Check and apply

```bash
ployrix-gateway --check-config gateway.json
```

Expected output:

```text
gateway.json: ok (2 listeners, 4 routes, 2 upstreams, 0 certificates)
```

Apply it with `sudo systemctl reload ployrix-gateway` (headless mode) or `ployrix-gateway config apply gateway.json` (panel or terminal mode). The first site keeps serving while the gateway gets the new certificate.

`config apply` replaces the whole configuration with the file: everything the export had and the file has not is gone then, your other sites included. `ployrix-gateway config history` lists the earlier versions, and `ployrix-gateway config rollback <version> --yes` brings one back.

## 4. Test each site

You can test before DNS has spread by telling `curl` which address to use:

```bash
curl -i --resolve shop.example.org:443:203.0.113.10 https://shop.example.org/
curl -i --resolve example.com:443:203.0.113.10 https://example.com/
```

Use your server's address instead of `203.0.113.10`. Each command must return the right application's page. To see which route a request takes without sending it:

```bash
ployrix-gateway route explain shop.example.org /
```

## Several sites on one host name

You can also split one host name by path. For example, send `example.com/shop` to the shop application. Add `"path_prefix": "/shop"` to the route. The longest path wins when several routes match. See [Routing](/configure/routing/).

## Take a site away

One command takes away what **Add a domain** or `domain add` made. It works with the panel and with the terminal mode, and this shows what it would do:

```bash
sudo ployrix-gateway domain remove shop.example.org --dry-run
```

Without `--dry-run` it shows the same and asks before it goes on. The routes of the site go, its certificate, and the upstream that came with it. Routes and upstreams that you made yourself stay, and so do the files of a site. The other sites keep serving. At the end the command names the version that brings the site back.

If you have a route for `*.example.org` or for `*`, it answers for `shop.example.org` from then on. The command names it, and does so first when the site was closed to some visitors, by an address list or a password for example. That protection goes with the site.

A site that you made by hand goes the way it came: take its routes, its upstream and its entry in `acme.certificates` out of `gateway.json` ([step 2](#2-add-an-upstream-a-route-and-a-certificate)), then check and apply the file as in [step 3](#3-check-and-apply).

## If it does not work

| Symptom | Likely cause |
|---|---|
| `404 Not Found` with the gateway's page for the new site. | No route lists that host name, or the host is misspelled. Run `route explain`. |
| The browser shows the first site's certificate for the new site. | The certificate for the new name is not issued yet, or DNS does not point here. Check `ployrix-gateway certificate list`. |
| `--check-config` says a host belongs to another tenant. | Another tenant already has a route for that host. |
| `502` or `503` for the new site only. | The second application is not running on that port. Test with `curl http://127.0.0.1:9090/`. |

## Next

- [Load-balance two backends](/guides/load-balance/)
- [Redirect www and HTTP](/guides/redirects/)
