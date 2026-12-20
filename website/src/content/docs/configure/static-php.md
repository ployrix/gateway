---
title: Static sites and PHP
description: Serve files from disk and run PHP through PHP-FPM, with every option, its default and what goes wrong.
---

The gateway can serve a site by itself, with no backend program: a folder of HTML, CSS, JavaScript and images (a static site), or a PHP application such as WordPress. This page covers both.

Use it for a documentation site, a single-page application, or an existing PHP site. At the end you will have a route that serves files from a folder and you will know why a file may answer `404` even though it exists. For a short walk-through see [Serve static files](/guides/static-files/).

## Static site

A static site is a route with the action `static`.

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

What this does: a request for `docs.example.com/guide/start.html` returns the file `/srv/docs/guide/start.html`. `/` returns `/srv/docs/index.html`. A path with no file returns `/index.html` with status 200 (so a single-page application can route inside the browser). Every file is sent with `Cache-Control: public, max-age=300`, so browsers keep it for five minutes.

| Field | Default | Meaning | If set badly |
|---|---|---|---|
| `root` | none, required | Absolute path of the folder. | A relative path is refused. A folder the gateway cannot read answers `404` for every file. |
| `index` | `["index.html"]` | The files tried, in order, for a directory. | |
| `fallback` | none | A file served with status 200 when nothing matches (single-page apps). Without it a miss is `404`. | With a fallback, a typo in a link shows the home page instead of `404`. |
| `cache_control` | none | The `Cache-Control` header sent with every file. | A long `max-age` on files that change means visitors see old files. |

The path in a request is joined to `root`: the request `/guide/start.html` is the file `<root>/guide/start.html`. There is no separate "prefix" to strip. If you want a site under `/docs`, put the files in a `docs` subfolder of the root.

### What can never be served

Nothing outside `root` can be reached. Neither `..` nor a symbolic link can leave it. Hidden files (a path segment starting with `.`) are never served, except `/.well-known/`. Source files, keys, databases, backups, logs and environment files are never served either. They answer `404`.

If a file exists but you get `404`, check these things in order: the file name does not start with a dot, the extension is not one of the blocked kinds, and the gateway's account can read the file and every folder above it.

### Who runs the gateway

With the installer, the gateway runs as the system account `ployrix-gateway`. That account must be able to read `root`:

```bash
sudo -u ployrix-gateway ls /srv/docs
```

If this prints `Permission denied`, change the owner or the permissions of the folder.

### Sites under `/home`

The installer's systemd unit protects home directories. A site under `/home` needs `ProtectHome=read-only` in a drop-in (`systemctl edit ployrix-gateway`).

## PHP site

PHP never runs inside the gateway. `.php` files run in PHP-FPM, a separate program that speaks FastCGI, and the gateway passes the request to it. You need PHP-FPM installed and running.

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "routes": [{
    "id": "blog", "tenant": "me", "listeners": ["web"], "hosts": ["blog.example.com"],
    "action": {"type": "php", "root": "/srv/blog", "fpm": "unix:/run/php/fpm.sock",
               "front_controller": "/index.php", "no_php_under": ["/wp-content/uploads"]}
  }]
}
```

What this does: an existing `.php` file runs in PHP-FPM. Other existing files are served as static files. Anything with no file is handled by `/index.php` (WordPress and Laravel work this way). PHP files under `/wp-content/uploads` never run, so an uploaded script cannot be executed.

| Field | Default | Meaning |
|---|---|---|
| `root` | none, required | Absolute path of the site. |
| `fpm` | none, required | `unix:/absolute/path` or `host:port` of PHP-FPM. |
| `index` | `["index.php", "index.html"]` | Files tried for a directory. |
| `front_controller` | none | The script for paths with no file. It must end with `.php`. Without it a miss is `404`. |
| `no_php_under` | none | Prefixes where `.php` files never run (uploads). |
| `timeout_ms` | `60000` | The longest wait for PHP's response headers. |
| `fpm_root` | `root` | The document root as PHP-FPM sees it, if it differs (PHP in another container). |
| `max_connections` | none | The most connections to PHP-FPM at once; at most the pool's `pm.max_children`. |
| `cache_control` | none | `Cache-Control` for static files. |

If PHP-FPM is not running, visitors get `502` or `503`. Check the socket path with `ls -l /run/php/`.

## Upload sites from the panel

In panel or terminal mode you can upload a site archive (`.tar.gz`, `.tgz`, `.tar` or `.zip`) and serve a release of it:

```bash
ployrix-gateway site list
```

The commands are `site list|upload|serve|delete`. An archive may hold only plain files and folders: links, absolute names and encrypted archives are refused. A release that a route serves cannot be deleted: serve another release first. See [MANAGE.md](https://github.com/ployrix/gateway/blob/main/docs/admin/MANAGE.md#static-sites).
