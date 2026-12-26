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

`root` may be a link or have one on its way, such as the `current` link of a deployment tool (`/srv/site/current/public`). Switch the link, and the new release is served within a second, without a reload. The link must belong to root or to the account that owns the folder it leads to. Otherwise every file answers `404`, and the log says why.

### What can never be served

Nothing outside `root` can be reached. Neither `..` nor a symbolic link can leave it. Hidden files (a path segment starting with `.`) are never served, except `/.well-known/`. Source files, keys, databases, backups, logs and environment files are never served either. They answer `404`.

If a file exists but you get `404`, check these things in order: the file name does not start with a dot, the extension is not one of the blocked kinds, and the gateway's account can read the file and every folder above it.

### Who runs the gateway

With the installer, the gateway runs as the system account `ployrix-gateway`. That account must be able to read `root`:

```bash
sudo -u ployrix-gateway ls /srv/docs
```

If this prints `Permission denied`, change the owner or the permissions of the folder.

With the panel or the terminal mode you are told so. When you plan a site from a folder (`domain add`, `app setup` or a wizard), the gateway looks at it first. The plan says when the folder is missing, cannot be opened, has no start page, or has PHP in it that a static site does not run. `ployrix-gateway status` lists the folders in use that cannot be opened.

### Sites under `/home`

With the panel or the terminal mode, put a site's files under `/srv` or `/var/www`. A folder under `/home` is refused there (`is a protected location`), and no setting changes that.

In headless mode a site under `/home` is possible, but the installer's systemd unit keeps the gateway out of home directories. Allow it to read them with a drop-in: run `sudo systemctl edit ployrix-gateway`, add these lines and restart the service.

```ini
[Service]
ProtectHome=read-only
```

The gateway's account must be able to enter every folder on the way, too.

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

### Let the gateway open the socket

A PHP-FPM from a package opens its socket only for the web server of the distribution. On Debian and Ubuntu that is the group `www-data`. The gateway runs under its own account and may not open it: visitors get `502` although PHP runs and the path is right, and the log says `cannot reach PHP-FPM` with `Permission denied`.

Give the gateway's service the group of the socket:

```bash
sudo systemctl edit ployrix-gateway
```

An editor opens. Add these two lines and save:

```ini
[Service]
SupplementaryGroups=www-data
```

Then restart the service:

```bash
sudo systemctl restart ployrix-gateway
```

The gateway can now also read the files this group may read, which is why the installer does not do it by itself. Updates and repairs leave your two lines alone.

On Fedora and Red Hat the PHP pool names accounts instead of a group, and the socket belongs to `root`: add `ployrix-gateway` to `listen.acl_users` in `/etc/php-fpm.d/www.conf` and restart PHP-FPM. Do the same in the pool's file wherever `ls -l` shows a group that is not the web server's. Never give the service the group `root`: the program that faces the internet could then read every file that is open to that group.

With PHP on a port (`host:9000`) none of this is needed.

## Upload sites from the panel

In panel or terminal mode you can upload a site archive (`.tar.gz`, `.tgz`, `.tar` or `.zip`) and serve a release of it:

```bash
ployrix-gateway site list
```

The commands are `site list|upload|serve|delete`. An archive may hold only plain files and folders: links, absolute names and encrypted archives are refused. A release that a route serves cannot be deleted: serve another release first. See [MANAGE.md](https://github.com/ployrix/gateway/blob/main/docs/admin/MANAGE.md#static-sites).
