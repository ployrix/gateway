---
title: Quick start
description: Run the gateway in Docker and forward one route to one backend in about five minutes.
---

In this guide you run the gateway and a tiny test web server in Docker. The gateway forwards every request it gets to the test server. At the end you will have seen a request go through a reverse proxy, and you will know how to change the configuration and reload it.

You need Docker and a terminal. Nothing is built and nothing is installed on your system. All containers are removed in the last step.

:::tip[On a Linux server]
To install the gateway as a systemd service, with the admin panel if you want it, one command is enough:

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh
```

It downloads the latest release, verifies its signature and runs the installer. See [Install on a server](/guides/install-server/).

With the panel or the terminal mode one more command puts your first site behind HTTPS (your own domain in place of `example.com`; the target can be a folder too):

```bash
sudo ployrix-gateway domain add example.com --target 127.0.0.1:8080 --agree-tos
```

`--agree-tos` accepts Let's Encrypt's terms of service. See [Put a site behind HTTPS](/guides/https-lets-encrypt/).
:::

## 1. Get the image

Every release publishes an image for `linux/amd64` and `linux/arm64`. Replace `<version>` with a release number, for example `0.1.0-beta.2`:

```bash
docker pull ghcr.io/ployrix/gateway:<version>
```

To build the image yourself instead, see [From source](/install/from-source/).

## 2. Write the configuration

Create a file named `gateway.json` in an empty folder:

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "backend:80"}]}],
  "routes": [{"id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["*"],
              "action": {"type": "forward", "upstream": "app"}}]
}
```

What each part does (the words are explained in [Concepts](/start/concepts/)):

- The **listener** `web` accepts plain HTTP on port 80 inside the container.
- The **upstream** `app` has one **target**: a container named `backend`, port 80.
- The **route** `site` sends every host name (`"*"`) that arrives on the listener `web` to the upstream `app`.
- `tenant` is a name that ties routes and upstreams together. Use the same one everywhere (`me`).

## 3. Start a test backend and the gateway

```bash
docker network create gw-test
docker run -d --name backend --network gw-test busybox \
  sh -c 'mkdir /www && echo "Hello from the backend" > /www/index.html && httpd -f -p 80 -h /www'
docker run -d --name gateway --network gw-test -p 8080:80 --cap-add NET_BIND_SERVICE \
  -v "$PWD:/etc/ployrix-gateway:ro" \
  -v gateway-state:/var/lib/ployrix-gateway \
  ghcr.io/ployrix/gateway:<version>
```

What this does:

1. It makes a private Docker network so the two containers can reach each other by name. That is why the target `backend:80` works.
2. It starts a small web server (BusyBox `httpd`) that answers every request with a one-line page.
3. It starts the gateway. Port `8080` on your computer is connected to port 80 in the container. The folder that holds `gateway.json` is mounted read-only at the path the image reads by default. Mount the folder, not the single file: many editors save by replacing the file, and a container that has the old file mounted keeps reading the old content. The volume `gateway-state` keeps the gateway's state (the last valid configuration) when the container is recreated.

Check that the gateway is running and has applied the file:

```bash
docker logs gateway
```

You should see lines such as `listening listener=web address=0.0.0.0:80` and `configuration applied generation=1`.

## 4. Test it

```bash
curl -i http://localhost:8080/
```

Expected output (the date and the validators differ):

```text
HTTP/1.1 200 OK
date: Sat, 19 Dec 2026 10:29:42 GMT
content-length: 23
content-type: text/html
accept-ranges: bytes
last-modified: Sat, 19 Dec 2026 10:29:38 GMT
etag: "6b265c92-17"

Hello from the backend
```

The page comes from the test server, but you asked the gateway. The gateway logged the request as well:

```bash
docker logs gateway | tail -n 1
```

The line names the route (`site`), the upstream (`app`) and the target that answered.

## 5. Change the configuration

Edit `gateway.json`, for example to give the route a real host name (`"hosts": ["example.com"]`). Then tell the gateway to read it again:

```bash
docker kill -s HUP gateway
```

`SIGHUP` re-reads the file. If the new file is invalid, the gateway writes a warning to its log, `reload skipped; previous configuration stays live`, and keeps the old configuration. Nothing breaks.

With the host changed to `example.com`, a request for `localhost` matches no route and gets a `404`:

```bash
curl -i http://localhost:8080/                          # 404 Not Found
curl -i -H 'Host: example.com' http://localhost:8080/   # 200 OK
```

If you have the `ployrix-gateway` program on your machine, you can check a file before you apply it:

```bash
ployrix-gateway --check-config gateway.json
```

Expected output, with exit status `0`:

```text
gateway.json: ok (1 listeners, 1 routes, 1 upstreams, 0 certificates)
```

For a document with a mistake it prints the problem and exits with `1`, and it binds nothing and writes nothing. For example, a route that names an upstream that does not exist:

```text
gateway.json: 1 configuration error; routes[0].action.upstream: unknown upstream 'app'
```

## Clean up

```bash
docker rm -f gateway backend && docker network rm gw-test && docker volume rm gateway-state
```

## Next

- Put a real site behind HTTPS: [Put a site behind HTTPS](/guides/https-lets-encrypt/).
- Learn how a request is handled: [How a request travels](/start/request-flow/).
- Install on a real server: [Install on a server](/guides/install-server/).

:::tip[No configuration file at all]
The program can also start a site from flags: `ployrix-gateway --proxy example.com=127.0.0.1:8080 --email ops@example.com`, with your own domain in place of `example.com`. It serves `https://example.com` with a Let's Encrypt certificate and redirects port 80 to HTTPS. A folder works in place of the application: `--proxy example.com=/srv/www`. Without a domain, try `--proxy :8080=127.0.0.1:3000` or `--proxy :8080=./public` and open `http://localhost:8080`. Add `--print-config` to see the document these flags make, and use `--acme-staging` while you are only trying things.

On a server where the gateway is installed, the service has ports 80 and 443 already. With the panel or the terminal mode use the second command at the top of this page there.
:::
