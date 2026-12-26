---
title: Turn on the WAF
description: Send chosen routes through a web application firewall, first in detect mode and then in block mode.
---

A web application firewall (WAF) reads each request and refuses the ones that look like attacks: SQL injection, script injection, path tricks. In this guide you start the WAF, send one route through it in detect mode (it only logs), look at what it finds, and then switch to block mode.

The gateway does no inspection itself. The WAF is a separate container, running OWASP Core Rule Set 4.25.2 in Coraza, beside the gateway. A route with a `waf` policy goes through it. Routes without a policy are untouched. You need Docker on the server, a working route and a pinned WAF image, `ployrix/waf:4.25.2-r1`. This is the one guide that needs a second program: read [the standalone guide](https://github.com/ployrix/gateway/blob/main/docs/STANDALONE.md) for the container's files.

## How the pieces connect

```text
client -> gateway -> WAF (127.0.0.1:18080) -> your application
```

The gateway sends a protected request to the WAF, the WAF inspects it, and the WAF forwards it to the route's upstream. Responses return the same way. The WAF listens on `127.0.0.1` only, and serves only connections from the gateway.

## 1. Start the WAF

Use the files in the repository's `deploy/waf/` folder: `compose.yaml` for Docker Compose, or `ployrix-gateway-waf.service` for systemd. Both run the image under its own account, read-only, with no extra privileges. In panel mode, the panel renders the WAF's configuration from your document and loads it for you. Start the panel with `--waf-admin-socket /run/ployrix-waf/admin.sock --waf-log /var/log/ployrix-waf/waf.log --waf-trusted-proxy 127.0.0.1`. The last option is required: the WAF refuses connections from anyone else with `421`.

## 2. Add the WAF to the document, in detect mode

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}]}],
  "waf": {"address": "127.0.0.1:18080", "health_port": 18081},
  "routes": [{
    "id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
    "waf": {"mode": "detect"},
    "action": {"type": "forward", "upstream": "app"}
  }]
}
```

What this does: the top-level `waf` says where the WAF is and where its health port is. The route's `waf` policy turns it on for this route. In `detect` mode the WAF logs what it would block and blocks nothing.

| Field | Default | Meaning |
|---|---|---|
| `waf.address` (top level) | none, required | Where the WAF listens: `ip:port` or `name:port`. Never a Unix socket. |
| `waf.health_port` | `8081` | The port of its health listener. |
| `waf.fail_mode` | `closed` | While the WAF is down: `closed` answers `503` for blocking routes, `open` sends requests to the application uninspected. Detection always fails open. |
| `waf.check_interval_ms` | `5000` | How often the gateway checks the health port. Three failed checks in a row count as down. |
| route `waf.mode` | none, required | `off` (kept in the file, no inspection), `detect` or `block`. |
| route `waf.paranoia` | CRS default | How strict the blocking rules are, 1 to 4. A higher level finds more and gives more false alarms. |
| route `waf.inbound_threshold` | `5` | Anomaly score at which a request is refused, 1 to 100. |
| route `waf.profile` | `none` | `wordpress` removes rules known to clash with WordPress. |
| route `waf.exclusions` | none | Remove a rule or a variable for a path, when a legitimate request is flagged. |

Check the file and apply it:

```bash
ployrix-gateway --check-config gateway.json
sudo systemctl reload ployrix-gateway
```

This is for a gateway that reads a file (headless mode, or one you started with `--config`). In panel and terminal mode there is no such file, and `config apply` replaces the whole configuration, your other sites included. Start from the current configuration, add the parts of this guide to it, then check and apply. On the server itself use `sudo`; from another computer the command needs an API token ([Use the CLI with an API token](/guides/cli-token/)):

```bash
ployrix-gateway config export --output running.json
# edit running.json and add the parts shown above
ployrix-gateway config validate running.json
ployrix-gateway config apply running.json --note "WAF"
```

`ployrix-gateway config history` lists the earlier versions, and `ployrix-gateway config rollback <version> --yes` brings one back.

## 3. Look at what it finds

Send an obviously bad request and a normal one:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: example.com' "http://localhost/?q=1%20union%20select%20password%20from%20users"
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: example.com' http://localhost/
```

In detect mode both are passed on. The WAF's log, `/var/log/ployrix-waf/waf.log`, names the rules that matched. In the panel, the WAF events are listed with the rule ids, the method and the path without its query. Run in detect mode for a few days with real traffic. Look for rules that flag your own users' normal requests.

## 4. Remove false alarms

If a legitimate request is flagged by a rule, remove that one rule for that place, not the whole firewall:

```json
"waf": {"mode": "detect", "exclusions": [
  {"rule_id": 942100, "path_prefix": "/search", "comment": "search box takes free text"}
]}
```

## 5. Switch to block mode

When the events show only real attacks, change `"mode": "detect"` to `"mode": "block"` and apply again. The same bad request now gets `403` with a page that carries a reference number.

## If it does not work

| Symptom | Likely cause |
|---|---|
| `503` on a protected route | The WAF is down and `fail_mode` is `closed`. Check the container and its health port. |
| `421` from the WAF | The connection did not come from the gateway's address. Set `--waf-trusted-proxy`. |
| An apply is refused with `503` | The WAF's admin socket does not answer while its health port does, so it runs an old configuration. Check the socket and its permissions. |
| Legitimate requests are blocked | Go back to `detect`, find the rule in the log, add an exclusion. |

## Next

- [Security settings](/configure/security/)
- [Doctor](/operate/doctor/)
