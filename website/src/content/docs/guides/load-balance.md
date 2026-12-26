---
title: Load-balance two backends
description: Share the requests of a site between two copies of your application, and take a dead copy out of service automatically with health checks.
---

In this guide you run two copies of an application and let the gateway share the requests between them. You also add a health check, so that when one copy stops working, the gateway stops sending requests to it and visitors do not notice.

You need a gateway with one working site and two copies of your application, for example on `10.0.0.5:8080` and `10.0.0.6:8080` (replace with yours), each with a page that answers `200` on `/health`. Words used here: [upstream, target and health check](/start/concepts/#upstream-and-target).

At the end you will know how to see which copy is healthy and how to take one out for maintenance.

## 1. Test the health page of each copy

```bash
curl -i http://10.0.0.5:8080/health
curl -i http://10.0.0.6:8080/health
```

Both must answer with a success status (`200`). The gateway counts `2xx` and `3xx` as healthy. A page that needs a login or answers `404` would make the copy look dead.

## 2. Write the configuration

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [{
    "id": "app", "tenant": "me",
    "targets": [{"address": "10.0.0.5:8080"}, {"address": "10.0.0.6:8080"}],
    "balancing": "least_connections",
    "health_check": {"path": "/health", "interval_ms": 5000, "timeout_ms": 2000,
                     "healthy_threshold": 1, "unhealthy_threshold": 2}
  }],
  "routes": [{
    "id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
    "action": {"type": "forward", "upstream": "app"}
  }]
}
```

What this does:

- Two targets share the traffic. With `least_connections`, a new request goes to the copy that has the fewest requests in progress. (`round_robin`, the default, takes turns instead and avoids a copy that is slow or fails.)
- Every 5 seconds the gateway asks each copy `GET /health` and waits at most 2 seconds. After 2 failures in a row the copy is out. After 1 success it is back.
- Besides this, without any setting, a copy that fails 5 real requests in a row (for example connection refused) is left out for 30 seconds, whatever the health check says. The last copy left is never left out this way.
- If you give one copy more power, add `"weight": 2` to its target. It then gets about twice the requests.

## 3. Check and apply

```bash
ployrix-gateway --check-config gateway.json
sudo systemctl reload ployrix-gateway
```

This is for a gateway that reads a file (headless mode, or one you started with `--config`). In panel and terminal mode there is no such file, and `config apply` replaces the whole configuration, your other sites included. Start from the current configuration, add the parts of this guide to it, then check and apply. On the server itself use `sudo`; from another computer the command needs an API token ([Use the CLI with an API token](/guides/cli-token/)):

```bash
ployrix-gateway config export --output running.json
# edit running.json and add the parts shown above
ployrix-gateway config validate running.json
ployrix-gateway config apply running.json --note "two copies"
```

`ployrix-gateway config history` lists the earlier versions, and `ployrix-gateway config rollback <version> --yes` brings one back.

## 4. See the state

```bash
ployrix-gateway upstream list
```

This prints every target of every upstream, with its health and the answers it gave, grouped by class. It needs the management API (panel or terminal mode). On the gateway's admin API the same data is at `GET /upstreams/app`. In the terminal UI it is the Upstreams screen (key `3`).

## 5. Try a failure

Stop one copy and send some requests:

```bash
for i in $(seq 1 10); do curl -s -o /dev/null -w '%{http_code} ' -H 'Host: example.com' http://localhost/; done
```

At first the gateway may still choose the stopped copy. It cannot connect to it, so nothing was sent and the request goes to the other copy. Within about 10 seconds the health check marks the stopped copy as unhealthy and all requests go to the other one. Expected output: ten times `200`.

When you start the stopped copy again, it gets traffic after its next successful check.

## Take a copy out on purpose

To update one copy without any failed request:

1. Remove its target from `gateway.json` (or set its `/health` page to fail).
2. Apply the file. The gateway sends new requests to the other copy.
3. Update the copy, then add it back.

## If every copy is down

Visitors get `503` (no target is available) or `502`. Set a `fallback` upstream (for example a page saying "we will be back") to use instead:

```json
{"id": "app", "tenant": "me", "targets": [{"address": "10.0.0.5:8080"}], "fallback": "sorry"}
```

The fallback must be an upstream of the same tenant and have no fallback of its own.

## If it does not work

| Symptom | Likely cause |
|---|---|
| Every request gets `503` right after applying. | The health path answers an error. A new target gets traffic only after it passed its checks. Test the path with `curl`. |
| All requests go to one copy. | The other copy is unhealthy. Look at `upstream list`. |
| Visitors lose their login when requests change copy. | The application keeps sessions in memory. Add `"sticky": {}` to the upstream to keep each visitor on one copy, or share the sessions. |

## Next

- [Upstreams and load balancing](/configure/upstreams/): retries, timeouts and mirroring.
- [Troubleshooting](/operate/troubleshooting/)
