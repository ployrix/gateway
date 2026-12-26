---
title: Logs, metrics and tracing
description: "See what the gateway does: the process log, the JSON access log, Prometheus metrics, the status endpoint and OpenTelemetry traces."
---

Observability means being able to see what a running program does. The gateway gives you four views: a process log (what the program itself says), an access log (one record per request), metrics (numbers you can graph and alert on) and traces (the path of one request through several systems).

Use this page when you want to answer "is it working?", "what happened to that request?" or "should I be paged?". At the end you will have a log you can read, a status check you can script and a metrics endpoint for Prometheus. All commands here ran against a real gateway.

## Process log

The process log is the program's own diary: what it listens on, configuration applied or refused, certificate problems. It goes to standard output: in the journal when systemd runs the gateway, in `docker logs` when a container does.

```bash
sudo journalctl -u ployrix-gateway -n 50 --no-pager
```

Real lines from a start:

```text
INFO ployrix_gateway::server: listening listener=web address=0.0.0.0:80 protocol=Http
INFO ployrix_gateway::control: configuration applied generation=1 revision=None
INFO ployrix_gateway: admin API listening address=0.0.0.0:9901 token=true mtls=false
```

Warnings tell you about risky setups, for example `credential file is readable by group or others; make it 0600`, or `the admin API listens on a non-loopback address without mutual TLS`.

| Setting | Default | Allowed values | What goes wrong |
|---|---|---|---|
| `--log-format` | `text` | `text`, `json` | `json` suits log shippers. A shipper that expects text will not parse it. |
| `RUST_LOG` (environment) | `info`; `info,access=off` with an access log file | A filter such as `debug`, `warn`, `info,access=off` | `debug` is noisy and slows a busy gateway. `warn` hides the `configuration applied` lines you may want when you debug a reload. |

```bash
ployrix-gateway --config gateway.json --log-format json
RUST_LOG=info,access=off ployrix-gateway --config gateway.json
```

Credentials are never written to the log.

## Access log

The access log has one line for each request. Where it is depends on how the gateway was started:

| Started | Where the requests are |
|---|---|
| By the installer | In a file of their own, `/var/log/ployrix-gateway/access.log`. The journal keeps what the gateway itself has to say. |
| By hand or in a container | In the process log: the listener, peer address, method, path (without the query string), status, route, upstream, target and duration. |

```bash
sudo tail -F /var/log/ployrix-gateway/access.log
```

To give the requests a file of their own where you start the gateway yourself, name it:

```bash
ployrix-gateway --config gateway.json --access-log-file /var/log/ployrix-gateway/access.log \
  --access-log-max-mib 100
```

The process log then has no line per request, unless you ask for both with `RUST_LOG=info`. The file has one JSON object per line. This one is for a request that could not reach its backend:

```json
{"StartUTC":"2026-12-19T10:49:12.680047561Z","RequestMethod":"GET","RequestHost":"example.com","RequestPath":"/","RequestProtocol":"HTTP/1.1","DownstreamStatus":503,"Duration":10709758,"DownstreamContentSize":24,"RequestContentSize":0,"ClientAddr":"192.168.172.1:57248","ClientHost":"192.168.172.1","ClientPort":"57248","RouterName":"site","ServiceName":"app","entryPointName":"web"}
```

| Field | Meaning |
|---|---|
| `StartUTC` | When the request started. |
| `DownstreamStatus` | The status the visitor got. Compare with the backend's own log to find who answered. |
| `Duration` | Time in nanoseconds. |
| `RouterName`, `ServiceName` | The route id and the upstream id. |
| `ClientAddr` | The client address the gateway used (see `trusted_proxies` in [Security settings](/configure/security/#trusted-proxies)). |
| `entryPointName` | The listener name. |
| `request_id` | The id on an error page of the gateway. Only there: an answer of your application has none. |

A line is written when the answer has been sent to its end, so a long download appears when it is over. A WebSocket has its line when it is opened: how long it stays open and how much goes through it are not in it. A request that nobody could read (broken headers, for example) has the method `-` and neither host nor path.

The query string is not logged, so tokens in URLs stay out of the log. If a tool needs it, for example to look for attacks, add `--access-log-query` and treat the file as a secret.

### A new file when one is full

The gateway can begin a new file by itself, so the log does not fill the disk:

| Flag | Variable | Default | Meaning |
|---|---|---|---|
| `--access-log-file <file>` | `GATEWAY_ACCESS_LOG_FILE` | none | The file. |
| `--access-log-max-mib <n>` | `GATEWAY_ACCESS_LOG_MAX_MIB` | never | Begin a new file once this one has `n` MiB. The full one becomes `access.log.1`, the one before it `access.log.2`, and so on. |
| `--access-log-keep <n>` | `GATEWAY_ACCESS_LOG_KEEP` | `5` | How many full files are kept. The oldest one goes. |

The installed service has the variables, with `100` and `5`: the log takes about 600 MiB at most. For other numbers run `sudo systemctl edit ployrix-gateway`, write what you want there, and restart the service. An update does not touch it:

```ini
[Service]
Environment=GATEWAY_ACCESS_LOG_KEEP=20
```

If you use logrotate, leave the size out. In the installed service that is `Environment=GATEWAY_ACCESS_LOG_MAX_MIB=` with nothing behind it. The gateway sees within 5 seconds that its file was moved and goes on in a new one, without a signal.

### What it needs

- **The folder** must be there, and the gateway's account must be able to write to it. Otherwise the gateway does not start and says why. The installer takes care of it.
- **A full disk** does not stop the gateway: requests are served, also after a restart, and the log goes on when there is room. Until then the first 256 KiB of lines wait (some 800), and the ones after them are lost. Those that still wait when the gateway ends are lost too. The process log says at once that the file cannot be written, and then once a minute how many lines wait and how many are missing.
- **No request waits for a log.** When more come than can be written, lines are lost, not requests. The process log says how many, once a minute at most, and the metric `gateway_log_lines_lost_total` counts them.
- **What fails every request is told ten times a minute.** While PHP-FPM, a forward-auth service, an LDAP directory or a login provider is down, each visitor would bring a warning. The first ten of a minute are written for each site or service, and the next one says in `not_logged` how many were left out. What PHP scripts write to their error output has 100 lines a minute for each site.
- **Who may read it:** the file has the addresses of your visitors. On an installed gateway only root and the gateway's account can open it, and the panel refuses a route that would serve the folder.

### Let another program read it

A log shipper with an account of its own, here `shipper`, gets access with an ACL (package `acl`). The folder needs one too, so that every new file has it. The second command is for the files that are there already; only root can see their names, hence the quotes:

```bash
sudo setfacl -m u:shipper:rx,d:u:shipper:r,d:g::- /var/log/ployrix-gateway
sudo sh -c 'setfacl -m u:shipper:r /var/log/ployrix-gateway/access.log*'
```

Giving the file to another group does not last: the next file does not have it. Do not put the account into the group `ployrix-gateway`: it could control the gateway then.

## Watch requests

When somebody says "I get an error", look at their request as it happens. Open **Live requests** in the panel, or in a terminal:

```bash
sudo ployrix-gateway traffic requests --host shop.example.com
```

Each line shows the time, the status, how long the application took to begin its answer, the visitor's address, the request and the route. For a request the gateway refused, it says which rule did it, for example `over the route's rate limit` or `on the route's deny list`.

| Show only | Option |
|---|---|
| What the gateway refused or could not deliver | `--refused` |
| One status, or a class | `--status 404`, `--status 5xx` |
| Slow answers | `--slow 500` (milliseconds) |
| One visitor, or a network | `--client 203.0.113.7`, `--client 203.0.113.0/24` |
| One route, or requests without a route | `--route shop`, `--unmatched` |
| Part of the path | `--path /api/` |
| Another gateway of this panel | `--node eu-2` |

Stop with Ctrl-C.

- You see requests from now on, not earlier ones. For those, use the access log.
- The gateway keeps nothing while nobody looks, and it never shows query strings, headers or bodies.
- The list has visitors' addresses. It needs the role Operator or higher, or a token with the scope `requests`, and the audit log says who watched.

## Status

`GET /status` on the admin API, or `ployrix-gateway status`, shows what is live. Set a name for the node with `--node-id`.

```bash
curl -s -H "Authorization: Bearer $(cat /etc/ployrix-gateway/admin-token)" http://127.0.0.1:9901/status
```

Real output (shortened):

```json
{"node_id":"edge1","generation":1,"revision":null,"applied_at_unix":1797677350,"last_rejected":null,"listeners":[{"name":"web","address":"0.0.0.0:80"}],"routes":1,"certificates":0,"upstreams":[{"id":"app","targets":[{"address":"127.0.0.1:9","healthy":true,"responses":{"1xx":0,"2xx":0,"3xx":0,"4xx":0,"5xx":0}}]}],"open_connections":0}
```

`generation` goes up with every applied configuration. `last_rejected` explains the last configuration the gateway refused. Without the token you get `401`. On an installed gateway the admin API is a socket: add `--unix-socket /run/ployrix-gateway/admin.sock` to `curl` and use the host `http://localhost`.

## Health endpoints

Three endpoints answer without a token, on every address the admin listener uses:

| Endpoint | Answer | Use it for |
|---|---|---|
| `/healthz` | `ok` | "Is the process alive?" Restart if it fails. |
| `/readyz` | `ready` once a configuration is applied, else `503` | "May I send traffic?" Use it in a load balancer. |
| `/metrics` | Prometheus text | Scraping. |

Do not publish the admin port to the internet.

## Metrics

Prometheus metrics are on the admin listener:

```bash
curl -s http://127.0.0.1:9901/metrics | head
```

Real examples:

```text
gateway_requests_total{listener="web",route="site",code="5xx"} 1
gateway_request_duration_seconds_bucket{le="0.0005",listener="web",route="none"} 0
```

The base metrics are `gateway_requests` (by listener, route and status class), `gateway_request_duration_seconds` (a histogram), `gateway_upstream_errors`, `gateway_upstream_target_healthy`, `gateway_connections_active`, `gateway_config_reloads`, `gateway_config_generation` and the memory gauges. More appear when a feature is used (ACME, WAF, cache, countries, networks, blocklist). Label values come only from your configuration, never from request data, so an attacker cannot make the number of series grow. `route="none"` counts requests that matched no route.

Counters worth alerting on:

| Metric | Meaning |
|---|---|
| `gateway_requests_total` with `code="5xx"` | Errors the visitors see. Alert on the rate. |
| `gateway_overload_rejections_total` | Requests refused by overload limits, by `kind`. |
| `gateway_upstream_errors_total` | Upstream errors by `kind` (for example `timeout`). |
| `gateway_upstream_target_healthy` | `0` for a target that failed its health check. |
| `gateway_acme_certificate_failing` | `1` when a certificate order is failing. |
| `gateway_certificate_file_reloads_total` | Certificate file reloads, `reloaded` or `refused`. |
| `gateway_memory_shedding` | `1` while memory shedding is active. |
| `gateway_log_lines_lost_total` | Lines missing from a log, by `log` (`access`, `process`) and `reason`: `queue_full` (more came than could be written) or `write_failed` (a full disk, for example). |

A minimal Prometheus job (a gateway with a TCP admin listener on loopback):

```yaml
scrape_configs:
  - job_name: ployrix-gateway
    static_configs:
      - targets: ["127.0.0.1:9901"]
```

With the installer the admin API has no TCP port, so there is nothing for Prometheus to reach. Start the gateway with an extra loopback address if you want to scrape it from the same machine, or use a local exporter that reads the socket.

## Tracing

A trace follows one request across several systems, for example the gateway, your application and a database. Trace export is in the released programs, off until you name a collector, and sends OTLP over HTTP:

```bash
ployrix-gateway --config gateway.json \
  --otlp-endpoint http://collector:4318/v1/traces --otlp-sample 0.1
```

| Flag | Default | Meaning |
|---|---|---|
| `--otlp-endpoint <url>` | off | Where to send traces. |
| `--otlp-sample <ratio>` | `1` | Share of new traces recorded, 0 to 1. `0.1` is one in ten. A trace the client already started keeps its own decision. |
| `--otlp-service-name <name>` | `ployrix-gateway` | The service name in your tracing tool. |
| `--otlp-headers-file <file>` | none | Lines `Name: value` sent to the collector (credentials). Keep the file at mode `0600`. |

Spans carry the request path without the query, the host, the client address, the route and the upstream. The gateway passes W3C trace context to the backend, so the backend's spans join the same trace. Send traces only to a collector you trust. A build without the feature refuses `--otlp-endpoint`.

:::note
Only traces are sent over OTLP. Logs and metrics are not.
:::

## If it does not work

| Symptom | Likely cause |
|---|---|
| `curl` to `/metrics` is refused | The admin listener is off (`--admin off`) or on a socket. Use `--unix-socket`. |
| `/status` answers `401` | The token is missing or wrong. A token is the whole content of the token file. |
| The journal has no line for my requests | On an installed gateway they are in `/var/log/ployrix-gateway/access.log`. |
| `cannot open the access log` and the gateway does not start | The folder is missing, or the gateway's account cannot write to it. With `--access-log-max-mib` the name may not be a link either. |
| `the access log cannot be written; its lines wait` | The disk is full. Make room, and the lines are written. |
| A download is not in the access log file | It is still going on. Its line is written at the end. |
| `/metrics` answers `404` | The `observability` module is turned off in `modules`. |
