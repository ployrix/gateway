---
title: Modules, cluster and country database
description: "Turn optional parts of the gateway on and off, make several gateways share certificate validation, and keep the country database used by country filters."
---

This page covers three settings that sit outside any single route: `modules` (which optional parts of the gateway run), `cluster` (how several gateways serving the same names work together for certificates) and `geoip` (the file that tells the gateway which country an address belongs to).

Read it when you want to switch off a feature you do not use, when you run more than one gateway, or when you use country filters. At the end you will know what each setting does and how to check it. Words used here: [tenant](/start/concepts/#tenant), [ACME and HTTP-01](/start/concepts/#acme-http-01-dns-01-and-wildcards).

## A complete example

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "geoip": {"database": "/var/lib/ployrix-gateway/geoip/country.mmdb"},
  "cluster": {"challenge_peers": ["10.0.0.7:80"]},
  "modules": {"http_cache": {"enabled": false}},
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}]}],
  "routes": [{
    "id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
    "middlewares": {"countries": {"allow": ["DE", "TR"]}},
    "action": {"type": "forward", "upstream": "app"}
  }]
}
```

What this does: visitors from Germany and Turkey may reach the site, the HTTP cache module is off, and the gateway asks the node `10.0.0.7` about certificate validation requests it does not know. Check the file:

```bash
ployrix-gateway --check-config gateway.json
```

```text
gateway.json: ok (1 listeners, 1 routes, 1 upstreams, 0 certificates)
```

The check does not open the database file. The file is read when the configuration is applied, and an apply with a missing or invalid file is refused.

## Modules

A module is a switch for a part of the gateway. Every optional module that is available is on by default, so a document without `modules` runs everything the build contains. A module you do not use costs nothing, because it creates its tasks and storage only when the document uses it. Switch one off to be sure it never runs:

```json
"modules": {"api_gateway": {"enabled": false}}
```

| Module | Needed by | What turning it off stops |
|---|---|---|
| `load_balancing` | An upstream with several targets, `health_check`, `passive_health`, `fallback`. | Active health checks. |
| `http_cache` | Top-level `cache` and a route's `cache`. | The cache. `/cache/*` endpoints answer `404`. |
| `api_gateway` | `api_gateway`, `api_key`, `jwt`, `introspection`, `oidc`, `ldap`, `quota`. | Consumers, JWKS refresh, quotas, analytics. |
| `ai_gateway` | `ai_gateway` and the `ai` action. Needs `api_gateway`. Preview: not in the beta builds, which refuse `"enabled": true` and everything that uses it. | The AI providers and budgets. |
| `waf` | `waf`. Needs `load_balancing`. | The WAF hops are not compiled. |
| `advanced_auth` | `basic_auth`, `login_guard`. | The login guard counters. |
| `service_discovery` | Targets given as names, `--docker`, `--consul`, `--nomad`. Needs `load_balancing`. | Re-resolving names. |
| `cluster` | Top-level `cluster`. | Certificate export to other nodes. |
| `observability` | `--otlp-endpoint`. | `GET /metrics` answers `404`. The log of requests goes on. |
| `core_proxy`, `admin` | Always. | They cannot be disabled. |

Rules, each with a message that names the path:

- An unknown module name is refused, with the known names listed.
- A required module cannot be disabled.
- A disabled module that the document still uses is refused, with every use listed. For example `http_cache is disabled but the configuration uses it: cache (the cache settings), routes[0].middlewares.cache (route 'r'); remove these settings or enable the module`. Disabling `advanced_auth` never opens a protected route: remove the route's `basic_auth` first.
- A module whose dependency is off is refused.
- A document cannot disable a module that the gateway's own flags run (`--docker`, `--otlp-endpoint`): restart without the flag first.

`GET /modules` on the admin API reports each module: whether it is compiled into this build, enabled, and healthy. A module that is not compiled in (the build lacks the cargo feature) refuses a document that uses it.

## Cluster

When several gateways serve the same names, a certificate authority's HTTP-01 validation request can reach any of them, but only the node that ordered the certificate knows the answer. `cluster.challenge_peers` lists the other nodes, so a node asks them about a challenge it does not know.

| Field | Default | Rule | If set badly |
|---|---|---|---|
| `challenge_peers` | `[]` | HTTP listener addresses of the other nodes (`ip:port`), at most 16, unicast, non-zero port, no duplicates. | Whoever sets this list decides which machines may answer the authority for every name the node serves. Only list your own nodes. |

Only HTTP-01 checks are passed on. For certificates with `tls-alpn-01` the gateway refuses `challenge_peers`; use `http-01` or `dns-01` there.

How it works: a challenge this node does not know is asked of the peers in turn (plain HTTP, 2 seconds each, 10 seconds in all). A request already forwarded by a node is never forwarded again. An answer counts only if it has exactly the expected shape. A node asks about at most 32 unknown challenges at once.

An alternative is to let one node order the certificates and copy them to the others: `GET /acme/certificates/<name>` exports a certificate on the admin API (needs the `cluster` module). More about running several gateways: [Several gateways](/manage/nodes/).

## Country database

The country filter ([Security settings](/configure/security/#country-filter)) needs a database that maps addresses to countries. The gateway does not ship one: download one under its provider's licence.

| Field | Default | Rule |
|---|---|---|
| `asn_database` | absent | The same for a database of network operators (AS numbers), used by the [network filter](/configure/security/#network-filter) and `blocklist.asns`. It is read only while a rule names a number. |
| `database` | absent | An absolute path, at most 1,024 bytes, to a MaxMind DB (`.mmdb`) regular file of at most 128 MiB. A symbolic link as the last part of the path is not followed, and a FIFO is refused at once. Country databases from several providers work, and so do city databases. The country is read from `country.iso_code`. |

The file is read into memory every time a configuration is applied, also when the document did not change, so replace the file and apply again to load new data. An apply is refused, and the previous database stays live, when the file cannot be opened, is not a valid MaxMind DB, or has no country records; the error is reported at `geoip.database`. A route that uses `countries` with no top-level `geoip` is refused. A gateway built without the `geoip` feature refuses any document that has `geoip`. The feature adds about 49 KB to the binary.

With the admin panel, a setting in Settings can keep the free DB-IP Lite country and network files current for you. The panel keeps them in its `--geoip-dir` (the installer's is `/var/lib/ployrix-gateway-geoip`) and points `geoip.database` and `geoip.asn_database` at them. A configuration saved in the panel or with `PUT /api/v1/config` may name exactly those files there (`dbip-country-lite-YYYY-MM.mmdb` and `dbip-asn-lite-YYYY-MM.mmdb`, not a link), so country and network rules can be added; any other file in that folder, and the same file under another key, is still refused as a protected location.

## If it does not work

| Symptom | Likely cause |
|---|---|
| `... is disabled but the configuration uses it` | You disabled a module that routes or sections still use. Remove those first. |
| `built without country filtering` | The build lacks the `geoip` feature. |
| An apply is refused at `geoip.database` or `geoip.asn_database` | The file is missing, unreadable, or not such a database. |
| Certificates fail on some nodes | `challenge_peers` is missing, or lists a node that cannot be reached on its HTTP port. |
