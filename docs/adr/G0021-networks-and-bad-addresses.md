# ADR-G0021: Blocking by network operator and by lists of bad addresses

**Status:** accepted, 2026-12-23. Reference in `docs/CONFIGURATION.md` (`blocklist`, `asn`, `geoip`).

## Context

The gateway could refuse single addresses, ranges and countries. Two common wishes were left: to refuse a whole hosting company whose addresses change every week, and to refuse networks that are known to be run by criminals without maintaining a list by hand.

## Decision

1. **AS numbers name the network.** `middlewares.asn` works like `countries`: allow, deny, and what happens to an address of no known network. The numbers come from `geoip.asn_database`, a MaxMind DB file. It is read into memory only while a running rule names a number.
2. **One list for the whole gateway.** `blocklist` holds own addresses, AS numbers, named lists and exceptions. It is checked on every matched HTTP route before any middleware (403), and on TCP routes when the connection arrives (closed). A per-route copy of a list with thousands of entries would be wasteful and easy to forget on one route.
3. **Lists are files, `https://` addresses, or one well-known name.** `spamhaus-drop` stands for the DROP lists of The Spamhaus Project: small, conservative, free of charge, and made for refusing traffic outright. No other list is built in; most forbid commercial use or contain shared addresses.
4. **A fetched list is opt-in.** It is the one thing here that is not on by default: it makes the gateway ask a third party every day, under that party's terms, and it refuses visitors by somebody else's judgement. The panel offers it as a single switch.
5. **An apply never waits for a download, and a failed download never opens or closes anything.** The last good copy stays in use and is kept in the state directory for the next start. The state of each list (entries, age, error) is in `GET /blocklist` and in the panel.

## What a fetched list may not do

- Block an address that is not public. A list with `10.0.0.0/8` in it does not cut the gateway off from its own network.
- Block a very wide range: more than a `/8` (IPv4) or `/16` (IPv6) is skipped and counted as not understood.
- Be empty or mostly unreadable. An error page served with status 200 is refused, and the previous copy stays.
- Grow without bound: 16 MiB and 500,000 entries at most.

The operator's own file and `addresses` have none of these limits except the size: who writes `0.0.0.0/0` there means it.

## Not covered

- ACME challenges and requests that match no route are answered as before: they reveal and reach nothing, and a certificate must not depend on a list.
- Scoring of single visitors (bots, proxies, Tor exits). That needs data that is sold, or asks a service about every visitor, which would send visitors' addresses away.
- DNS blocklists, for the same reason.

## Consequences

- Behind a proxy that is not in `trusted_proxies`, every visitor has the proxy's address, so neither rule sees the visitor. The same is true of the deny list.
- Without the `api-gateway` feature the gateway has no HTTPS client. A document with an `https://` list or `spamhaus-drop` is then refused; files still work.
- A node of an older version refuses a document that uses these fields, like any other new field. `geoip.asn_database`, which the panel adds by itself, is sent to nodes only while a rule names an AS number.
