# ADR-G0020: Rate limits and quotas over several gateways

**Status:** accepted, 2026-12-23. Builds on ADR-G0010 and ADR-G0013. Reference in `docs/CONFIGURATION.md`.

## Context

A rate limit of 100 requests a second behind a load balancer with three gateways let 300 through, and a monthly quota was three quotas. Each gateway counted alone. ADR-G0010 rules out a second distributed system: nodes do not talk to each other, and there is no store that everybody must run.

## Decision

1. **The panel is the hub.** It already knows every node and reaches each over loopback or mutual TLS. About once a second it asks every gateway what it counted and tells it what the others did (`POST /shared-usage` on the admin API). Gateways never open a connection to each other.
2. **Nobody switches it on.** It runs when there is at least one node and the running version has a rate limit or a quota, and costs nothing otherwise.
3. **A request never waits for it.** Every gateway decides from its own memory. Without the panel, or without one gateway, the rest go on; the worst case is what every installation had before.
4. **Quotas are totals.** A gateway reports, for each caller and calendar window, what its process counted and the sum it knows. The panel adds up and tells each what the others counted. Because totals are sent and not differences, a lost or repeated message changes nothing. What a gateway counted before it restarted, or before it was removed, stays counted. A new panel process learns the sums from the gateways; no count is written to its database.
5. **Rate limits are news.** A gateway reports how many requests of each caller it let through since the last exchange. The others count them evenly over the next second, as if they had come here. News that could not be delivered is dropped: a second later it is about the past. Five seconds without news, and a gateway counts alone.
6. **What is refused is not counted**, here or elsewhere, as before.

## Accuracy

- A caller who stays below the limit in all is never refused because of the exchange.
- A caller above it gets the limit on average. Within the second before the others know, each gateway may let a burst through: at most the limit's burst for each gateway, once.
- A quota can be passed by what the other gateways let through within about a second.
- The clocks of the servers must agree to within a second or so (NTP), as calendar windows end by the clock.

A limit that must hold to the last request needs one place that decides, and every request would wait for it. That is not offered.

## Not shared

Counters for callers beyond the table (overflow), connection and in-flight limits, which protect the one gateway, the login guard, AI budgets, and sessions. Kubernetes replicas have no panel and each count alone; set their limits to the share of one replica.

## Security

- The endpoint is part of the admin API: bearer token, and mutual TLS for remote nodes. It is off with the module `cluster`.
- A message is at most 16 MiB and 10,000 entries of each kind; the tables on both sides are bounded, and one gateway can fill at most half of the panel's. Callers beyond are counted by each gateway alone, and the Nodes list and the log say so. The panel holds client addresses for a second or two in memory and writes them nowhere.
- A node somebody took over can report usage that never happened, so that callers are refused elsewhere, and names of callers that do not exist, up to its half of the tables. It cannot raise a limit, read a configuration or change one. Remove such a node: its certificate is revoked at once. What it reported for quotas stays counted until the window ends.

## Consequences

- Behind several gateways, limits written as a third of the wanted value (to make up for three nodes) now are what they say. Raise them.
- A node of an older version counts alone; the Nodes list says so.
