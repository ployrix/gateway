# ADR-G0019: Balancing and caching that need no settings

**Status:** accepted, 2026-12-23. Reference in `docs/CONFIGURATION.md`.

## Context

The gateway had the parts of good load balancing, each behind a setting: round robin was the default, the passive breaker was off unless written, and nothing noticed a target that answers slowly. Whoever wrote only a list of targets got the plainest behaviour: a target that takes ten times as long got its full share, a dead one cost every n-th request a failed connection, and one that had just started was hit with its full share at once.

The response cache dropped what was used longest ago. A crawler that asks every page once pushed out the pages everybody asks for.

The owner's decision: what makes the gateway work well is on without being asked for. A setting exists only where the gateway cannot know.

## Decision

1. **`round_robin` itself becomes careful; `strict_round_robin` is the old one.** A new name for the new behaviour would have been cleaner, but the gateway writes `"balancing": "round_robin"` into every document it saves, also when it was left out. Installations that never chose anything could not be told from those that did, and none of them would have got the new default. A written `passive_health` and different weights keep their meaning.
2. **The turn decides, one comparison corrects it.** The next target in turn is taken. Before it is used it is compared with one other, a different one in every round, and passed over only when it is clearly worse.
   - First what fails: the part of recent answers that were a 5xx, were broken off or did not come. One in six more than the other is clearly worse, however quick the target is. Otherwise a target that fails quickly would look like the fastest and draw all traffic.
   - Then speed: the recent time to an answer times the requests waiting for one, more than twice the other's. The time is a geometric mean, so that one page that takes a hundred times as long as the others does not make its target look slow. In simulations an arithmetic mean moved a sixth of the traffic between equal targets by chance alone.
   - A target's first answer is forgotten once there is a second one, and speeds are compared from the third on. One slow first page (cold caches) otherwise kept a healthy target without requests for 8 to 18 s in simulations with few requests.
   - Nothing is concluded from a quick 4xx, from a request whose body the client was still sending, or from differences below 5 ms.
   - A client that gives up says that the target takes at least that long. Until the speed is known every such wait of more than 100 ms counts, afterwards one that is longer than what is left of the known time by then. When only longer ones than the last counted, clients that all wait 10 seconds never showed a hanging target for what it was, and it got half of their requests.
   - Both fade within seconds when a target is not asked, so it is asked again (about every ten seconds) and its recovery is noticed.
   - With equal targets nothing changes: the turn decides, and shares are even. With different weights the operator has said who gets which share (a canary at 5 %): then the turn alone decides.
3. **A target that comes back or joins starts slowly.** For 30 s its share grows from a tenth to the whole. This holds for every way of balancing but `consistent_hash`. It does not hold when all targets are new (a first start, a blue-green switch), and never leaves a request without a target.
4. **The passive breaker is on when `passive_health` is left out** and there are several targets, with its known defaults (5 failures in a row, 30 s) and at most two minutes. In this form it never takes away the last target: when all are ejected, they are tried as if none were. A written `passive_health` stays the circuit breaker it is, for the last target too.
5. **A request that never left goes on.** When no connection could be made, nothing was sent, so the request may go to the next target whatever its method, and with its body, which has not been touched. Three targets are tried, up to eight while they refuse within a second; before, two, and only without a body.
6. **`consistent_hash` has a load limit.** A target with at least 64 open requests, and more than one and a half times its fair part of all of them, passes new ones to the next target of the same key. Below that a client never moves. Sessions in memory belong to `sticky`, which load never moves.
7. **The cache keeps what is asked for again.** An answer enters a small part of the cache first and moves to the main part when it is asked for a second time. Pages asked for once push out only each other. The keys of those that went last are remembered (their hashes, at most as many as there are pages), so a page that becomes popular while the cache is full gets into the main part as well.
8. **Nobody waits for another visitor's line.** Requests for a page that is being fetched wait for that one fetch, whose answer passes through its first visitor. When that visitor holds it up (seen twice, 100 ms apart), one of those who wait fetches the page instead and the others wait for it.
9. **Two settings where the gateway cannot know:** `hash_by` (a header, a cookie or the path instead of the client's address) for `consistent_hash`, and `expect_status` and `expect_body` for health checks that answer 200 with an error page.

## What has to be shown

Each default holds only while tests show both halves: with equal targets it is not slower and its shares are even, and with a slow, a dead, a quickly failing and a returning target visitors are served better than before. What does not show that is not made a default. The tests are simulations on a clock of their own (`balancer/tests.rs`), so a minute of traffic takes no time and always goes the same way; the cost per request is measured with `scripts/bench-matrix.sh`.

## Consequences

- An upstream that says `round_robin`, or nothing, behaves differently after the update. The changelog says how to get the old behaviour (`"balancing": "strict_round_robin"`).
- Choosing among several targets costs a look at a second target and one clock reading per answer. A single target costs nothing more.
- The passive breaker's counters now run for every upstream with more than one target.
- What one gateway measured is not shared with other gateways, nor kept over a restart. Each finds out within a second.
