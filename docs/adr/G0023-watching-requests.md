# ADR-G0023: Watching requests as they are answered

**Status:** accepted, 2026-12-23. Reference in `docs/CONFIGURATION.md`, section 15, and `docs/admin/MANAGE.md`, "Live requests".

## Context

"Why did this visitor get a 403?" took an access log that was switched on beforehand, a shell on the server and knowledge of what the gateway checks. The log says the status, not which rule gave it. Counters say how many, not who.

## Decision

1. **Kept only while somebody asks.** `POST /requests` on the admin API answers with the requests since the last question. The first question begins a watch, 15 seconds without one end it, and what was kept is dropped. While nobody watches, a request costs one read of an atomic number.
2. **Asked again and again, not a stream.** A question every two seconds goes through the panel, the root socket and the mutual TLS of remote nodes as every other call does. Nothing stays open and a reader that goes away needs no cleaning up.
3. **Every filter is its own watch**, with room for 500 requests. A rare request is found among thousands of others, because those never take its place. At most 8 filters at once; the answer counts what did not fit.
4. **The reason belongs to the refusal.** Where the gateway refuses a request, it says why in one word (`ip_denylist`, `rate_limit`, `upstream_connect`), and the first reason stays. The panel turns the word into a sentence; a test reads the gateway's source and fails when a word has none.
5. **A permission of its own.** `requests` is for owners, administrators and operators. A viewer sees figures, not visitors. The audit log says who watched which gateway, once in ten minutes.

## Security

- Never shown: query strings, headers, cookies and bodies. They hold passwords, reset links and sessions. Paths are cut at 512 bytes.
- Client addresses are shown, in memory only. Nothing is written to a disk.
- Everything a visitor can choose is bounded (500 requests, 8 watches, each field cut) and is text for the panel and the terminal, which removes control characters.
- What is asked for is bounded too: filters have fixed lengths and are compared as text, never as patterns.

## Limits

- The time shown is until the answer began. A long download is in the list from its start.
- Requests the gateway could not read at all (a broken request line, a failed TLS handshake) are not requests here. They are in the process log and the metrics.
- TCP routes have no requests.
- Each gateway is watched alone; there is no list over all nodes.
- A refusal inside an external WAF is the WAF's answer: its own log has the rule.

## Consequences

- No new dependency and no setting.
- The access log stays what it is: the record for later. This is for the moment.
