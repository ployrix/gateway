# ADR-G0017: Sticky sessions by cookie

**Status:** accepted, 2026-12-22. Implementation: `crates/config/src/sticky.rs`, `crates/gateway/src/sticky.rs`; reference in `docs/CONFIGURATION.md`.

## Context

An application that keeps sessions in memory needs each visitor on the same copy. `consistent_hash` does that by address, which sends everybody behind one office or carrier to one target and loses a phone that changes networks.

## Decision

`upstreams[].sticky` sets a cookie of the gateway's own:

1. **No state.** The cookie names the target. Any node of a cluster, and a restarted gateway, reads it.
2. **It names it by a hash** of the upstream's id and the target's address, so the address is not in plain sight. It is no secret: who already guesses an address can check the guess, and a visitor who has seen several cookies can choose among those targets. Neither gives access to anything.
3. **By address, also for targets given by name.** A container that comes back at another address has lost the sessions in its memory, so its visitors are balanced again.
4. **It is a wish.** Health checks, the breaker and connection failures count first. The visitor then gets another target and a new cookie. `balancing` chooses for everyone without a usable cookie.
5. **An answer with a server error sets no cookie.**
6. **The cookie never enters the response cache**: it is added to the finished answer of the one visitor whose request reached the target. It is left off answers marked `public` or `s-maxage`, which a CDN may store and hand to everybody.
7. **`HttpOnly`, `SameSite=Lax`, `Path=/`, no `Domain`, `Secure` when the visitor uses HTTPS.** The default name is made of the upstream's id, so two upstreams under one host do not overwrite each other's.
8. The application receives the cookie like any other.

## Not included

- Encrypting or signing the value: it grants nothing.
- Extending the lifetime with every answer: `max_age_seconds` counts from when the target was chosen.
- TCP routes (a warning): they see no cookies. Routes behind the web application firewall (a warning): it connects to the application itself.
- Sticky answers inside other websites' frames (`SameSite=None`).
