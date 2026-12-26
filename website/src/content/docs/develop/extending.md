---
title: Adding a DNS provider or a middleware
description: Where the code is and how the existing ones are wired.
---

The gateway is built so that a new DNS provider or a new middleware is added in a few well-known places. This page lists them, so you can copy the shape of an existing one instead of guessing. It is for contributors who write Rust. At the end you know which files to touch, what the contract is, and which checks prove your change.

Start from an existing example and copy its shape. Run the checks from [Build and test](/develop/build-and-test/) at the end.

## A DNS provider for ACME

A DNS-01 provider publishes and removes the `_acme-challenge` TXT records.

1. Add a variant to `DnsProviderKind` in `crates/config/src/lib.rs` and its `label()`.
2. Implement it in `crates/gateway/src/dns_provider/`. Several providers share a module: `records.rs` for APIs that manage one record at a time, `rrsets.rs` for APIs that store a name's values as one set. Others have their own file (`cloudflare.rs`, `hostinger.rs`, `route53.rs`, `rfc2136.rs`, `acme_dns.rs`).
3. Add the variant to the `match` in `run` in `crates/gateway/src/dns_provider/mod.rs`.
4. Add a test against a miniature of the provider's API (see `fakes.rs`).
5. Regenerate the schema (below) and document the provider's credentials and permissions in `docs/CONFIGURATION.md`.

The contract every provider follows (from `mod.rs`):

- `present` publishes the TXT value and leaves other values of that name alone.
- Publishing a value that is already there is not an error.
- `cleanup` removes only that value.
- The credentials file is read for every call and never logged.

## A middleware

Use `security_headers` as the model.

1. Define the settings type and its validation in the config crate (`crates/config/src/security_headers.rs`). Use `deny_unknown_fields`.
2. Add the field to the route's `Middlewares` struct and to `MiddlewareKind` in `crates/config/src/lib.rs`, and validate it where the other middlewares are validated.
3. Write the runtime part in `crates/gateway/src/` (see `security_headers.rs`) and compile it in `crates/gateway/src/snapshot.rs`, so a request only reads a prepared value.
4. Place it in the phase order and update [MIDDLEWARE_ORDER.md](https://github.com/ployrix/gateway/blob/main/docs/admin/MIDDLEWARE_ORDER.md).
5. Add tests in `crates/gateway/tests/`, including the hostile case.

## Regenerate the JSON Schema

The published schema must match the types:

```bash
UPDATE_GATEWAY_SCHEMA=1 cargo test -p ployrix-gateway-config --features schema --test schema_file
```

Then run the test again without the variable. It fails when the file is out of sync.

Always update the docs and `docs/CHANGELOG.md` with the change.

## Rules that apply to both

- Settings types use `deny_unknown_fields`, so a misspelt key is an error, not a silent no-op.
- Validation lives in the config crate and returns a message that names the path of the field.
- A request reads a prepared value from the snapshot. It never parses or allocates settings on the hot path.
- Add a test for the hostile case, not only the happy path.
- Check the binary size before and after, and put a heavy dependency behind a cargo feature ([Build and test](/develop/build-and-test/#features)).
