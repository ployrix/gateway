# G0008: the admin panel is a separate process

Status: accepted, 2026-12-11.

## Context

Standalone users want a web panel, accounts with MFA, recovery, history and an installer. The gateway binary is small (6.4 MB) and fast because the request path never waits on anything but the compiled snapshot. Panels, databases, password hashing, SMTP and a terminal UI must not change that.

## Decision

- **`ployrix-gateway`** (unchanged role): the traffic plane. It keeps its loopback admin API (bearer token) and its last-known-good file.
- **`ployrix-gateway-admin`** (new crate `crates/admin`): control plane, management API, embedded Svelte panel, accounts, MFA, recovery, audit, configuration history. It owns an SQLite database (SQLx), and drives the gateway only through the gateway's admin API (`PUT /config` with a revision). It never sits on the request path.
- **`ployrix-gateway-install`** (new crate `crates/installer`): the Ratatui installer, a separate binary that runs once.

Consequences:

- The admin process can crash, restart or be upgraded while the gateway keeps serving its last-known-good configuration (the gateway already persists it and refuses invalid documents).
- Heavy dependencies (Actix Web, SQLx, Argon2, Ratatui) never reach the gateway binary; headless installs do not ship them.
- One authoritative model: the gateway's JSON document (`ployrix-gateway-config`). The admin database stores versions of that document; it does not invent a second schema.
- Account and MFA primitives come from Ployrix's `ployrix-security` crate (Argon2id, TOTP, recovery codes, AES-GCM sealing); the SMTP client is Ployrix's (copied, because it lives in the server crate).
- Actix Web and SQLx match the Ployrix platform's stack, at the cost of a larger admin binary.

## Rejected

- Admin features inside the gateway binary behind a feature flag: a crash or a slow database query in the same process could stall the traffic plane; an upgrade of the panel would restart the proxy.
- A second configuration schema in the database: two sources of truth.
