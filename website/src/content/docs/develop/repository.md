---
title: Repository layout
description: The crates and folders of the repository, and what each one is for.
---

The repository is one Cargo workspace with a few extra folders. This page is a map: it tells you where to look for the code behind each part of the product, and the ideas the code follows. Read it before your first change. At the end you can say which crate owns what.

```text
crates/config/        ployrix-gateway-config: the JSON schema and validation
crates/gateway/       ployrix-gateway: the data plane, control path, admin API and binary
crates/kubernetes/    the Kubernetes controller (Gateway API, Ingress)
crates/admin/         ployrix-gateway-admin: the panel, management API and CLI client
crates/doctor/        read-only diagnostics, run by `ployrix-gateway-admin doctor`
crates/installer/     ployrix-gateway-installer: interactive and unattended installer, terminal UI
apps/gateway-admin/   the admin panel (Svelte 5, TypeScript, Vite)
schemas/              gateway-config.schema.json
deploy/               examples, Docker Compose, systemd units, Kubernetes manifest, WAF build
docs/                 reference documents (this site is the guide)
scripts/              build, release, test and fuzz scripts
fuzz/                 fuzz targets
website/              this documentation site
```

Foundation crates (`ployrix-security`, `ployrix-gateway-waf`, `ployrix-smtp`) are shared libraries. In the public repository they live under `crates/`.

## Ideas that shape the code

- **One snapshot per request.** A request loads the current configuration snapshot once and works only with it. There is no database call on the request path, and reading the snapshot and choosing the route take no lock.
- **Atomic apply.** The control path validates, loads certificates, binds new listeners and then swaps the snapshot in one step.
- **Control plane down does not stop traffic.** The gateway never needs the panel to serve.
- **Refuse, do not guess.** Ambiguous hosts, dangerous paths and contradictory lengths get `400`. A request that gives both a length and chunks is read as chunked, and its connection is closed (RFC 9112).
- **No `unsafe`.** `unsafe_code` is forbidden in every crate.

Read [ARCHITECTURE.md](https://github.com/ployrix/gateway/blob/main/docs/ARCHITECTURE.md) for the planes and the data flow. Design decisions are recorded in `docs/adr/`.

## Where to look for a thing

| You want to change | Look in |
|---|---|
| A configuration field or its validation | `crates/config` |
| How a request is routed or proxied | `crates/gateway` |
| The admin API on the gateway | `crates/gateway` (admin API module) |
| The panel's accounts, tokens, history | `crates/admin` |
| A Doctor check | `crates/doctor` |
| An installer screen or step | `crates/installer` |
| A panel page | `apps/gateway-admin/src/pages` |
| This guide | `website/src/content/docs` |
