---
title: Doctor
description: "Read-only diagnostics for a configuration, a running gateway, the host and public names, with findings, evidence and fixes."
---

Doctor is a checker. It looks at your configuration, at a running gateway, at the machine and at your public domain names, and tells you what is wrong, what is fragile and what could be better. Every finding has evidence (what it saw) and a concrete fix.

Run it before you put a gateway online, after a change, and when something is off. The command line only reads. It never changes anything. At the end you will have a report you can read or feed into a CI job. Doctor is part of the admin program (`ployrix-gateway-admin`), not of the proxy, so the proxy binary stays small.

## Run it

The quickest check is of your own file:

```bash
ployrix-gateway-admin doctor --config /etc/ployrix-gateway/gateway.json --no-host
```

A headless installation has no `ployrix-gateway-admin` command: the installer puts the admin program on the server only in panel and terminal mode, and the proxy (`ployrix-gateway doctor`) hands Doctor to that program. Run Doctor from the release folder instead, where the admin program is `ployrix-gateway-admin-linux-x86_64` or `ployrix-gateway-admin-linux-aarch64`:

```bash
./ployrix-gateway-admin-linux-$(uname -m) doctor --config /etc/ployrix-gateway/gateway.json --no-host
```

The other examples on this page work the same way with that name in place of `ployrix-gateway-admin`.

That file exists only in headless mode (or for a gateway you started with `--config`). In panel and terminal mode the installer writes no `gateway.json`: the gateway serves the configuration the panel applied, and Doctor with a missing `--config` file exits `3`. Point Doctor at the running gateway through its admin socket instead. The token file is readable by root and the `ployrix-gateway` group, so use `sudo`:

```bash
sudo ployrix-gateway-admin doctor --no-host \
  --gateway-admin unix:/run/ployrix-gateway/admin.sock \
  --gateway-token-file /etc/ployrix-gateway/admin-token
```

These two options read the live configuration (`GET /config`). The checks of the document and `--fix --dry-run` work as with `--config`; only `--probe-upstreams` needs `--config`.

Real output for a small file (the first line of the table shows the severity, `WARNING`, then the check id `CFG-003`, the subject and the finding):

```text
Ployrix Doctor: config (/c/g.json)

SEVERITY   CHECK     SUBJECT                            FINDING
WARNING    CFG-003   limits.protection                  overload protection is off on public listeners
                     evidence: limits.protection is off; public listeners: web; no total connection, tenant or route limit
                     expected: limits.protection: standard (or adaptive) on a gateway reachable from the internet
                     fix: Set limits.protection to "standard" (CONFIGURATION.md, "Protection profiles").
                     risk: A host that really serves more than 50,000 connections or 2,048 requests in flight on one route must raise those limits explicitly.
                     (a configuration change is proposed: --fix --dry-run)

0 critical, 1 warning, 0 recommendation, 7 passed, 0 unknown (7 passed not shown; --verbose shows them)
```

To see what the proposed change would be, without applying it:

```bash
ployrix-gateway-admin doctor --config gateway.json --no-host --fix --dry-run
```

```text
Proposed changes (dry run):
~ /limits/protection  (unset) -> "standard"   [CFG-003]
The changed document validates. Nothing was written: apply changes in the panel (versioned, with rollback and audit).
```

`--fix` without `--dry-run` is refused on the command line. A fix is applied in the panel, where it becomes a new configuration version that you can roll back.

## What Doctor looks at

You must give at least one source. You can combine them.

| Option | What it reads | Network use |
|---|---|---|
| `--config <file>` | The document (at most 32 MiB), the certificate and key files it names, and ACME's stored certificates. | None. With `--probe-upstreams` it opens a TCP connection to each upstream target and sends nothing. |
| `--gateway-token-file <file>`, `--gateway-admin <addr or unix:/path>` | The running gateway: `GET /status`, `GET /providers`, `GET /config`. The default address is `127.0.0.1:9901`. | The admin API only. |
| (the host) | On by default, `--no-host` skips it. Open-file limits, cgroup memory and CPU, listening ports, free disk space, the Docker daemon file, the time-sync state. | None. Linux only. |
| `--domain <name>` (up to 20) | Public DNS, TCP, TLS, and `GET` of `http://` and `https://` of the name, with redirects. | Outbound requests, bounded. |

More options:

| Option | Meaning |
|---|---|
| `--security`, `--performance` | Keep only the checks of that area. The third area is reliability. |
| `--json` | A machine-readable report (`"schema": "ployrix-doctor/1"`). Fields are only ever added. |
| `--verbose` | Also list the checks that passed. |
| `--ca-bundle <file>` | An extra set of trusted roots for the public checks. |
| `--allow-private` | Allow checks of private addresses (your own internal names). Never possible for metadata addresses. |

On a server with only the gateway installed, run the admin program from the same release. It needs no data directory and no running panel.

## Read the result

Every finding has a severity:

| Severity | Meaning |
|---|---|
| `critical` | Something is broken or about to break. Fix it first. |
| `warning` | Valid but risky or fragile. |
| `recommendation` | An improvement. |
| `passed` | The check found no problem. |
| `unknown` | Doctor had no evidence (for example the check needs Linux, or the file is not readable by your account). |

The finding id (`CFG-003`) names the check. Ids start with a group: `CFG` the document, `TLS` certificates, `LIVE`, `ACME`, `UPS`, `PRV` and `CACHE` the running gateway, `RES` and `HOST` the machine, and `DNS`, `NET`, `HTTP`, `SEC`, `PERF` public names. The full list with what each one finds is in [DOCTOR.md](https://github.com/ployrix/gateway/blob/main/docs/DOCTOR.md#checks).

### Exit status

| Status | Meaning |
|---|---|
| `0` | Nothing above a recommendation. |
| `1` | At least one warning, no critical finding. |
| `2` | At least one critical finding. |
| `3` | Doctor could not run: bad arguments, or an unreadable `--config` or `--ca-bundle`. With `--json` the reason is in `error`. |

Doctor never asks anything. A CI job can run `ployrix-gateway-admin doctor --config gateway.json --no-host --json` and fail on status `2`, or on `1` as well.

## Common findings and what to do

| Id | What it says | What to do |
|---|---|---|
| `CFG-001` | The document does not parse or validate. | Correct the fields named in the evidence. |
| `CFG-003` | Overload protection is off on a public listener. | Set `"limits": {"protection": "standard"}` ([Limits](/configure/limits/)). |
| `CFG-004` | HTTPS routes with no security header policy. | Add `"security_headers": {"profile": "standard"}` ([Security settings](/configure/security/)). |
| `CFG-009` | How failing targets of an upstream are skipped. | Nothing: it is built in. A `health_check` also notices a target that cannot serve yet ([Upstreams](/configure/upstreams/)). |
| `TLS-001` | A certificate file is missing or holds no certificate (critical). When the file only cannot be read by the account Doctor runs as (the gateway's own `0600` files, for certificates imported through the panel), it is `unknown`, not a certificate problem. | Correct the path or the contents. For an `unknown` result run Doctor as the gateway's user or root; do not make the files readable by others. |
| `TLS-002` | A certificate expired or expires soon. | Renew it. For ACME see `ACME-001`. |
| `ACME-001` | An ACME certificate is failing. | Check DNS and port 80 ([HTTPS guide](/guides/https-lets-encrypt/)). |
| `UPS-001` | A target is unhealthy. | Start the application, or fix its health path. |
| `RES-001` | The open-files limit is too low for the connection limits. | Raise `LimitNOFILE` in the unit, or lower the limits. |
| `HTTP-001` | `http://` does not redirect to `https://`. | Add a `redirect_https` route ([Redirects](/guides/redirects/)). |

## In the panel and the terminal UI

In the panel (Doctor) or the terminal UI (screen `9`) you can select a configured domain and run the same checks. For a finding with an automatic fix, preview it (the before and after, with its risk) and apply it as a new configuration version. The panel refuses an apply when the configuration changed after the preview (a conflict): run the scan again. With the CLI, `ployrix-gateway diagnostics run` runs the engine against the running gateway and exits `7` on a critical finding.

## Is it safe to run?

Doctor reads files, admin API `GET`s and probe `GET`s. It never writes, never runs a program, never prints your admin token or private keys, and strips control characters from everything it prints. It resolves each name once and refuses private and metadata addresses unless you allow them. It only contacts the names you give it, at most 20 per run, with fixed time limits. Details are in [DOCTOR.md](https://github.com/ployrix/gateway/blob/main/docs/DOCTOR.md).

## If it does not work

| Symptom | Likely cause |
|---|---|
| Exit `3` | A bad option or an unreadable file. The message names it. |
| `LIVE-001` is critical | The admin API does not answer or refuses the token. Check the `--gateway-admin` address and the token file. |
| Many `unknown` host checks | Doctor runs on another system than Linux, or not as the gateway's account. |
