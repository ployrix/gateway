# Troubleshooting Ployrix Gateway

Start with the affected hostname, path, time and last known working configuration version. Look up a finding ID below, then compare its **subject** with the affected route, listener or target. A single failure can explain several findings. For example, a broken AAAA record can prevent both IPv6 access and certificate renewal.

## Choose a check

Run only the commands that apply. Replace the filename and domain with your own. The middle command uses the [Linux installer's socket and token file](admin/INSTALLER.md) and needs an account already authorised to read them.

```sh
ployrix-gateway-admin doctor --config gateway.json --no-host --fix --dry-run

ployrix-gateway-admin doctor \
  --gateway-admin unix:/run/ployrix-gateway/admin.sock \
  --gateway-token-file /etc/ployrix-gateway/admin-token --verbose

ployrix-gateway-admin doctor --domain example.com --no-host
```

The first command validates a local copy and shows proposed changes. The second reads live gateway state and host facts. The third samples the public root page from the machine running Doctor. Check the original failing path separately, especially for authenticated pages or sites behind a CDN.

Read the [finding catalogue](DOCTOR.md#checks) for precise thresholds. An `unknown` result means the check lacked evidence. A zero [exit status](DOCTOR.md#exit-status) can still include unknowns and recommendations.

## The gateway will not start or accept a change

| Finding | What to check | How to confirm recovery |
|---|---|---|
| `CFG-001`, `CFG-002`, `LIVE-002` | Compare the rejected document with the active version. Correct the first validation error and review warnings against the [configuration reference](CONFIGURATION.md). | Run `ployrix-gateway --check-config gateway.json` with the deployed binary. After applying, confirm the intended version is active. A working old version can mask rejection. |
| `LIVE-001` | Check the service, socket path and token file permissions. For a manual install, match the gateway's actual loopback address or socket. Keep the admin API private. | Run the live check again and confirm it returns listener and upstream data. |
| `HOST-001`, `LIVE-003` | Check the service log for bind failures and identify port owners with `ss -ltnp` on Linux. Resolve competing listeners or missing low-port privileges through the service manager. | Confirm each expected listener is bound and a request reaches the correct site. |

## The site is unreachable or redirects repeatedly

| Finding | Action |
|---|---|
| `DNS-001`, `DNS-002`, `DNS-003` | Compare A and AAAA answers with the intended public endpoint. Publish IPv6 only when it works. A blocked answer stops the probe. For split DNS, repeat from the affected network and review [probe restrictions](DOCTOR.md#security-of-doctor-itself). |
| `NET-001`, `NET-002` | Check the corresponding IPv4 or IPv6 listener, routing and firewall for the intended public ports. Retest IPv6 from a network with a working IPv6 route. |
| `CFG-010`, `CFG-013`, `HTTP-001`, `HTTP-002` | Verify HTTPS first. Compare the CDN, gateway and application redirect rules. Choose one owner for the canonical redirect. Check the destination host, path, query and method before applying a redirect to a forwarding route. Retest both schemes and confirm the chain terminates at the intended URL. |

## HTTPS fails or a renewal appears stuck

1. **Check the clock and renewal.** For `HOST-002`, verify the host's actual time service. For `ACME-001`, read the last challenge error. Check public DNS and port 80 for HTTP-01, port 443 (reached without a proxy that ends TLS) for TLS-ALPN-01, or the DNS hook and published TXT record for DNS-01. Preserve the ACME account and storage.
2. **Check the files.** For `TLS-001`, `TLS-003`, `TLS-004` and `TLS-005`, verify the configured PEM paths, leaf followed by intermediates, matching key and restricted key permissions under the gateway service account. For `TLS-007`, the gateway retained the prior certificate. Restore a complete matching pair and check the reload result.
3. **Compare the served identity.** `TLS-002` concerns the local expiry, while `TLS-102` concerns the served expiry. For `TLS-101` or `TLS-103`, verify hostname coverage and the chain at the actual TLS terminator, including any CDN. Repeat the domain check with verification enabled.
4. **Check protocol negotiation.** For `TLS-104`, `TLS-105` and `TLS-106`, examine TLS versions, ALPN and the HTTP/3 advertisement at that terminator. Confirm HTTP/3 separately with a capable client. An advertisement alone cannot prove QUIC connectivity.

## Requests return 5xx or a Docker route disappears

| Finding | Action |
|---|---|
| `HTTP-003`, `UPS-001` | Check each target's readiness path, expected status and available capacity. Keep unhealthy targets out of rotation while restoring service. An intentional sign-in response at the root may explain a non-2xx result. |
| `UPS-002`, `UPS-004` | Check service names, ports and shared networks from the gateway's network namespace. An offline TCP check from the host can miss container-only DNS. A successful connect still needs an application readiness check. |
| `PRV-001`, `PRV-002` | Check provider connectivity and the reported [Docker label](DOCKER.md) errors. Confirm the intended routes reappear after reconciliation. Preserve socket access restrictions. |
| `UPS-003`, `CFG-008` | Compare recent application errors and latency with upstream timeout settings. The error ratio covers the target's lifetime since joining. Check fresh requests over a defined interval before increasing timeouts or declaring recovery. |

## Traffic stalls under load

- **Connection pressure** (`RES-001`, `CFG-003`, `CFG-006`, `CFG-007`). Compare the process file limit with client and upstream connections. Check whether many clients share a single source address. Preserve global overload protection and test bounded timeouts with legitimate uploads and long-lived streams.
- **Memory, disk or CPU pressure** (`RES-002`, `RES-003`, `RES-004`). Compare cache budgets with cgroup limits and available storage. Leave headroom for traffic and state writes. Protect certificate and state directories during cleanup. Recheck resource use and errors under comparable traffic.

## Security headers or cookies are missing

- `CFG-004`, `CFG-005`, `SEC-101`, `SEC-102`, `SEC-103`, `SEC-104` — Compare the route policy with the final HTTPS response. Check MIME types, intended framing and referrer behaviour. Enable HSTS subdomain coverage only after every affected name supports HTTPS. Browsers can retain HSTS after a configuration rollback.
- `SEC-105`, `SEC-106`, `SEC-107` — Review session cookie attributes in the application and replace insecure resource references. Test sign-in, cross-site callbacks and embedded content in a browser. Keep cookie values out of reports.

## Pages load slowly or assets stay stale

| Finding | Action |
|---|---|
| `HTTP-004`, `CACHE-001` | Compare repeated response times with application logs. Check response cache eligibility and bypass rules. Low hit rates may be appropriate for personalised content. Keep authenticated and private responses protected. |
| `CFG-011`, `PERF-002`, `PERF-003`, `PERF-006` | Check browser cache lifetimes and validators separately from gateway cache hits. Reserve long immutable lifetimes for versioned assets. Verify a new release changes their URLs and old HTML revalidates. |
| `CFG-012`, `PERF-001` | Check content type, size and negotiated encoding on public static assets. Avoid compressing responses that mix secrets with reflected input. |
| `PERF-004`, `PERF-005` | Inspect the page in a browser waterfall. Reduce inline payloads and defer nonessential scripts while preserving dependency order. Measure again on the same connection profile. |

## Panel, terminal and remote nodes

| What you see | What it means and what to do |
|---|---|
| A command exits 4, or the panel says the configuration changed | Someone applied a version after you read it. Read again (`config diff`, or reload the screen) and apply on top of the new version. |
| A command exits 6, or a screen says the token may not read it | The token's scopes do not cover the action. Create a token with the scope it needs (`config_write`, `certificates`, …) under Users and access → API tokens. |
| `configuration rejected; the previous configuration stays live (…)` | The gateway refused the document (for example a listener that cannot bind). Nothing changed. Fix the reason it names and apply again. |
| A node shows *its management certificate expires in N days* | Run `ployrix-gateway-admin node renew` on that node, or install `deploy/systemd/ployrix-gateway-node-renew.timer` so it renews weekly. |
| *its management certificate expired* or *the node's certificate was revoked* | Renewal can no longer prove itself. Create a new invite on the panel and run `node enroll` on the node again. |
| `no valid invite or renewal for this node (expired, used, or wrong proof)` | Invites are single-use and last 30 minutes. Create a new one; paste it exactly (it is read from standard input or `--invite-file`). |
| `the answer is not proved by the invite …; nothing was written` | The address in `--panel` reached something that is not the panel that made the invite (a proxy in between, or the wrong host). Check the URL and `--panel-ca`. |
| `node list` exits 5, a node shows an older version | It missed a push (unreachable, or it refused). `node sync` pushes the running version again; the node keeps serving its last good version meanwhile. |
| A site upload is refused (`links are refused`, `absolute names are refused`, `encrypted`, `larger than … MiB`) | Static uploads accept only plain files and folders inside the archive. Rebuild the archive without links, absolute paths or encryption; split very large sites. |
| `release … is served by the running configuration` | A served release cannot be deleted. Serve another release first (`site serve`, which takes the route of the domain's other name along), then delete. |
| The terminal stays garbled after `kill -9` | Run `reset`. Normal exits, errors and signals restore the terminal themselves. |

## Verify or roll back

Review the proposed diff and its risks, then apply one change at a time through the configuration owner. If the base version changed, regenerate the preview. Repeat the same checks from the same network and verify the affected user journey. If a panel change made service worse, review intervening edits before restoring a known-good version through configuration history. DNS, certificate files and application releases need separate recovery.

When requesting support, include the gateway version, timestamp with time zone, affected finding IDs, sanitised evidence and the checks already tried. Remove credentials, cookies, private keys, internal addresses and sensitive query strings. Keep full configuration files and raw reports private.
