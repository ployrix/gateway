---
title: Several gateways (nodes)
description: "Feed more than one gateway from one panel, keep them in sync, and put a load balancer in front for failover."
---

One gateway is a single point of failure. To keep your sites up when a server dies, you run two or more gateways on different servers. This page shows how one panel feeds all of them the same configuration, how to enroll a remote gateway (a node), and how to check that they agree. Use it when one server is no longer enough. Before you start, you need the panel ([The admin panel](/manage/admin-panel/)) and a second server with the gateway installed.

How it works in short: the panel stays the only place where configuration is written. Every version it applies goes to the primary gateway first, then to each node, one at a time. The gateways do not talk to each other and need no agreement protocol, because each one runs a complete, validated document. The panel is not in the traffic path: if it is down, the gateways keep serving their last configuration.

The rollout is sequential, not atomic. It stops at the first node that fails. Later nodes keep their previous version and show as drift (a node that runs another version than the panel). A rollout starts no further node after 40 seconds; the rest wait for the next round. The panel pushes the running version to drifted nodes again every 30 seconds, and a node that fails there does not stop the others.

## Words

| Word | Meaning |
|---|---|
| Primary | The gateway on the panel's own host. |
| Node | Another gateway that receives each applied version. |
| Invite | A single-use code, valid 30 minutes, that lets one remote node enroll. |
| Enroll | The node gets its key, certificate and token. |
| Drift | A node runs a version other than the panel's. |

## Local nodes

A node on the panel's own host (loopback or a Unix socket):

```bash
ployrix-gateway-admin node add edge-local --address 127.0.0.1:9902 --gateway-token-file /etc/ployrix-gateway/node.token
ployrix-gateway-admin node remove edge-local
```

## Remote nodes

Remote nodes talk to the panel over mutual TLS: each side proves who it is with a certificate.

1. On the panel's host, create a single-use invite (valid 30 minutes). The address is where the panel will reach the node:

   ```bash
   ployrix-gateway-admin node invite edge1 --address 10.0.0.7:9901
   ```

2. On the remote node, enroll. The code is read from standard input or `--invite-file`, never from an argument, so it does not show in process lists:

   ```bash
   ployrix-gateway-admin node enroll --panel https://admin.example.com/ --panel-ca ca.pem
   ```

   This writes the node's key, certificate (valid 90 days), the panel's node CA and a token. `--dir` chooses the folder.

   If the gateway runs under its own account (`User=` in its unit), make the folder first and give it to that account. Run as root, `enroll` and `renew` give the files they write to the folder's owner:

   ```bash
   install -d -m 0700 -o ployrix-gateway -g ployrix-gateway /etc/ployrix-gateway/node
   ```
3. Start the node's gateway with the flags `enroll` prints: `--admin`, `--admin-tls-cert`, `--admin-tls-key`, `--admin-client-ca` and `--admin-token-file`. Give it a `--node-id` and a `--state-dir`. See [The admin API listener](/manage/admin-api/#tls-and-mutual-tls).
4. Renew before the certificate expires, weekly. The repository has a timer for it:

   ```bash
   ployrix-gateway-admin node renew
   ```

   `deploy/systemd/ployrix-gateway-node-renew.timer` does this for `--dir /etc/ployrix-gateway/node`.

A remote node's certificate is revoked when you run `node remove <name>`.

## Check and repair

The commands need an API token ([Use the CLI with an API token](/guides/cli-token/)).

```bash
ployrix-gateway-admin node list     # exit 5 when a node is out of sync
ployrix-gateway-admin node sync     # push the running version again
```

`node list` shows whether each node runs the running version. Exit status `5` means at least one does not, so a monitoring job can use it.

## Failover

The gateways do not move IP addresses. Put something in front of them that sends clients only to healthy gateways, and point its health check at each gateway's `/readyz`:

| Option | Notes |
|---|---|
| A cloud or hardware load balancer | The simplest and recommended. Health-check each gateway on `/readyz`. |
| A floating IP with VRRP (keepalived) | Two gateways on the same network. The backup takes the address when the check fails. |
| DNS with health checks | Several A or AAAA records, removed when a check fails. Failover takes as long as the records' TTL. |

Long connections (WebSocket, streaming) on a gateway that stops must be reopened by clients. Requests in flight when a gateway stops with `SIGTERM` are drained for `--drain-seconds` (default 30) while traffic moves away.

## What must be the same on every node

- The same gateway version, or a newer one.
- The same certificates (ACME accounts per node, or certificates imported through the panel).
- The same reachable backends.
- For ACME across nodes, set `cluster.challenge_peers`, so a validation request that reaches the wrong node is forwarded. See [Modules, cluster and country database](/configure/modules-cluster/).
- Static sites uploaded in the panel reach nodes when each node runs with `--content-dir` set to the same path as the panel's `--sites-dir`.

## Rate limits and quotas

Rate limits and quotas count over all gateways together. There is nothing to set. A limit of 100 requests a second is 100 for one visitor, whichever gateway answers.

The panel keeps the counts together, about once a second. Requests never wait for it, so this is not exact to the last request: a visitor who spreads requests over several gateways can get one burst from each before the others know. The servers' clocks must agree, so run NTP on them.

The column **Limits** in the panel's Nodes list shows `On its own` for a gateway that counts alone, and why: it cannot be reached, or its version is older. Connection limits, the login guard and AI budgets are always counted by each gateway for itself.

## What happens when

| Event | Behaviour |
|---|---|
| The panel is down | Gateways keep serving their last valid configuration, and each counts rate limits and quotas alone. Nothing can be changed until it is back. |
| A node is unreachable | The rollout stops at that node. Later nodes keep their version and show as drift. The apply itself succeeds on the primary. The panel retries every 30 seconds, with growing pauses. |
| A node refuses a document | It keeps its previous configuration. The rollout stops and reports the node's error. |
| Two people apply at once | The second gets a conflict (CLI exit `4`) and must read again. |
| A node's certificate expires | The connection is refused in both directions. Run `node renew`. |

Full guide: [HA.md](https://github.com/ployrix/gateway/blob/main/docs/admin/HA.md).
