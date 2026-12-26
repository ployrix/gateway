# Migration from Traefik (hosts of the Ployrix platform)

> To move a standalone NGINX, Traefik or Caddy setup to the gateway, see [admin/MANAGE → Import](admin/MANAGE.md#import-from-another-proxy). This page is about something else: hosts run by the Ployrix platform, a separate product. The scripts, settings and tests it names (`scripts/switch-proxy.sh`, `install.sh`, `crates/server`, `ployrix-deploy`) belong to the platform and are not part of this repository.

**Kept as a record.** Since 2026-12-23 Ployrix Gateway is the platform's only proxy: the platform no longer runs Traefik, has no shadow mode and no switch between the two, and its own documentation (`docs/ingress.md`, `docs/upgrade.md` there) says how a host with Traefik is updated. What follows describes the versions before that, which could run either one.

## While both proxies were supported
- `PLOYRIX_INGRESS_PROVIDER` accepts `traefik` (the default) and `ployrix-gateway`. With `ployrix-gateway`, Ployrix builds `LocalIngress::Gateway` at startup and pushes the whole routing document to the gateway's admin API; Traefik settings are ignored and Traefik is not touched.
- Settings (`crates/server/src/config.rs`, `gateway_config`):

| Variable | Default | Meaning |
|---|---|---|
| `PLOYRIX_GATEWAY_TOKEN_FILE` | required | File with the admin API bearer token (at least 32 characters). |
| `PLOYRIX_GATEWAY_ADMIN` | `127.0.0.1:9901` | Admin API, loopback only. |
| `PLOYRIX_GATEWAY_HTTP` | `0.0.0.0:80` | Plain-HTTP listener (also answers HTTP-01). |
| `PLOYRIX_GATEWAY_HTTPS` | `0.0.0.0:443` | HTTPS listener; `off` serves plain HTTP only. Opened only while a certificate exists. |
| `PLOYRIX_GATEWAY_VERIFY` | `127.0.0.1:8081` | Verify-probe listener, loopback only. |
| `PLOYRIX_GATEWAY_ACME` | `on` | `on` accepts the CA's terms, as Traefik's resolver does; `off` refuses HTTPS domains without a configured certificate. |
| `PLOYRIX_GATEWAY_ACME_DIRECTORY` | Let's Encrypt production | ACME directory URL. |
| `PLOYRIX_GATEWAY_ACME_EMAIL` | none | Contact address. |
| `PLOYRIX_GATEWAY_ACME_DIR` | `<data dir>/gateway-acme` | Account and certificate storage, absolute, as the gateway sees it. |
| `PLOYRIX_GATEWAY_ACME_CA_BUNDLE` | none | Extra roots for a private CA. |
| `PLOYRIX_GATEWAY_ACME_DNS_DIR` | `PLOYRIX_ACME_DNS_DIR`, absolute | Ployrix's DNS-01 credential directory as the gateway sees it; the gateway reads `password` from it on every call (so it needs read access; no restart after a rotation). |
| `PLOYRIX_GATEWAY_ACCESS_LOG` | none | The gateway's `--access-log-file`, read by the requests and traffic views (`PLOYRIX_TRAEFIK_ACCESS_LOG` wins if both are set). |
| `PLOYRIX_GATEWAY_MAX_CONNECTIONS_PER_CLIENT` | unset (the gateway's 256) | `limits.max_connections_per_client` of the routing document, 0 (off) to 1000000. `install.sh --gateway` and `switch-proxy.sh --to gateway` write `0` when Docker hands the gateway one address for many clients (rootless Docker; Docker with iptables off; IPv6 on a host with a public IPv6 address while ip6tables is off, the default before Docker 27), and warn: there the limit would refuse unrelated visitors together. See [DOCKER.md](DOCKER.md#client-addresses-behind-published-ports). An agent reads `PLOYRIX_AGENT_GATEWAY_MAX_CONNECTIONS_PER_CLIENT`. |
| `PLOYRIX_GATEWAY_CONTAINER` | none | The gateway's container, attached to organizations' networks like Traefik's. Turns on the bind addresses below. |
| `PLOYRIX_GATEWAY_BIND_HTTP` | `0.0.0.0:80` with a container | Where the gateway listens inside its container; Docker publishes it on `PLOYRIX_GATEWAY_HTTP`. Without a container and without these settings, the gateway listens on the addresses Ployrix reaches. |
| `PLOYRIX_GATEWAY_BIND_HTTPS` | `0.0.0.0:443` with a container | Same for HTTPS. |
| `PLOYRIX_GATEWAY_CERT_DIR` | unset | Uploaded certificates: Ployrix writes `certs/<id>.crt` and `certs/<id>.key` (key 0640, folder 2750, setgid) here. Give `certs/` a group only Ployrix's user and the gateway share (for example `ployrix-gw-certs`), mount the folder read-only into the gateway and add that group to it (`--group-add`). Without it, domains with an uploaded certificate are refused one by one, named with the reason. |
| `PLOYRIX_GATEWAY_CERT_DIR_IN_GATEWAY` | `PLOYRIX_GATEWAY_CERT_DIR` | The same folder as the gateway sees it. |
| `PLOYRIX_GATEWAY_BIND_VERIFY` | `0.0.0.0:8081` with a container | Same for the verify listener, published on loopback `PLOYRIX_GATEWAY_VERIFY`. Set it to the gateway's panel-network address (below); the default answers the apps' networks and Ployrix warns at start. |

- In a container, run the gateway like shipped Traefik: first on the private `ployrix-panel` network at a fixed address with the default route there, then joined to the apps' network (Ployrix joins it to organization networks). Its admin API and verify listener bind to the panel address only, so app containers cannot reach them on their networks; Docker publishes them on loopback:

  ```sh
  docker run -d --name ployrix-gateway \
    --network name=ployrix-panel,ip=172.31.254.3,gw-priority=1 \
    -p 80:80 -p 443:443 -p 127.0.0.1:8081:8081 -p 127.0.0.1:9901:9901 \
    --cap-drop ALL --cap-add NET_BIND_SERVICE --security-opt no-new-privileges:true \
    -v /etc/ployrix/gateway-token:/run/gateway-token:ro -v /var/lib/ployrix-gateway:/state \
    -v /var/lib/ployrix/gateway-certs:/uploads:ro --group-add "$(getent group ployrix-gw-certs | cut -d: -f3)" \
    -v /var/log/ployrix-gateway:/logs \
    -v /etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt:ro -e SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    ployrix-gateway:<version> --admin 172.31.254.3:9901 --admin-token-file /run/gateway-token --state-dir /state \
      --access-log-file /logs/access.log
  docker network connect <apps network> ployrix-gateway
  ```

  The image (`FROM scratch`) has no CA certificates: the host's bundle is mounted read-only (RHEL-like hosts: `/etc/pki/tls/certs/ca-bundle.crt`), or the gateway cannot reach Let's Encrypt and refuses certificate imports ("no CA certificates were loaded"). `install.sh --gateway` does this.

  `/var/lib/ployrix-gateway` belongs to the image's user (`install -d -m 0700 -o 65532 -g 65532 /var/lib/ployrix-gateway`): the image has no folders of its own, so a new named volume would be root's and the gateway could not keep its state.

  with `PLOYRIX_GATEWAY_ACCESS_LOG=/var/log/ployrix-gateway/access.log` (the requests view and traffic counts; folder owned by 65532 with Ployrix's group, mode `2750`), `PLOYRIX_GATEWAY_CONTAINER=ployrix-gateway`, `PLOYRIX_GATEWAY_BIND_VERIFY=172.31.254.3:8081`, `PLOYRIX_GATEWAY_CERT_DIR=/var/lib/ployrix/gateway-certs` and `PLOYRIX_GATEWAY_CERT_DIR_IN_GATEWAY=/uploads`. `gw-priority=1` keeps the published ports on the panel address after other networks are joined (without it Docker moves them and the loopback ports stop answering). At start the controller (and an agent) reads the container's `--admin` and the verify bind address and warns when either listens on every address or on the gateway's address in an apps or organization network. Keeping app containers off the panel address itself relies on Docker's isolation between bridge networks (standard on Linux; OrbStack does not apply it). The admin API still needs the bearer token, and the verify route's header is an HMAC-SHA256 of the domain id under that token, so neither opens on reachability alone.

- Every HTTPS domain not covered by a configured certificate gets its own HTTP-01 certificate (`ployrix-host-<hash>`), merged under configured ones.
- Wildcard holders become DNS-01 certificates. The gateway calls Ployrix's `/api/v1/internal/acme-dns` endpoint (below `PLOYRIX_PANEL_UPSTREAM`) as the `local` proxy, with the same `httpreq` requests Traefik sends, so the endpoint's checks (token, switched-on wildcard, CNAME, value format, rate limits) apply unchanged. Without `PLOYRIX_PANEL_UPSTREAM` there is no hook and wildcard holders are refused.
- Remote servers: each agent can drive its own gateway on that server (`PLOYRIX_AGENT_INGRESS_PROVIDER=ployrix-gateway` and `PLOYRIX_AGENT_GATEWAY_*`, docs/agent.md). The admin token stays on that server; the controller sends typed routes over the agent's mutual-TLS channel.
- Going back to Traefik (the controller's or a server's agent's `INGRESS_PROVIDER` unset): domains that still use `cache` or `login_guard` are left out of Traefik's routes, each marked `error` with a message naming the domain and the fix (remove the rule, or serve that server with the gateway again); a deployment switching one of them fails with that message. The server's other domains are routed as usual. Test: `a_server_back_on_traefik_leaves_out_only_the_gateways_domains`.
- Rules only the gateway has, through Ployrix's domain rules: `compress` (Traefik has it too), `cache` and `login_guard` (tested on real Docker in `domain_rules_through_gateway`). PHP-FPM `max_connections` belongs to the gateway's `php` routes, which Ployrix's domains do not produce (Ployrix's PHP sites run in their own containers), so it is not a domain rule.
- Uploaded certificates (`certificate_id`): written to the certificate directory and served for the domains that name them (a changed certificate is a new name in the document, so the gateway reloads it); tested on real Docker in `uploaded_certificate_through_gateway` (served, replaced, old one no longer served). The same holds on remote servers through `PLOYRIX_AGENT_GATEWAY_CERT_DIR`.
- Rules the gateway still refuses: a domain-specific `cert_resolver`, external `middlewares`, custom `entrypoints`. `waf` works when the host runs the WAF (`PLOYRIX_WAF_SUBNET`): the domain's public route goes through the Coraza hop as with Traefik, and with no WAF on the host the domain is refused. A domain with a refused rule keeps its previous live route and its deployment fails with the reason; the other domains are pushed. It never falls back silently.
- A deployment whose domain uses a rule the gateway refuses ends `failed` with code `proxy_refused_rules` and the reason (no retries); its previous release keeps the route. With strip-prefix, a request header `X-Forwarded-Prefix` equal to the stripped prefix is dropped rather than refused: the gateway sends it itself, as Traefik's StripPrefix does.
- Real-Docker deploy suites through the gateway in a container: `PLOYRIX_GATEWAY_IMAGE=ployrix-gateway:dev cargo test -p ployrix-deploy --features docker-tests --test docker -- through_gateway`.
- Remote wildcard certificates (Traefik or gateway): the server's agent relays DNS-01 to the controller over its mutual-TLS channel (`PLOYRIX_AGENT_ACME_DNS_*`, docs/agent.md); the controller checks them as the server the agent's certificate names.
- Beside Traefik before a switch (shadow mode, below): tested on real Docker in `traefik_with_a_shadow_gateway_beside_it`.

## Switching a host (Traefik ↔ gateway)
One command on the host does all of it, and puts everything back if any step fails or a domain that answered before no longer does:
```bash
sudo scripts/switch-proxy.sh --to gateway --gateway-image <ref>
sudo scripts/switch-proxy.sh --to traefik        # back
```
It finds Traefik's container (or `--traefik-container <name>`), asks every domain of Traefik's file once over HTTPS on this host, prepares the gateway's token and folders as `install.sh --gateway` does, keeps a copy of `/etc/ployrix/ployrix.env` (`ployrix.env.before-switch-<time>`), copies Traefik's certificate stores, stops Traefik (kept, with its restart policy off), starts the gateway container on 80/443, restarts Ployrix, waits for the routes, imports the certificates (the admin token goes to curl in a header file, never on a command line) and asks every domain again. A domain with no answer, a new 5xx or a certificate that no longer verifies counts as a failure. `--dry-run` asks the domains and prints the plan without changing anything. With no domain in Traefik's file it stops unless `--no-domains` is given (nothing could be compared). Only the keys it writes are added or removed; other `PLOYRIX_GATEWAY_*` settings stay and are named. The environment file is rewritten beside itself and renamed, a lost session or Ctrl-C half-way rolls back too, and a rollback that does not end with the old proxy running and Ployrix ready says `ROLLBACK FAILED` with the steps to finish by hand. Root never follows a link at `gateway-certs` (Ployrix's user creates it), and only regular files are taken from Traefik's certificate volume. Going back stops the gateway (kept), starts Traefik again and removes the gateway's lines from the environment file. Tested with stub `docker`, `systemctl` and `curl` on a clean Ubuntu container (`scripts/test-switch-proxy.sh`: switch, back, automatic rollback, refusals); not yet run on a real host. Remote servers still follow the steps below.

By hand, or on a remote server:

1. Check first: `ployrix-cli proxy-check --server <local|server> --to ployrix-gateway` (or `GET /api/v1/proxy/switch-check`). It lists every domain of that host whose rules the target lacks (for the gateway: external `middlewares`, named `entrypoints`, a domain-specific `cert_resolver`; for Traefik: `cache`, `login_guard`) and the host settings some domains need (an uploaded certificate needs the gateway's certificate directory). The command exits 1 while any domain blocks the switch. Change those domains' rules until it says `ready`.
2. Start the gateway container as above, on ports of its own (Traefik still holds 80/443), and run it beside Traefik in shadow mode:
   - `PLOYRIX_GATEWAY_SHADOW=on` with Traefik still the ingress (`PLOYRIX_INGRESS_PROVIDER` unset), plus the gateway's `PLOYRIX_GATEWAY_TOKEN_FILE`, `PLOYRIX_GATEWAY_ADMIN`, and its own `PLOYRIX_GATEWAY_HTTP` and `PLOYRIX_GATEWAY_VERIFY` (required, on loopback addresses; a port Traefik uses is refused at start). In a container (`PLOYRIX_GATEWAY_CONTAINER`, not Traefik's) `PLOYRIX_GATEWAY_BIND_VERIFY` must name its panel-network address, because it joins every organization's network; the start-up check warns when its admin API or verify listener answers app networks. `PLOYRIX_GATEWAY_HTTPS` is off unless given; ACME is always off in shadow mode (Traefik holds port 80, and a shadow must not spend the CA's limits). `PLOYRIX_GATEWAY_CONTAINER` names its container so it joins every organization network Traefik joins.
   - The shadow has no web application firewall (the firewall's engine holds Traefik's document); firewalled domains show as `different`.
   - Every write of Traefik's routes also goes to the gateway (all routes, with no certificate choice; at most 5 s, then it is recorded and logged, and the gateway's 30-second reconcile applies the newest routes again). A gateway that is down or refuses a domain never changes what Traefik serves or fails a deployment.
   - Compare: `ployrix-cli proxy-shadow` (or `GET /api/v1/proxy/shadow-check`). Per domain it shows the targets each proxy reads back and the status of a request through each one's verify listener: `same`, `different`, or `refused` (rules the gateway lacks). It exits 1 while any domain differs or the last push failed.
   - On a server, its agent runs the shadow: `PLOYRIX_AGENT_GATEWAY_SHADOW=on` with the server's Traefik still the proxy (`PLOYRIX_AGENT_TRAEFIK_DIR` set, `PLOYRIX_AGENT_INGRESS_PROVIDER` unset) and the same rules with `PLOYRIX_AGENT_GATEWAY_*` keys (Ployrix repository, `docs/agent.md`, "Shadow mode on a server"). Compare with `ployrix-cli proxy-shadow --server <server>` (or `GET /api/v1/proxy/shadow-check?server=<id>`): the agent compares on the server and only the report comes back.
3. Switch: remove `PLOYRIX_GATEWAY_SHADOW`, then set `PLOYRIX_INGRESS_PROVIDER=ployrix-gateway` (remote: `PLOYRIX_AGENT_INGRESS_PROVIDER`, with `PLOYRIX_AGENT_TRAEFIK_DIR` unset), stop Traefik and give 80/443 to the gateway, restart Ployrix (or the agent). Seconds of refused connections are expected while the ports move. Ployrix pushes every route at start; the gateway obtains certificates itself (HTTP-01; wildcards through Ployrix's DNS-01 endpoint).
   - Keep Traefik's certificates: right after the restart, `docker cp <traefik container>:/acme/acme.json ./acme.json`, `ployrix-cli proxy-import-certs ./acme.json`, then delete the copy (it holds private keys). The gateway serves every certificate of the store that a CA it trusts issued (the host's bundle; not Let's Encrypt staging), is valid for a domain it manages, has a matching key and more than a day left, and renews it itself later; domains without one get new certificates as above. Certificates the gateway requested in the seconds before the import are kept when they last longer. On a remote server, run there: `docker cp <traefik container>:/acme/acme.json ./acme.json`, then `sudo ployrix-agent gateway-import-certs ./acme.json` (its gateway's loopback admin API and token file from `PLOYRIX_AGENT_GATEWAY_ADMIN` / `_TOKEN_FILE`, or `--admin` / `--token-file`); the keys never leave that server.
4. If a domain still blocks (a rule changed after the check), Ployrix leaves only that domain out, marks it `error` with the reason, and logs one warning at start (or when the server's agent connects) naming every such domain and rule; the other domains are served. A deployment that would switch such a domain fails with `proxy_refused_rules` and keeps its previous release.
5. Going back is the same in reverse (`--to traefik`); Traefik's dynamic directory and ACME store are left untouched by the gateway, so they are still there.

## Rollback
Set `PLOYRIX_INGRESS_PROVIDER=traefik`, restart Ployrix, move the ports back, start Traefik. Ployrix rewrites Traefik's file from the database at startup (`sync(None)`), so no state is lost. Traefik's ACME store was left untouched, so it serves the certificates it had and renews them itself; certificates the gateway obtained stay in its own storage and are not copied to Traefik.

## Upgrading the gateway: changed defaults
The production-readiness changes of 0.1.0-beta.1 changed four defaults (per-client connection limit 256, idle connection timeout 75 s, slow-reader timeout 60 s, upstream response body idle timeout 5 min). The table, what each one does when a document does not set it, and how to keep the old behaviour are in [CHANGELOG.md](CHANGELOG.md), "Migration notes (behaviour changes)". Ployrix-managed hosts get the new defaults with the gateway binary; the routing document Ployrix pushes sets none of these fields.

