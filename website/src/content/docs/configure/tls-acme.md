---
title: TLS and ACME
description: Serve HTTPS with your own certificates or with automatic ones from an ACME CA, including DNS-01 and wildcards. Options, defaults and common mistakes.
---

HTTPS needs a certificate for every site name. The gateway can use certificate files you give it, or it can get and renew certificates by itself from an ACME certificate authority such as Let's Encrypt.

Read this page when you want HTTPS on a site, when a certificate is about to expire, or when you need a wildcard certificate (`*.example.com`). At the end you will know the two ways to get a certificate, what each needs, and how to see what the gateway is doing. For a short walk-through of the common case see [Put a site behind HTTPS](/guides/https-lets-encrypt/).

Words used here, explained in [Concepts](/start/concepts/#certificate-sni-and-tls): certificate, SNI, ACME, HTTP-01, DNS-01.

An `https` listener ends TLS. The certificate is chosen by the SNI name. If any `https` listener exists, at least one certificate must exist in `certificates` or in `acme.certificates`. Without one the document is refused: `an https listener needs at least one certificate`.

## Your own certificates

Use this when you buy certificates, run your own authority or let another tool renew them.

```json
"certificates": [{
  "name": "site",
  "hosts": ["example.com", "www.example.com"],
  "cert_path": "/etc/ployrix-gateway/tls/site.pem",
  "key_path": "/etc/ployrix-gateway/tls/site.key"
}]
```

| Field | Default | Meaning | If set badly |
|---|---|---|---|
| `name` | none, required | A name for this certificate. | A duplicate is refused. |
| `hosts` | none, required | The host names it serves (`*.` wildcards allowed). | A host the certificate does not cover is refused. |
| `cert_path` | none, required | Absolute path of the PEM file: the certificate first, then the intermediate certificates. | A missing intermediate makes some clients fail. |
| `key_path` | none, required | Absolute path of the PEM private key. | A key that does not match the certificate is refused. |
| `default` | `false` | `true`: answers handshakes whose SNI matches nothing, or that send no SNI. At most one certificate may be the default. | Two defaults are refused. |

- Paths must be absolute.
- The gateway checks that the certificate is valid for every listed host and that the key belongs to it.
- Make the key file mode `0600`. A key readable by group or others loads with a warning. The key must be readable by the account that runs the gateway.
- Check the files before you apply them: `ployrix-gateway --check-config gateway.json` loads every certificate file the document names.

Files renewed by another tool are picked up without a reload. The gateway looks at the files every `certificate_watch_interval_ms` (default `10000`; `0` turns it off). A pair that does not load is refused and the old certificate keeps serving. Write new files by renaming a complete file over the old one, so the gateway never reads half a file.

## Automatic certificates (HTTP-01)

This is the normal choice for a public site. You need:

1. DNS records for every name that point at this server.
2. An `http` listener reachable from the internet on port 80. The authority fetches a file there.
3. An `https` listener, normally on port 443.

A complete example:

```json
{
  "version": 1,
  "listeners": [
    {"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
    {"name": "websecure", "address": "0.0.0.0:443", "protocol": "https"}
  ],
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}]}],
  "routes": [
    {"id": "to-https", "tenant": "me", "listeners": ["web"],
     "hosts": ["example.com", "www.example.com"], "action": {"type": "redirect_https"}},
    {"id": "site", "tenant": "me", "listeners": ["websecure"],
     "hosts": ["example.com", "www.example.com"],
     "action": {"type": "forward", "upstream": "app"}}
  ],
  "acme": {
    "directory_url": "https://acme-v02.api.letsencrypt.org/directory",
    "agree_to_terms": true,
    "contact": ["mailto:ops@example.com"],
    "storage_dir": "/var/lib/ployrix-gateway/acme",
    "certificates": [{"name": "site", "hosts": ["example.com", "www.example.com"]}]
  }
}
```

What this does: port 80 sends visitors to HTTPS, except for the authority's challenge, which the gateway answers itself. Port 443 serves the site with a certificate for `example.com` and `www.example.com`. The gateway asks Let's Encrypt for that certificate when it starts, stores it in `storage_dir`, and renews it before it expires.

| `acme` field | Default | Meaning | If set badly |
|---|---|---|---|
| `directory_url` | none, required | The authority's directory URL (`https://`). | A wrong URL means no certificate is ever issued. |
| `agree_to_terms` | none, required | Must be `true`: you agree to the authority's terms of service. | `false` is refused. |
| `contact` | none | `mailto:` addresses the authority may write to (expiry warnings). | Without one you get no warnings. |
| `storage_dir` | none, required | Absolute folder for the account key and the certificates. It is created with owner-only permissions. | A folder the gateway cannot write fails every order. |
| `renew_before_days` | `30` | Renew when the certificate expires within this many days. One that lives less than twice that long is renewed at half its lifetime. | A very small number leaves no time to react to a failure. |
| `ca_bundle` | system roots | PEM file of roots to trust for the authority's own HTTPS (a private CA). | |
| `certificates[].name` | none, required | A name for the certificate. | |
| `certificates[].hosts` | none, required | The names to put in it. | A name that does not point at this server fails the challenge. |
| `certificates[].challenge` | `http-01` | `http-01`, `tls-alpn-01` or `dns-01`. | A wildcard name with anything but `dns-01` is refused. |

A failed order leaves the current certificate serving, reports `failing` in `GET /certificates`, and retries after 5 minutes, then doubles the wait up to 24 hours. Retry at once with `POST /acme/renew/<name>` on the admin API, or `ployrix-gateway certificate renew <name>` with the panel or the terminal mode.

### Try without risk: the staging authority

Let's Encrypt limits how many certificates it issues. While you are only testing, use its staging directory as `directory_url`: `https://acme-staging-v02.api.letsencrypt.org/directory`. The certificates are not trusted by browsers, but the whole path can be tried. With the quick mode flags, use `--acme-staging`, and leave it out when it works.

For real certificates afterwards set `directory_url` to `https://acme-v02.api.letsencrypt.org/directory` and apply the document. The gateway orders every certificate again at once and serves the old one until the new one is there. After `domain add` with `--staging` that is `ployrix-gateway config export --output gateway.json`, this one change, and `ployrix-gateway config apply gateway.json`; in the panel it is under **Certificates**, **Managed (ACME)**, **Edit settings**.

### See what is happening

On a gateway whose admin API is reachable (for the installer's layout it is a socket):

```bash
sudo curl --unix-socket /run/ployrix-gateway/admin.sock \
  -H "Authorization: Bearer $(sudo cat /etc/ployrix-gateway/admin-token)" \
  http://localhost/certificates
```

The answer lists each certificate with its source (file or ACME), its state, the days left, the host names and the problem, if there is one. With the panel or the terminal mode use `ployrix-gateway certificate list`.

### A private CA

`acme.ca_bundle` is the absolute path of a PEM file of the roots to trust for the authority's own HTTPS endpoint. Quick mode: `--acme-ca <url>` and `--acme-ca-bundle <pem>`.

## Without port 80: TLS-ALPN-01

Some providers block port 80, and some servers should not open it. With `"challenge": "tls-alpn-01"` the authority checks the name in a TLS handshake on port 443 instead:

```json
"certificates": [{"name": "site", "hosts": ["example.com"], "challenge": "tls-alpn-01"}]
```

You need an `https` listener (or a `tcp` listener) that is reachable from the internet on port 443. No `http` listener is needed.

- A CDN or load balancer in front of the gateway must pass TLS through. One that ends TLS itself answers the check in the gateway's place, and the order fails.
- Wildcard names do not work with it: use `dns-01`.
- When several gateways serve the same names, use `http-01` or `dns-01`. Nodes pass only HTTP-01 checks on to each other, so the gateway refuses `tls-alpn-01` together with `cluster.challenge_peers`.

## Wildcards and DNS-01

Wildcard names need `"challenge": "dns-01"`. The gateway publishes the `_acme-challenge` TXT records itself, through a DNS provider's API:

```json
"acme": {
  "directory_url": "https://acme-v02.api.letsencrypt.org/directory",
  "agree_to_terms": true,
  "storage_dir": "/var/lib/ployrix-gateway/acme",
  "dns_provider": {"provider": "cloudflare", "api_token_file": "/etc/ployrix-gateway/cloudflare.token"},
  "certificates": [{"name": "site", "hosts": ["example.com", "*.example.com"], "challenge": "dns-01"}]
}
```

What this does: to prove that you control `example.com`, the gateway adds a TXT record through Cloudflare's API, waits for the authority to read it, and removes it. The token file holds the credentials. It is read for every call and never logged. Use mode `0600`.

Supported `provider` values: `cloudflare`, `digitalocean`, `hetzner`, `desec`, `gandi`, `vultr`, `linode`, `porkbun`, `hostinger` and `route53`, and [`rfc2136` and `acme_dns`](#any-other-dns-provider) for all others. Credentials differ by provider (an API token, or `ID:SECRET` for `porkbun` and `route53`). The table with each provider's permissions is in [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md#dnsprovider-acmedns_provider). Give the token only the right to edit DNS records of this zone.

### Any other DNS provider

**You run the name server** (BIND, Knot, PowerDNS): the gateway sends it signed updates.

```json
"dns_provider": {"provider": "rfc2136", "server": "ns1.example.com", "api_token_file": "/etc/ployrix-gateway/acme.key"}
```

`tsig-keygen -a hmac-sha256 acme-key` writes the key file. In BIND, allow the key to change only the challenge records:

```
key "acme-key" { algorithm hmac-sha256; secret "…"; };
zone "example.com" {
  type primary;
  file "example.com.zone";
  update-policy { grant acme-key name _acme-challenge.example.com. TXT; };
};
```

**Your provider has no API**: run an [acme-dns](https://github.com/joohoi/acme-dns) server, or use one you trust, and lead the challenge name there once.

1. Register, and keep the answer: `curl -X POST https://auth.example.org/register > /etc/ployrix-gateway/acme-dns.json`
2. At your DNS provider, make `_acme-challenge.example.com` a CNAME to the `fulldomain` in that file.
3. Set the provider:

```json
"dns_provider": {"provider": "acme_dns", "api_url": "https://auth.example.org", "api_token_file": "/etc/ployrix-gateway/acme-dns.json"}
```

For several domains, register once for each and put the answers in one object: `{"example.com": {…}, "example.org": {…}}`.

**One zone for all challenges**: when `_acme-challenge.example.com` is a CNAME, the gateway puts the record where it leads, with every provider. The token then needs rights on that one zone only. Use a zone without wildcard records: next to one, a new record could take a name of yours out of the wildcard, and the gateway refuses to write it there.

### A hook

Instead of a provider you can give `dns_hook`, an HTTP endpoint that publishes records (`POST <endpoint>/present` and `/cleanup`). Use one of `dns_hook` and `dns_provider`, not both.

:::note
The provider integrations are tested against miniatures of each API, and Cloudflare also through a full issuance. They have not been tested against every live service.
:::

## Several gateways

When several gateways serve the same names, list the other nodes' HTTP listener addresses in `cluster.challenge_peers`. A challenge this node does not know is asked of them. See [Nodes](/manage/nodes/).

## Common problems

| Symptom | Likely cause | See |
|---|---|---|
| The browser says the certificate is invalid. | The staging authority is in use, or the certificate does not list the name. | Check `directory_url` and `hosts`. |
| No certificate is ever issued. | Port 80 is closed, or DNS does not point at this server. | [Troubleshooting](/operate/troubleshooting/#https-and-certificates) |
| `an https listener needs at least one certificate` | An `https` listener and no certificate. | Add `certificates` or `acme.certificates`. |
