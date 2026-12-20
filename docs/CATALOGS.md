# Routing Consul and Nomad services by their tags

With the `docker` feature, the gateway can read a service catalog instead of Docker. A service opts in with tags in the same `key=value` form as the Docker labels (DOCKER.md lists them):

```hcl
# Nomad job (native service discovery, provider = "nomad")
service {
  name     = "shop"
  port     = "http"
  provider = "nomad"
  tags = [
    "ployrix.gateway.enable=true",
    "ployrix.gateway.hosts=shop.example.com",
  ]
}
```

```bash
ployrix-gateway --nomad http://127.0.0.1:4646 --email ops@example.com
ployrix-gateway --consul http://127.0.0.1:8500 --catalog-token-file /etc/ployrix-gateway/consul.token
```

- **Consul:** `GET /v1/catalog/services`, then `GET /v1/health/service/<name>?passing=true` for each tagged service: only instances whose checks pass get traffic. The instance's address (or its node's) and port are the target.
- **Nomad:** `GET /v1/services?namespace=*`, then `GET /v1/service/<name>?namespace=<ns>` for each tagged service. Services registered with Consul from Nomad (`provider = "consul"`) are read through `--consul`.
- All instances of a service share one upstream. An instance's own tags are used when it has any, else the service's; a key given twice keeps its first value; tags without `=` are ignored.
- The catalog is read at start and every 10 s; if it cannot be read, the last routes stay live and the error is in `GET /providers` (`mode` is `consul` or `nomad`).
- Only `GET` requests are sent. `--catalog-token-file` (absolute path) holds an ACL token sent as `X-Consul-Token` / `X-Nomad-Token`, read again for every list; give it read access to services and nodes only (Consul: `service_prefix "" { policy = "read" }`, `node_prefix "" { policy = "read" }`; Nomad: `namespace "*" { capabilities = ["read-job"] }`).
- A registrant chooses the address, so instances at link-local (cloud metadata), unspecified or multicast addresses are skipped, and loopback ones too unless `--catalog-allow-loopback` is given; addresses must be IPs (names are not resolved). Skipped instances are logged with the reason.
- `https://` needs `--catalog-tls-ca`; a token sent over plain `http://`, and plain `http://` to a public address, are logged as warnings.
- `--docker-allow-host` and `--docker-constraint` apply to catalogs too; whoever can register a service can claim any allowed name, as with Docker labels.

Limits: 2 000 services and 10 000 instances per read, 64 tags of at most 1 KiB per instance (others skipped); answers of at most 32 MiB and 15 s each; one whole read at most 60 s (else the last routes stay and the error is reported). Service, namespace and instance names outside letters, digits, `-`, `_` and `.`, or not starting with a letter or digit (Nomad's `_nomad-task-` ids excepted), are skipped.

Tested against miniatures of both APIs (`tests/catalog_provider.rs`), not yet against a running Consul or Nomad.
