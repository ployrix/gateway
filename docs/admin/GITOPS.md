# Configuration as code (GitOps)

The gateway's configuration is one JSON document. The panel keeps every
applied document as a numbered version; the `ployrix-gateway` command line
reads and changes it over the management API with an API token, so the
API's validation, guards, version check and audit log apply exactly as in
the panel. Nothing here touches the gateway's files directly.

## Token

Create a token under **Users and access → API tokens** with the scopes the pipeline
needs, and store it as a CI secret:

| Job | Scopes |
|---|---|
| Validate and diff on every pull request | `read` |
| Apply after merge | `read`, `config_write` (`certificates` too if the document changes certificates) |
| Apply changes only an owner may make | an owner's token with `settings` as well |

A token is what its scopes say, whoever made it. With `read`,
`config_write` a pipeline changes what an Operator may change: routes,
upstreams on other machines, middleware, site roots under `/var/www`,
`/srv` or the sites folder. That is the token to give a pipeline. The
changes kept to owners (host paths and certificate files, sockets, targets
on this machine, link-local or metadata addresses, outbound endpoints and
secret files, a listener's `trusted_proxies`, `trust_all_peers` and
`proxy_protocol`, `cluster` peers, the panel's own `system` items) are
refused with 403 unless the token belongs to an owner and also carries
`settings`. Such a token can change the host's side of the gateway: keep
it out of ordinary pipelines, and apply owner-only changes by hand or from
a protected job.

The command line takes the token from a file (`--token-file`, mode 600 or
400, or `$PLOYRIX_GATEWAY_TOKEN_FILE`) or from `$PLOYRIX_GATEWAY_TOKEN`,
never from an argument. The panel address comes from `--url` or
`$PLOYRIX_GATEWAY_URL`; plain HTTP is refused unless it is loopback, and
`--ca-file` adds a private CA.

## Commands

| Command | What it does | Exit status |
|---|---|---|
| `config validate <file>` | the server validates the document; nothing changes | 0 valid, 3 invalid |
| `config diff <file>` | running configuration against the file, path by path | 0 same, 3 the file does not fit the schema, 5 different |
| `config apply <file> [--base <v>] [--note <text>] [--dry-run]` | validates, shows the changes, applies them as a new version | 0 applied (or nothing to apply), 3 invalid, 4 the running version is not `<v>` |
| `config export [--output <file>]` | the running document, keys sorted, so it diffs cleanly | 0 |
| `config history` | versions: number, when, who, note | 0 |
| `config rollback <version> [--dry-run \| --yes]` | applies an earlier version again, as a new version; without `--yes` it only shows the differences | 0, 4 if someone changed it first |

Every command takes `--json` for machine-readable output. Exit statuses are
stable: 0 ok, 1 error (transport, server, local file), 2 usage, 3 invalid
configuration, 4 conflict (stale version), 5 drift found by `config diff`,
6 permission denied (unknown, expired or under-scoped token), 7 a critical
finding from `security posture`.

## Workflow

1. Start the repository from the running configuration:

   ```bash
   ployrix-gateway config export --output gateway.json
   ```

   The file becomes the whole configuration. One that leaves out what leads
   to the panel is refused with exit 3, since nobody would reach the panel
   after it: its own `system` routes with their names, action and upstream, a
   listener where they answer now, and a certificate for their names. What is
   missing is named; `--without-panel` applies the file all the same.

2. On each pull request, validate and show what would change:

   ```bash
   ployrix-gateway config validate gateway.json
   ployrix-gateway config apply gateway.json --dry-run
   ```

   A token with `read` alone is enough. It may not apply, so its dry run
   ends after the validation and the differences, exits 0, and says what it
   did not check (`"permissions_checked": false` with `--json`): whether the
   token of the apply may make these changes, uploaded sites and firewall
   rules. A change that token may not make is refused after the merge, with
   exit 6. A dry run with a token that may apply checks this as well.

   No dry run finds out whether the gateway can run the file: a listener's
   port may be in use, for example. Every dry run says so, and with `--json`
   `not_checked` names what was left out (`gateway_activation` is this one;
   the list is in [CONFIGURATION.md](../CONFIGURATION.md)) and `warnings`
   what the apply will only warn about.

3. After merge, apply with the version the reviewed change was planned
   against, so a change made in the panel meanwhile is not overwritten:

   ```bash
   ployrix-gateway config apply gateway.json --base "$REVIEWED_VERSION" --note "git $GITHUB_SHA"
   ```

   Exit 4 means the running configuration moved: export again, merge, and
   repeat. Without `--base` the command applies over whatever is running.

4. Detect changes made outside Git (for example in the panel) on a
   schedule:

   ```bash
   ployrix-gateway config diff gateway.json   # exit 5: drift
   ```

5. Undo: `config history`, then `config rollback <version> --yes`, then
   export and commit the result so the repository matches again.

Each apply is one new version in the panel's history and one audit entry
(`config.apply`, with the note). With further gateway nodes, the panel
pushes the new version to each node in turn; `node list` exits 5 while a
node does not run it (see [HA.md](HA.md)). This is sequential, not
atomic across nodes.

## Secrets in the document

An export made with a `config_write` token holds the document as the
gateway runs it: basic-auth password hashes and request header values
(which may carry upstream credentials) included. Keep such a repository
private, or keep those values out of Git. An export with a `read`-only
token shows them as `(redacted)`. `config validate` and `config apply`
refuse such a file with exit 3 and name the place, whatever the token may
see and also on a new route: the placeholder would be the value from then on.

A new password hash or header value alone is a change too: `config diff`
lists its path, exits 5, and shows neither the old nor the new value. A
`read`-only token cannot see these values, so `config diff` lists them as
`not compared` (`not_compared` with `--json`): use a `config_write` token
where a replaced secret must be noticed.

The paths of secret files (`api_key_file`, `client_secret_file`,
`cookie_key_file`, `api_token_file`, `password_file`) are shown as
`(redacted)` to every reader who is not an owner (a token: an owner's with
`settings`). Here the placeholder is safe to apply back: left where it was
read, on the same item, it means "keep the stored path" and is no change,
whoever applies it. The path in an AI provider's `base_url` is shown and kept
the same way. On another item, on a new one, or where no path is stored, it is
refused. A file with the real paths can be applied without them being seen:
`config diff` then lists them as `not compared`, and `config apply` leaves it
to the server to find that nothing is new (`"unchanged": true` with `--json`).
An export for an archive that must hold the real paths needs an owner's token
with `settings`. Certificate private keys are never part of the document: they
are imported separately (`certificate import`) and referenced by path.

## Example: GitHub Actions

```yaml
name: gateway
on:
  pull_request:
    paths: [gateway.json]
  push:
    branches: [main]
    paths: [gateway.json]
jobs:
  check:
    if: github.event_name == 'pull_request'
    runs-on: ubuntu-latest
    env:
      PLOYRIX_GATEWAY_URL: ${{ vars.GATEWAY_URL }}
      PLOYRIX_GATEWAY_TOKEN: ${{ secrets.GATEWAY_READ_TOKEN }}
    steps:
      - uses: actions/checkout@v4
      - run: ployrix-gateway config validate gateway.json
      - run: ployrix-gateway config apply gateway.json --dry-run
  apply:
    if: github.event_name == 'push'
    runs-on: ubuntu-latest
    environment: production   # required reviewers, if the repository uses them
    env:
      PLOYRIX_GATEWAY_URL: ${{ vars.GATEWAY_URL }}
      PLOYRIX_GATEWAY_TOKEN: ${{ secrets.GATEWAY_WRITE_TOKEN }}
    steps:
      - uses: actions/checkout@v4
      - run: ployrix-gateway config apply gateway.json --note "git ${{ github.sha }}"
```

The runner needs the `ployrix-gateway` binary on its path (see
[STANDALONE.md](../STANDALONE.md)) and network access to the panel; a
self-hosted runner next to the gateway avoids opening the panel to the
internet.
