---
title: GitOps and CI
description: "Keep the gateway configuration in Git, review changes in pull requests and apply them from a pipeline with an API token."
---

GitOps means the configuration lives in a Git repository and a pipeline applies it. A change is a pull request that people review, and the pipeline checks it before it reaches the gateway. You get a history of who changed what and why, and a way to find changes made by hand.

Use it when more than one person edits the configuration, or when you want review before a change goes live. At the end a pull request validates your file and previews the change, and a merge applies it. This needs panel or terminal mode: the pipeline talks to the management API with the CLI ([Command line](/manage/cli/)).

The management CLI reads and changes the configuration over the management API with an API token. The API's validation, version check and audit log apply as in the panel. Every apply becomes a numbered version, so a bad merge is undone with `ployrix-gateway config rollback <version> --yes`.

## Words

| Word | Meaning |
|---|---|
| Version | A numbered copy of the configuration kept by the panel. Every apply makes one. |
| `--base` | The version your change was made from. If the running version moved since, the apply is refused (exit `4`) so you never overwrite someone else's change. |
| Drift | The running configuration differs from the file in Git (exit `5` of `config diff`). |

## Create a token

Under **Users and access → API tokens**, make a token with the scopes the job needs:

| Job | Scopes |
|---|---|
| Validate and diff on a pull request | `read` |
| Apply after merge | `read`, `config_write` (plus `certificates` if certificates change) |

A token with `read` and `config_write` can change what an Operator may change. Changes kept to owners are refused unless the token belongs to an owner and also has `settings`. Do not give that token to an ordinary pipeline.

Give the token to the CLI in a file (`--token-file`, mode 600 or 400) or in `$PLOYRIX_GATEWAY_TOKEN`. The panel address is `--url` or `$PLOYRIX_GATEWAY_URL`.

## Commands

| Command | What it does | Exit |
|---|---|---|
| `config validate <file>` | The server validates; nothing changes. | 0 valid, 3 invalid |
| `config diff <file>` | Running configuration against the file. | 0 same, 3 does not fit the schema, 5 different |
| `config apply <file> [--base <v>] [--note <text>] [--dry-run]` | Validate, show changes, apply as a new version. | 0 applied, 3 invalid, 4 version moved |
| `config export [--output <file>]` | The running document with sorted keys. | 0 |
| `config history` | Versions: number, time, author, note. | 0 |
| `config rollback <version> [--yes]` | Apply an earlier version again as a new one. Without `--yes` it only shows the differences. | 0 |

## Workflow

Start from the running configuration:

```bash
ployrix-gateway config export --output gateway.json
```

The file becomes the whole configuration. One that leaves out what leads to the panel (its own routes, their upstream, their listener or their certificate) is refused with exit `3`, because nobody would reach the panel after it. The message names what is missing. `--without-panel` applies it all the same.

On each pull request:

```bash
ployrix-gateway config validate gateway.json
ployrix-gateway config apply gateway.json --dry-run
```

A token with `read` alone is enough for this. The dry run validates the file, shows the differences and exits `0`, and it says that the permissions of the real apply were not checked (`"permissions_checked": false` with `--json`). A change that the token of the apply may not make is refused after the merge, with exit `6`.

Only the real apply finds out whether the gateway can run the file, for example whether the port of a new listener is free. Every dry run says so; with `--json` the list is `not_checked`.

After merge, apply on the version the change was planned against:

```bash
ployrix-gateway config apply gateway.json --base "$REVIEWED_VERSION" --note "git $GITHUB_SHA"
```

Exit `4` means the running configuration moved. Export again, merge, repeat.

Find changes made outside Git on a schedule:

```bash
ployrix-gateway config diff gateway.json    # exit 5: drift
```

## GitHub Actions example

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
    environment: production
    env:
      PLOYRIX_GATEWAY_URL: ${{ vars.GATEWAY_URL }}
      PLOYRIX_GATEWAY_TOKEN: ${{ secrets.GATEWAY_WRITE_TOKEN }}
    steps:
      - uses: actions/checkout@v4
      - run: ployrix-gateway config apply gateway.json --note "git ${{ github.sha }}"
```

The runner needs the `ployrix-gateway` binary and network access to the panel. A self-hosted runner next to the gateway avoids opening the panel to the internet.

## Secrets in the exported document

An export made with a `config_write` token holds basic-auth hashes and request header values. Keep that repository private. An export with a `read` token shows them as `(redacted)`. `config validate` and `config apply` refuse a file with that word in the place of a hash or a header value, with exit `3`, because the word would be the value from then on. A `read` token cannot see these values: `config diff` lists them as `not compared`, so use a `config_write` token where a replaced secret must be noticed.

## If it does not work

| Symptom | Likely cause |
|---|---|
| Exit `6` | The token is expired, lacks `config_write`, or may not make this change: some are kept to owners. |
| Exit `3` | The file is invalid. The output names the field. |
| Exit `4` on every run | Someone changes the configuration in the panel too. Export again and merge. |
| Exit `5` on the schedule | A change was made outside Git. Decide which one is right, then apply or update the file. |

Full guide: [GITOPS.md](https://github.com/ployrix/gateway/blob/main/docs/admin/GITOPS.md).
