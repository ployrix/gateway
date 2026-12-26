---
title: Use the CLI with an API token
description: Create an API token, store it safely and use it with ployrix-gateway commands, including owner-only changes.
---

The command line needs a key to talk to the management API: an API token. In this guide you create one in the panel, save it in a file only you can read, and run your first commands. At the end you can run `ployrix-gateway status` and apply a configuration from your own computer or from a script.

You need a gateway installed in panel mode and an owner or administrator account. On the server itself you do not need a token: `sudo ployrix-gateway ...` uses root's socket, in panel and terminal mode. Words used here: [API token and scope](/start/concepts/#admin-api-admin-token-and-panel).

## 1. Create the token

1. Sign in to the panel.
2. Open **Users and access**, then **API tokens**.
3. Create a token. Give it a name that says what it is for (`ci-deploy`), choose the scopes it needs, and set an expiry.
4. Copy the token. It is shown once.

Scopes decide what the token may do:

| Scope | Allows |
|---|---|
| `read` | Look at routes, upstreams, status, history. |
| `config_write` | Change and apply the configuration, roll back. |
| `certificates` | Import, renew and prune certificates. |
| `users` | Manage panel accounts. |
| `settings` | Change panel settings and modules. |
| `backups` | Create, download and restore backups. |
| `audit` | Read the audit log. |
| `requests` | Watch requests as they are answered, with visitors' addresses. |

Give a token the smallest set that does the job. A deploy script that only applies files needs `read` and `config_write`.

Some changes only the owner may make, such as turning a module on or off. They need a token that belongs to an owner and carries the `settings` scope. Without them the command is refused (exit code `6`).

Tokens can be made only in the panel after a sign-in. They cannot be made on the terminal's root socket, and the CLI cannot make them.

## 2. Save it in a file

Keep the token in a file that only you can read, never on the command line, because arguments show up in process lists and shell history:

```bash
mkdir -p ~/.config/ployrix
(umask 077; cat > ~/.config/ployrix/gateway.token)    # paste the token, press Enter, then Ctrl+D
export PLOYRIX_GATEWAY_TOKEN_FILE=~/.config/ployrix/gateway.token
export PLOYRIX_GATEWAY_URL=https://admin.example.com
```

`PLOYRIX_GATEWAY_URL` is the panel's address. Without it the CLI uses `http://127.0.0.1:9443`, which is right on the server itself. Plain `http://` is refused for any other address. If the panel uses a private certificate authority, add `--ca-file ca.pem`.

## 3. Use it

```bash
ployrix-gateway status
ployrix-gateway route list
ployrix-gateway config export --output gateway.json
# edit gateway.json
ployrix-gateway config apply gateway.json --dry-run
ployrix-gateway config apply gateway.json
echo $?
```

`config apply` replaces the whole configuration with the file, your sites included, so start from an export. `ployrix-gateway config history` lists the earlier versions, and `ployrix-gateway config rollback <version> --yes` brings one back.

`--dry-run` prints the difference and changes nothing. The exit code tells a script what happened. `0` is success, `3` an invalid configuration, `4` a conflict (someone else changed the configuration first), `6` a missing scope. All codes are in [Command line (CLI)](/manage/cli/#exit-status).

To protect against overwriting a change made meanwhile, pass the version you started from: `config apply gateway.json --base 12`. If the version moved, the command stops with exit code `4` and changes nothing.

## 4. Revoke it

If a token is lost or leaked, revoke it in the panel (**Users and access**, **API tokens**). `ployrix-gateway security tokens` lists tokens with owner, scopes, expiry and last use. It, like `security posture`, needs the Users permission (the `users` scope for a token); without it the command exits `6`.

## If it does not work

| Symptom | Likely cause |
|---|---|
| `6` permission denied | The token is expired, revoked, or lacks the scope. Look at `ployrix-gateway security tokens` (it needs the `users` scope itself; use an account that has it, or the panel). |
| Connection refused | Wrong `--url`, or the panel listens on `127.0.0.1` only. Use an SSH tunnel: `ssh -L 9443:127.0.0.1:9443 server`. |
| The CLI refuses `http://` | Use `https://` for a remote panel. |

## Next

- [Command line (CLI)](/manage/cli/)
- [GitOps](/manage/gitops/)
