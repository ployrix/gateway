---
title: Installation
description: Install Ployrix Gateway on a Linux server with one command, verify a release first, and know what the installer puts where.
---

This page explains the ways to run the gateway, what the Linux installer needs, how releases are verified and what ends up on your disk. For a screen-by-screen walk-through of the installer, see [Install on a server](/guides/install-server/).

You choose a method, run it, and end with a gateway that starts at boot and a way to manage it.

| Method | Use it when |
|---|---|
| This page: the Linux installer | You have a Linux server with systemd and want the admin panel or a managed service. |
| [Docker and Compose](/install/docker/) | You run containers. |
| [From source](/install/from-source/) | You want to build it yourself. |
| [Kubernetes](/install/kubernetes/) | You want a Gateway API controller. |
| [Kubernetes Ingress](/install/kubernetes-ingress/) | Your cluster has Ingresses, from ingress-nginx for example. |

## What the installer needs

- Linux, x86_64 or aarch64, with systemd.
- Root (`sudo`).
- Free ports 80 and 443. Where another web server has them, the installer offers others [until you move](/guides/install-server/#beside-another-web-server). In panel mode the panel also uses `9443` on loopback.
- For the one-line command: `sh`, coreutils (or busybox), `grep`, `sed`, OpenSSL 3 or newer, and `curl`.

Check the server without changing anything:

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- check
```

## Install with one command

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh
```

Nothing is built on the server. The script does this, in this order:

1. It checks the server: Linux, `x86_64` or `aarch64`, systemd, root, and the tools it needs. A missing piece is one line that names it, and nothing has been downloaded.
2. It downloads the latest release from GitHub Releases into a private temporary directory. HTTPS only.
3. It verifies the release: the Ed25519 signature of `manifest.json` with the release key written into the script, then every program's SHA-256.
4. It runs the release's installer. Nothing that was downloaded runs before step 3 has passed.
5. It removes the temporary directory.

With no arguments you get the interactive installer on your terminal. On a server that has the gateway already, the same command upgrades it. A release older than the installed one is refused.

Arguments after `sh -s --` choose something else:

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- check                  # system checks only, changes nothing
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- status                 # what is installed and running
curl -fsSL https://get.ployrix.com/gateway | sh -s -- --dry-run                   # download and verify only
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- --version 0.1.0-beta.2        # a fixed release
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- install --answers answers.json --admin-password-file pw.txt
```

`repair` and `uninstall` work the same way ([Upgrade, repair, uninstall](#upgrade-repair-uninstall)).

| Option | What it does |
|---|---|
| `--version X.Y.Z` | Install that release instead of the latest. |
| `--from <https URL or folder>` | Take the release from a mirror or from a folder on the server (offline). Also `PLOYRIX_GATEWAY_RELEASE_URL`. |
| `--dry-run` | Download and verify only. Print what would be run. |
| `--allow-downgrade` | Accept a release older than the installed one ([Go back to the release before](/manage/updates/#go-back-to-the-release-before)). |

`https://get.ployrix.com/gateway` redirects to the `install.sh` of the latest release. If that name does not answer, use the file directly: `https://github.com/ployrix/gateway/releases/latest/download/install.sh`.

### Read it first

A script piped into a root shell is trusted as it arrives. To read it before it runs:

```bash
curl -fsSLo install.sh https://github.com/ployrix/gateway/releases/latest/download/install.sh
less install.sh
sh install.sh --dry-run      # download and verify, change nothing
sudo sh install.sh
```

### If the script stops

| Message | Fix |
|---|---|
| `openssl is required (to verify the release's signature) and was not found; install it (apt-get install openssl, dnf install openssl, apk add openssl)` | Install OpenSSL, then run again. |
| `OpenSSL 3.0 or newer is required` | Your OpenSSL is too old. Update it. |
| `the installer cannot be run from ... (is that file system mounted noexec? set TMPDIR to a directory where programs may run)` | `/tmp` does not allow running programs. Make a folder where they may run and name it: `sudo mkdir -p /root/tmp`, then `curl -fsSL https://get.ployrix.com/gateway \| sudo env TMPDIR=/root/tmp sh`. |
| `run this as root` | Use `sudo`. |
| `systemd is not running on this machine` | The installer manages systemd services. In a container use [the image](/install/docker/). |
| `there is no terminal for the interactive installer` | You are in cloud-init or a pipe without a terminal. Install unattended (below). |

More in [Troubleshooting](/operate/troubleshooting/#the-installer).

## Get a release by hand

A release is a folder with the programs, `install.sh`, `manifest.json`, `manifest.json.sig` and `SHA256SUMS`. Releases are published on GitHub Releases as static binaries for `linux-x86_64` and `linux-aarch64`.

Download every file of the release into one folder and put it on the server. The installer finds the programs next to it. `sudo sh install.sh --from <folder>` installs from the folder without a download.

The program names carry the platform: `ployrix-gateway-installer-linux-x86_64` or `ployrix-gateway-installer-linux-aarch64` (likewise `ployrix-gateway-linux-<arch>` and `ployrix-gateway-admin-linux-<arch>`). The ending is what `uname -m` prints on Linux, so `$(uname -m)` picks the right file. A downloaded file is not executable yet: make it so, then check the server. This changes nothing:

```bash
chmod +x ployrix-gateway-installer-linux-$(uname -m)
sudo ./ployrix-gateway-installer-linux-$(uname -m) check
```

The commands below use this name. In panel and terminal mode the installer is also kept on the server as `ployrix-gateway-installer` (see [After the install](#after-the-install)).

## Verify the release

`manifest.json` lists every program with its SHA-256. `manifest.json.sig` is its Ed25519 signature. This signature is the root of trust. `SHA256SUMS` is a convenience and is not signed.

The installer verifies the folder itself before it changes anything. It checks the signature against the release key compiled into it, then every program's hash. It refuses a release older than the installed one. The one-line script makes the same check, with the same code, before it runs the installer.

To check by hand, before you run anything as root, use the script from the repository. It needs `scripts/install.sh` next to it, as in a clone:

```bash
scripts/verify-release.sh gateway-0.1.0-beta.2 --public-key <base64 key>
```

The public key must come from a place you already trust. An official installer prints the key it carries:

```bash
./ployrix-gateway-installer-linux-$(uname -m) release-key
```

Take the key from something you trust, never from the folder you are checking. Details: [SECURITY.md](https://github.com/ployrix/gateway/blob/main/SECURITY.md).

### What `--allow-unsigned` means

An installer built without a release key (a developer build) cannot verify anything. It says so and stops, unless you pass `--allow-unsigned`. Then it installs the programs without verifying them and prints a warning. An official installer has a key and refuses `--allow-unsigned`. Do not use it on a production server.

## Modes

| Mode | What runs | How you configure |
|---|---|---|
| `panel` (Gateway + Admin Panel) | `ployrix-gateway` and `ployrix-gateway-admin` (with root's socket too) | In the panel, with history and rollback; `sudo ployrix-gateway manage` on the server needs no token. |
| `terminal` (Gateway + terminal management) | `ployrix-gateway` and the management API on a root-only socket | `sudo ployrix-gateway manage` and the CLI. No web panel, no accounts. |
| `headless` (Gateway only) | `ployrix-gateway` | Edit `/etc/ployrix-gateway/gateway.json`, then `systemctl reload ployrix-gateway`. |

The installer also lists "Connect to Ployrix Platform". This is not done by the installer: add the server in the Ployrix dashboard (Servers, then Add) and run the agent command it shows.

## Interactive install

```bash
sudo ./ployrix-gateway-installer-linux-$(uname -m)
```

A terminal UI walks you through the steps: checks, ports, mode, hostnames, TLS for the panel, the first administrator with two-factor sign-in and recovery codes, optional email, and a firewall review. Nothing is written until the service installation step. If that step fails, its changes are undone, and what cannot be is named. The installer never changes your firewall. It only suggests rules. Each screen is described in [Install on a server](/guides/install-server/).

## Unattended install

```bash
sudo ./ployrix-gateway-installer-linux-$(uname -m) install --answers answers.json --admin-password-file pw.txt
```

A minimal `answers.json` for panel mode:

```json
{
  "mode": "panel",
  "hostname": "gw1",
  "panel_host": "admin.example.com",
  "tls": {"type": "acme", "email": "ops@example.com", "staging": false, "agreed_to_terms": true},
  "admin_email": "ops@example.com",
  "sources": {"kind": "none"}
}
```

Without `panel_host` the panel listens on loopback only (reach it over an SSH tunnel). The first domain you add there brings the HTTPS listener (port 443) and automatic certificates (see [Redirect www and HTTP](/guides/redirects/#with-the-panel-or-the-command-line)).

Other keys are optional, for example `smtp`, `update`, `breached_passwords` and `"site_uploads": true`. With `site_uploads` the panel may upload static sites (off by default; see [Static files](/guides/static-files/#update-the-site)). All keys are listed in [INSTALLER.md](https://github.com/ployrix/gateway/blob/main/docs/admin/INSTALLER.md).

Secrets are read from a file or from standard input (`-`), never from arguments. A password file must be a regular file with mode `600` or `400`.

## After the install

| Path | What |
|---|---|
| `/usr/local/bin/ployrix-gateway`, `ployrix-gateway-admin` | The programs. |
| `/etc/ployrix-gateway/gateway.json` | The configuration (headless mode only). |
| `/etc/ployrix-gateway/admin-token` | The token for the gateway's admin API. |
| `/etc/ployrix-gateway/install.json` | The install record (mode, answers, hashes of the installed programs). |
| `/usr/local/bin/ployrix-gateway-installer` | The installer, kept for status, repair and uninstall in panel and terminal mode (not in headless mode). |
| `ployrix-gateway.service`, `ployrix-gateway-admin.service`, `ployrix-gateway-host.path`, `ployrix-gateway-host.service` | The systemd units. Headless mode has only the first. The admin unit is the panel, or the management service in terminal mode. The host units carry out the panel's requests (upgrade, route sources). |
| `/var/lib/ployrix-gateway` | ACME data and the last known good configuration. |
| `/var/lib/ployrix-gateway-admin` | Panel accounts, sessions, history, audit. |
| `/var/log/ployrix-gateway` | The log of requests: `access.log`, and the full files before it ([Access log](/operate/observability/#access-log)). |

The gateway's admin API listens on a Unix socket, `/run/ployrix-gateway/admin.sock`, and on no network port. The panel listens on `127.0.0.1:9443` until you give it a hostname with TLS. To reach it from your computer: `ssh -L 9443:127.0.0.1:9443 server`, then open `http://127.0.0.1:9443` (the panel refuses any other address).

Check the state at any time:

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- status    # every mode
sudo ployrix-gateway-installer status                                 # panel and terminal mode, without a download
```

## Upgrade, repair, uninstall

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh                                # update to the latest release
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- repair                   # write the services again and restart them
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- uninstall                # keeps data
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- uninstall --purge        # also data and service accounts
```

The same line works in every mode. It downloads and verifies a release first: the latest for an update, the installed one for `repair`, `uninstall` and `status`. In panel and terminal mode `sudo ployrix-gateway-installer repair`, `uninstall` and `status` do the same without a download.

With a release folder, run the installer in it: `sudo ./ployrix-gateway-installer-linux-$(uname -m) upgrade` in the new release's folder, `repair`, `status` or `uninstall` in the installed one's.

A plain `uninstall` keeps a small record of what it left behind (data folders, the log of requests, accounts it created, changed files, the panel's certificate files in `/etc/ployrix-gateway/tls`). It leaves no copy of the installer on the server. To remove the data folders, the log and the accounts later, run the last line above: it reads that record (the plain uninstall prints the line when it finishes). On a running installation, `uninstall --purge` removes them at once. In both orders, files you changed after installing are kept, an account is deleted only while it still has the user id the installer gave it, and the output names what was kept.

`repair` and a reinstall rewrite the systemd units (a headless reinstall also writes `gateway.json`). A file there that you changed is first copied to the same name with `.bak` added (for example `/etc/systemd/system/ployrix-gateway.service.bak`), and the output names the copy. Uninstall and purge leave such copies alone. `upgrade` writes the units too, because a new version may have new options, but it leaves a gateway's unit that you changed as it is and names the options it lacks. Options of your own belong in a drop-in (`sudo systemctl edit ployrix-gateway`), which the installer never touches.

### Reinstall after a plain uninstall

Install again as the first time, with the wizard or with `install --answers answers.json`. The new installation reuses what a plain `uninstall` kept, as its record (`/etc/ployrix-gateway/uninstalled.json`) names it: the panel's accounts with their passwords and second factors, its settings and configuration history, and the gateway's state. The kept configuration is sent to the gateway again under its own version, so the history continues from it instead of starting again at version 1 (which the gateway would refuse). The answers' panel address and SMTP settings do not overwrite the kept ones; change them in the panel.

**The panel is served as it was reached.** The uninstall records how the panel was reached (`exposure` in the record: `panel_host`, `panel_port`, `http_port`, `https_port`, `tls`), and a reuse serves it exactly so: the same `--public-url` and `--proxy-socket` in the panel's unit, the gateway's route to the panel's socket and the `__Host-` session cookie belong together. Leave those keys out of the answers to take the kept values (the output says `The kept panel is served as it was: …`), or give them as they were. Answers that ask for another exposure (for example the panel on loopback without TLS after a panel on its own hostname) are refused before anything changes; the message names the kept values as the keys to give and offers `--fresh` to start anew with the new answers. This comparison comes before the general check of the answers, so `"tls": null` for a kept hostname names the kept certificate and `--fresh`, not "the panel's hostname needs a certificate". The installer has no command that changes how an installed panel is reached. The wizard's "Keep the existing accounts" skips the panel hostname and certificate steps and shows the kept values. A record without `exposure` (an older installer wrote it) is not reused in panel mode.

**The ports are those of the kept configuration.** In panel and terminal mode the gateway listens where it did before the uninstall. After a move from port 8080 to port 80 that is port 80, whatever `http_port` says. The output and the wizard show these ports. When another program has one of them, the installer names that program and installs nothing.

**The panel's certificate files are kept too.** When the panel's hostname had its certificate as files, the kept configuration names `/etc/ployrix-gateway/tls/admin-panel.crt` and `.key`, and the gateway does not start on it without them, so a plain `uninstall` keeps them, with their SHA-256 in the record. A reinstall whose answers give certificate files replaces them without checking them, and its output says that the kept files are not checked or reused; one that takes the kept exposure reuses them after checking them: the record names them, each holds exactly what the record's SHA-256 says, the folders and the certificate are root's and nobody else can write them, the key is root's or the gateway's with mode 0600, and no link is followed. The kept configuration, the panel's route included, is served as it was. If the files are gone or fail the check, the install is refused before anything changes: give the certificate in the answers, or start anew with `--fresh`. `--fresh` never adopts them: it says so and leaves them as they are, unused (answers with files replace them).

**Who owns the kept data is checked first.** The uninstall records the user and group ids of the `ployrix-gateway` and `ployrix-gw-admin` accounts. The record itself is read only as root left it: no link is followed, it is at most 1 MiB, and it and `/etc/ployrix-gateway` must be root's and not writable by a group or others. Before root opens anything in `/var/lib/ployrix-gateway-admin`, `/var/lib/ployrix-gateway` or `/var/lib/ployrix-gateway-geoip`, the installer refuses when a recorded id now belongs to another account or group (a package installed since can be given the id of a deleted service account, and that account could have changed the data), when the record has no ids (an older installer wrote it), or when either folder holds a symbolic link, a FIFO, socket or device, a file with a second name (a hard link), something mounted, an entry owned by anyone but those ids or root, or an entry that group or others can write or with a setuid or setgid bit. Before that walk, `install` gives each of these folders to root alone (root:root 0700), so nothing still running as a service account can change it while root judges and opens it; the folder's earlier owner and mode are judged as its top would be, and are put back when the install is refused or fails (the undo is recorded before the folder is changed). Each folder stays root's until right before the first unit that reads it starts (the gateway's state and the country databases before the gateway, which reads both; the panel's data before the panel) and is then given back exactly as a fresh install leaves it, whatever mode it had: `/var/lib/ployrix-gateway` and `/var/lib/ployrix-gateway-admin` to their accounts with mode 0700, `/var/lib/ployrix-gateway-geoip` as `ployrix-gw-admin:ployrix-gateway` 0750 (the gateway reads the country databases), and everything in them to the folder's account; each country database exactly as the panel's own download leaves it, `ployrix-gw-admin:ployrix-gw-admin` 0644. If the install is killed meanwhile (`kill -9`, a power cut), the folders stay root:root 0700 with no installation record; `repair` and the other commands then say `an install was interrupted; run the same `install` again`, and the same `install` command recovers; `status` says `Not installed.` with the kept data it found and that running `install` again continues with it. Only then is the panel's database opened, read-only first: nothing is migrated and no database or key is made, and nothing is written beside it. The key, the database and its write-ahead log are each opened once, without following a link or waiting (`O_NOFOLLOW|O_NONBLOCK`), must be regular files (a FIFO in their place is refused at once) with one name, owned by the panel's account (or, when it does not exist yet, the user id the uninstall recorded) or root; the key is read up to 64 KiB and the database and its log up to 1 GiB each (a larger file, or a copy that grows past the limit, is refused, naming the file, the limit and `--fresh`), and they are copied from those same descriptors to root's own folder for the run, `/run/ployrix-gateway-installer/<process id>` (0700, in memory on systemd systems, never `/tmp`); only the copy is read, so a name swapped after the check is never opened. The summary of kept accounts (the unattended check and the wizard's "Earlier installation") changes nothing before you decide, so it does not give the folders to root: it reads the database only this way. The run's folder is removed when the installer ends, whether it succeeded or refused, and the next run removes the folders of runs that crashed or were stopped. So the summary and every check before the decision write nothing in the kept folders. A database whose schema differs in any way from the one the panel's own migrations make (every object's type, name, table and text, white space aside, and SQLite's table list with its virtual and shadow tables, compared with the migrations replayed in memory) is refused (code in it would run as root), and root's connections run with `PRAGMA trusted_schema=OFF`. If you suspect a break-in, start anew with `--fresh`; ending sessions does not undo what someone put in the data. A service account deleted after the uninstall comes back with its recorded id when that id is still free, and the output says so: if another account could have had the id in between, start anew.

**The kept accounts are shown, not silently kept.** Unattended, no administrator password is needed, and the output lists what is kept: `Kept existing accounts: owners <emails>; <n> other account(s); <n> live API token(s) and <n> session(s)`. When the answers' `admin_email` is not a kept owner, a `WARNING:` line says so: no account is made for it. A reuse with `--admin-password-file` is refused, because that password would not be used; the message explains both ways on: `--keep-accounts` keeps the kept accounts anyway, and `--fresh` (below) starts anew with the owner you give. By default a reuse ends every kept session, revokes every kept API token and withdraws unused password-reset links and node enrollment invites; the accounts, passwords and second factors stay. `--keep-sessions` keeps them working. This is the last step before the panel starts, so the panel never serves an old session; the revocation is one transaction of the panel's store, so a failure in the middle revokes nothing; a reuse that fails or is refused before it says `No sessions or tokens were revoked.`, and one that fails after it says that those revocations stay (`Not undone: …`). Remote gateway nodes enrolled in the kept panel keep valid management certificates: the output and the wizard give their number; to revoke a node's, remove it in the panel (Nodes) or with `sudo ployrix-gateway-admin node remove <name>`. In the wizard, the screen "Earlier installation" comes right after the mode, before any owner question: it shows the owners, the other accounts, the live API tokens and sessions, and offers "Keep the existing accounts" (no owner, password or two-factor steps; the box "End the kept sessions and revoke the kept API tokens, reset links and node invites" is ticked, and `r` or a click unticks it) or "Start fresh" (the same as `--fresh`, with the owner steps). The summary then says "Kept existing accounts: …".

The installer also refuses, before it changes anything, when `/var/lib/ployrix-gateway-admin`, `/var/lib/ployrix-gateway` or `/var/lib/ployrix-gateway-geoip` is there but no uninstall record names it, the panel's data is from another mode (terminal or panel) or has no enabled owner, or the gateway's state (`/var/lib/ployrix-gateway`) ran a newer configuration version than the panel's data would send (for example after you moved only the panel's folder away). Every refusal names the folder, says why and gives the command to start anew:

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- install --fresh --answers answers.json --admin-password-file pw.txt
```

`--fresh` moves `/var/lib/ployrix-gateway-admin`, `/var/lib/ployrix-gateway` and `/var/lib/ployrix-gateway-geoip` aside to `<folder>.old-<seconds since 1970>` and installs with a new owner; nothing is deleted, and the moved folders are yours to keep or remove.

See [Updates and rollback](/manage/updates/).

Full details: [INSTALLER.md](https://github.com/ployrix/gateway/blob/main/docs/admin/INSTALLER.md) and [STANDALONE.md](https://github.com/ployrix/gateway/blob/main/docs/STANDALONE.md).
