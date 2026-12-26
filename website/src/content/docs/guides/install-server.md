---
title: Install on a server
description: Install Ployrix Gateway on a Linux server with the one-line installer, screen by screen, in panel mode, terminal mode or headless mode.
---

In this guide you install Ployrix Gateway on a Linux server with one command. The installer asks a few questions in the terminal, then sets up the gateway as a system service. At the end the gateway runs, starts at boot, and you know how to manage it.

You need a Linux server (x86_64 or aarch64) with systemd, root access (`sudo`), and ports 80 and 443 free. Another web server that has them can stay for now: see [Beside another web server](#beside-another-web-server). If you want the admin panel on a real address, you also need a host name whose DNS record points at the server.

## Before you start: choose a mode

The installer asks which mode you want. You can change your mind later by installing again.

| Mode | What runs | How you manage it | Choose it when |
|---|---|---|---|
| Gateway + Admin Panel (`panel`) | The gateway and the admin panel (a web interface). | In the browser. Every change is saved as a numbered version you can roll back. Accounts have two-factor sign-in. | You want a web interface and several people. |
| Gateway + terminal management (`terminal`) | The gateway and a management service with no web page and no network port. | `sudo ployrix-gateway manage` on the server, or CLI commands. The same history and rollback as the panel. | You work in the terminal and want no web interface to defend. |
| Gateway only (`headless`) | Only the gateway. | You edit `/etc/ployrix-gateway/gateway.json` and run `sudo systemctl reload ployrix-gateway`. | You want the smallest setup and manage the file with your own tools. |
| Connect to Ployrix Platform | Nothing is installed by this installer. | A Ployrix control plane manages the server. The installer tells you to add the server in the Ployrix dashboard and run the agent command it shows. | You use the Ployrix platform. |

## 1. Run the installer

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh
```

What this does, in order:

1. It checks the server: Linux, `x86_64` or `aarch64`, systemd, root, and the tools it needs: OpenSSL 3 or newer, and `curl`. If something is missing it says which, and nothing has been downloaded yet.
2. It downloads the latest release into a private temporary directory, over HTTPS only.
3. It verifies the release: the Ed25519 signature of `manifest.json` with the release key written into the script, then the SHA-256 of every program. Nothing that was downloaded runs before this passes.
4. It starts the interactive installer on your terminal.
5. It removes the temporary directory.

Prefer to read the script first? Download it, read it, test it, then run it:

```bash
curl -fsSLo install.sh https://github.com/ployrix/gateway/releases/latest/download/install.sh
less install.sh
sh install.sh --dry-run      # download and verify only, change nothing
sudo sh install.sh
```

To check the server without installing anything: `curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- check`.

## 2. Answer the installer's questions

The installer shows one screen per step. The title shows how far you are ("Step 6 of 16"), with a progress bar. The total depends on the mode: 16 steps in panel mode without a panel host name, 17 with one, 9 in terminal and headless mode. It follows your choice from step 3 on. On a terminal at least 100 columns wide a sidebar lists the steps. Nothing is written to the system until the step "Service installation".

Keys on every screen:

| Key | Action |
|---|---|
| `Enter` | Next step (or the next field, if the screen has several). |
| `Esc` | Back one step. On the first step and on the summary, `Esc` quits. |
| `Tab`, `↑`, `↓` | Move between fields. |
| `←`, `→` | Choose between options. |
| `Ctrl+U` | Clear the field. |
| `Ctrl+C` | Quit. |

The mouse works too: click a finished step to go back to it, or click an option or a field.

### The steps, one by one

| # | Screen | What you see | What you do |
|---|---|---|---|
| 1 | System requirements | Checks for the operating system, the architecture, root, systemd and an earlier installation. | `Enter`. If a check failed (marked as failed) fix it first. If an installation exists, quit and run `upgrade`, `repair` or `uninstall` instead. |
| 2 | Port conflicts | Whether ports 80, 443 (and 9443 for the panel) are free, which program has one that is not, and whether another web server or proxy is running. | `Enter`. For a port that is taken the step asks for another one and offers 8080 and 8443 ([Beside another web server](#beside-another-web-server)). Or stop the program, then `Esc` and `Enter` to look again. |
| 3 | Installation mode | The four modes above. | `←` `→` to choose, `Enter`. |
| 4 | Installation directories | The fixed system paths the installer will use. | Read, then `Enter`. You cannot change them: the services' sandboxing depends on them. |
| 5 | Gateway hostname | A name for this gateway, shown in logs and metrics. | Type a name of letters, digits, dots, dashes or underscores. It is prefilled with the server's name. |
| 6 | Admin panel address (panel mode) | "Panel hostname" and "Local port of the panel process". | A host name (such as `admin.example.com`) makes the gateway serve the panel over HTTPS on port 443 (or the one from step 2). Empty means the panel listens on `127.0.0.1` only and you reach it over SSH. The first domain you add in the panel then brings the HTTPS listener (port 443) and automatic certificates (see [Redirect www and HTTP](/guides/redirects/#with-the-panel-or-the-command-line)). The local port defaults to `9443` (1024 to 65535). |
| 7 | TLS certificate (panel mode with a host name) | Two options: Let's Encrypt, or certificate files. | Let's Encrypt: type a contact email, press `Ctrl+T` to accept the Let's Encrypt terms, `Enter`. It needs port 80 reachable and the host name's DNS pointing here. Files: type the absolute paths of the certificate (full chain, PEM) and of the private key. |
| 8 | Administrator email (panel mode) | The first owner's address. | Type it. |
| 9 | Administrator password | A masked field. | Type a password of 12 characters or more. A passphrase is best, and pasting from a password manager works. Weak passwords and ones found in known data breaches are refused. |
| 10 | Confirm password | A masked field. | Type it again. |
| 11 | Two-factor authentication | A QR code drawn in the terminal. In a small window it comes first and alone; `Tab` shows it again. With the code field, `Key:` has the same secret as text. | Scan the code with an authenticator app (or type the key), then type the code the app shows. The installer checks it before it goes on; a wrong code shows "that code does not match" and you try the next one. |
| 12 | Recovery codes | Ten single-use codes, shown once, and the box `[ ] I saved them`. | Save them somewhere safe, then press `s` (the box turns to `[x]`), then `Enter`. |
| 13 | Email (SMTP) (panel mode) | "No email (reset passwords with the local command)" or "Send email through an SMTP server". | Choose with `←` `→`. For SMTP: host, port (default 587), security (`tls`, `starttls`, `none`; default `starttls`), user name, password (empty: none), sender address. Email is used for password resets and security notices. |
| 14 | Firewall and network | The note "TCP 80 and 443 must be reachable from clients" and one line about the firewall: `no active ufw, firewalld or nftables rules found`, or what the installer found, with the commands to allow TCP 80 and 443. With Let's Encrypt, also "CA certificates": a warning when the system has no CA bundle (for example `/etc/ssl/certs/ca-certificates.crt`), since the gateway then cannot obtain certificates. | The installer never changes your firewall. Run the suggested commands yourself if needed, then `Enter`. |
| 15 | Service installation | "Ready to install:" with the mode, server name, panel address, owner (`two-factor on`), email, and the ports. | Press `i` to install. This is the only step that changes the system. If any part fails, the changes are undone, and what cannot be is named. |
| 16 | Health checks | There is no separate progress screen: after `i` you land here, with the steps that ran, each with a tick (in panel mode: reading the release, creating service accounts, installing binaries, writing the admin token, creating the administrator, writing systemd units, starting the gateway and the panel and checking each one's health, recording the installation). An installer built without a release key adds a `WARNING: --allow-unsigned` line at the top. | `Enter`. |
| 17 | Summary | Where to sign in, and how to recover (see below). | `Enter` or `q` to exit. |

In panel mode the installer also asks about static site uploads (the screen "Static site uploads"). The answer is off by default: with it on, the panel may write the files that the gateway serves for a static site (see [Serve static files](/guides/static-files/#update-the-site)). The step counts here and in the table do not include this question; panel mode has one more step with it.

After a plain `uninstall` that kept the panel's data, the screen "Earlier installation" follows the mode: it shows the kept owners, other accounts, live API tokens and sessions, and you choose "Keep the existing accounts" (the panel hostname, certificate, owner, password, two-factor, recovery code and email steps are skipped, and the kept panel exposure is shown; the box "End the kept sessions and revoke the kept API tokens, reset links and node invites" is ticked, `r` or a click unticks it) or "Start fresh" (the steps above, as `install --fresh`). The table does not count this screen either; see [Reinstall after a plain uninstall](#reinstall-after-a-plain-uninstall).

Panel mode with a host name has all 17 steps. Panel mode without a host name skips step 7, so every screen after it has a number one lower in its title (the administrator email is "Step 7 of 16", the summary "Step 16 of 16"). Terminal mode and headless mode skip steps 6 to 13 and have 9 steps: system requirements, ports, mode, directories, hostname, firewall, service installation, health checks, summary.

The summary depends on the mode. Panel without a host name: the `ssh -L` command to run on your own computer, with your user and this server's address filled in when you installed over SSH, then "open `http://127.0.0.1:9443` and sign in as <your email>", `ployrix-gateway-installer status`, and "Locked out? On this server: `ployrix-gateway-admin user reset-password <email>`". Terminal: "Manage it on this server: `sudo ployrix-gateway manage`" and the management socket. Headless: "Edit `/etc/ployrix-gateway/gateway.json` and run `systemctl reload ployrix-gateway`". On other ports than 80 and 443 it also says how to move to them.

If the installation fails at step 15 you see the reason, followed by `Everything the installer changed was undone.` See [Troubleshooting](/operate/troubleshooting/#the-installer).

### Beside another web server

When NGINX, Apache or another program has port 80 or 443, you can install the gateway next to it, try it, and switch later. Step 2 names the program and asks for other ports. Your sites keep running as they are.

Until the gateway has port 80:

- It serves your new sites over plain HTTP on the port you chose. Try one on the server: `curl -si -H 'Host: example.com' http://127.0.0.1:8080/`.
- It gets no certificates, because Let's Encrypt asks port 80. Add the sites with HTTPS after the move: until then `domain add` refuses them (`--no-https` adds one with plain HTTP), and an import names them in its report. A panel with a host name and a Let's Encrypt certificate opens after the move too; a panel without a host name works at once.

To move, stop the other server for good and change the address of the gateway's listener. This is for NGINX and port 8080, in panel or terminal mode:

```bash
sudo systemctl disable --now nginx
sudo ployrix-gateway config export --output gateway.json
sudo sed -i 's/"0\.0\.0\.0:8080"/"0.0.0.0:80"/' gateway.json
sudo ployrix-gateway config apply gateway.json
sudo rm gateway.json
```

The file holds the whole configuration, password hashes included. With `--output` only its owner can read it, and the last line removes it.

The first site you add with HTTPS then brings the listener on port 443. In headless mode, change the address in `/etc/ployrix-gateway/gateway.json` and run `sudo systemctl reload ployrix-gateway`; the HTTPS listener is yours to write there.

A panel with a host name keeps the port it was installed with (`https://admin.example.com:8443`): the installer has no command that changes it. If you want that panel on port 443, free the ports before you install. When its certificate does not come soon after the move, ask for it: `sudo ployrix-gateway certificate renew admin-panel`.

## 3. After the install

What you do depends on the mode.

**Panel mode.** Open the address from the summary and sign in with the email and password from steps 8 and 9, then enter the code from your authenticator app (a recovery code also works once). Without a panel host name, open the SSH tunnel first (the summary has the command ready to copy), then browse to `http://127.0.0.1:9443`. Use exactly this address and keep port 9443 on your computer: the panel refuses pages opened at any other address ("this page is not open at the panel's address").

```bash
ssh -L 9443:127.0.0.1:9443 your-server
```

**Terminal mode.** The management service has no web page and listens on no port. Open the terminal UI on the server:

```bash
sudo ployrix-gateway manage
```

See [Manage from the terminal UI](/manage/terminal-ui/).

**Headless mode.** The installer wrote a small `/etc/ployrix-gateway/gateway.json` with one listener, `web`, on port 80. Edit it, check it, reload:

```bash
sudo nano /etc/ployrix-gateway/gateway.json
ployrix-gateway --check-config /etc/ployrix-gateway/gateway.json
sudo systemctl reload ployrix-gateway
```

Add your first site by following [Put a site behind HTTPS](/guides/https-lets-encrypt/).

Check what is installed and running. The line that installed the gateway does it in every mode. Panel and terminal mode also keep the installer on the server, which needs no download:

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- status    # every mode
sudo ployrix-gateway-installer status                                 # panel and terminal mode
```

It prints the mode and whether each service is active. The services are systemd units: `ployrix-gateway.service` (every mode), `ployrix-gateway-admin.service` (the panel, or the management service in terminal mode), and in those two modes `ployrix-gateway-host.path` with `ployrix-gateway-host.service`, which carries out requests from the panel such as upgrades.

Where things are: the programs are in `/usr/local/bin`, the admin token and the install record (`install.json`) in `/etc/ployrix-gateway` (plus `gateway.json` in headless mode), the gateway's state (certificates, last known good configuration) in `/var/lib/ployrix-gateway`, the panel's data in `/var/lib/ployrix-gateway-admin`, and the log of requests in `/var/log/ployrix-gateway`. A full table is in [Installation](/install/#after-the-install).

## Install without a keyboard (unattended)

For cloud-init, CI or scripts, write the answers to a file and run the installer without questions. The password comes from a file that only its owner can read:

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

```bash
(umask 077; printf '%s' 'a long passphrase of your choice' > pw.txt)
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- install --answers answers.json --admin-password-file pw.txt
```

What this does: it installs panel mode for `admin.example.com` with a Let's Encrypt certificate, and creates the first owner. The owner has no second factor yet: the panel asks for one at the first sign-in. A password file must be a regular file with mode `600` or `400`. For terminal mode use `"mode": "terminal"` and leave the password out. Without `panel_host` there is no HTTPS listener and no ACME setting, as in the interactive install. `"site_uploads": true` turns on static site uploads. Where another web server has the usual ports, `"http_port": 8080` and `"https_port": 8443` put the gateway on others ([Beside another web server](#beside-another-web-server)). `check --answers answers.json` in place of `install …` only runs the checks, for the ports the file names or, over kept data, for those its configuration listens on; it also says what is wrong with the answers. The other keys are listed in [INSTALLER.md](https://github.com/ployrix/gateway/blob/main/docs/admin/INSTALLER.md).

## Update, repair, remove

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh                                # update to the latest release
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- repair                   # write the services again and restart them
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- uninstall                # keeps data
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- uninstall --purge        # also data and service accounts
```

This is the line that installed the gateway, and it works in every mode. It downloads and verifies a release first: the latest for an update, the installed one for `repair`, `uninstall` and `status`. In panel and terminal mode `sudo ployrix-gateway-installer repair`, `uninstall` and `status` do the same without a download.

On a server without internet access, use a release folder. Run the installer in it: `sudo ./ployrix-gateway-installer-linux-$(uname -m) upgrade` in the new release's folder, `repair`, `status` or `uninstall` in the installed one's. The folder holds it as `ployrix-gateway-installer-linux-x86_64` or `ployrix-gateway-installer-linux-aarch64`; `$(uname -m)` picks the one for this server, and `chmod +x` makes a downloaded file executable ([Installation](/install/#get-a-release-by-hand)).

A plain `uninstall` keeps your data and the changed files, and it records what it left (data folders, the log of requests, accounts it created, changed files, the panel's certificate files in `/etc/ployrix-gateway/tls`). It leaves no copy of the installer on the server. To remove the data folders, the log and the accounts later, run the last line above: it reads that record (the plain uninstall prints the line when it finishes). On a running installation, `uninstall --purge` removes them in one go. Files you changed after installing are kept in both cases, and an account is deleted only while it still has the user id the installer gave it; the output names what was kept.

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

See [Update and roll back](/manage/updates/).

## Next

- [Put a site behind HTTPS](/guides/https-lets-encrypt/)
- [Install problems](/operate/troubleshooting/#the-installer)
