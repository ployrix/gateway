# Installer

`ployrix-gateway-installer` sets up Ployrix Gateway on a Linux server with
systemd, with or without the admin panel. It ships in every release next to
`ployrix-gateway` and `ployrix-gateway-admin` and installs those.

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh    # download, verify, run the installer
```

or, from a release folder you downloaded yourself:

```bash
chmod +x ployrix-gateway-installer-linux-$(uname -m)
sudo ./ployrix-gateway-installer-linux-$(uname -m)            # interactive (terminal UI)
sudo ./ployrix-gateway-installer-linux-$(uname -m) check      # system checks only, changes nothing
```

The programs of a release are named for the platform:
`ployrix-gateway-installer-linux-x86_64` and
`ployrix-gateway-installer-linux-aarch64` (likewise
`ployrix-gateway-linux-<arch>` and `ployrix-gateway-admin-linux-<arch>`). The
ending is what `uname -m` prints on Linux, so `$(uname -m)` picks the right
file. A downloaded file is not executable until you `chmod +x` it. The
commands below say `ployrix-gateway-installer` for the installer: from a
release folder that is `./ployrix-gateway-installer-linux-$(uname -m)`; in
panel and terminal mode the installed copy
`/usr/local/bin/ployrix-gateway-installer` has that short name.

## Install with one command

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh
```

Nothing is built on the server. The script (`install.sh`, an asset of every
release) does this, in this order:

1. It checks the machine: Linux, `x86_64` (amd64) or `aarch64` (arm64), the
   tools it needs (`sh`, coreutils or busybox, `grep`, `sed`, OpenSSL 3 or
   newer, and `curl` for a download), root, and systemd. A missing piece
   is one line that names it; nothing has been downloaded. `curl` is the
   only downloader: it is told to stay on HTTPS for every redirect, which
   `wget` cannot be (GitHub's release downloads are redirects).
2. It makes a private temporary directory (`mktemp -d`, mode 0700), removed
   when the script ends, whatever the outcome. The programs are run from
   it, so the directory it is made in (`TMPDIR`, or `/tmp`) must be root's
   (without root, for `--dry-run`: root's or yours) and not writable by
   group or others unless it has the sticky bit, as `/tmp` has; any other
   `TMPDIR` is refused with a line that says what to use. Links in the
   path are resolved first, and the same holds for every directory above
   it, up to `/`: whoever can write one of those could put another
   directory in its place.
3. It downloads, from the latest release on GitHub Releases
   (`https://github.com/ployrix/gateway/releases`), `manifest.json`,
   `manifest.json.sig`, `SHA256SUMS` and the three programs of this
   architecture. HTTPS only (TLS 1.2 or newer), also after a redirect; each
   file has a size limit, which ends the download whatever the server
   sends, and the transfer a time limit.
4. It verifies what it downloaded: the Ed25519 signature of `manifest.json`
   with the release public key written into the script, the manifest's
   layout, product and version, then the SHA-256 of every program against
   the manifest, and `SHA256SUMS`. These are the rules of
   `scripts/verify-release.sh`, by the same code: that script calls the
   `release_verify` function of `install.sh`. Nothing that was downloaded
   is run before this has passed.
5. With `--version`, the verified manifest must name that version. A
   release older than the installed one is refused (`--allow-downgrade`
   accepts it; the installer makes the same check). So is a release older
   than the script's own: the `install.sh` of a release carries that
   release's version, and on a server without an installation it takes
   nothing older from its source (a mirror that is out of date, or one
   that hands out an old signed release). To install an older release,
   use that release's own `install.sh`
   (`releases/download/vX.Y.Z/install.sh`) or pass `--allow-downgrade`.
6. It runs the verified installer from the temporary directory, with the
   arguments you gave. With none, that is the interactive installer, on
   your terminal (the script arrived through a pipe, so the installer is
   given `/dev/tty`). On a server that has Ployrix Gateway already, no
   argument means `upgrade`. The installer verifies the folder once more
   with the key compiled into it ("What the installer accepts" below).

The script is function definitions and one last line that calls them and
ends with a marker; a download that was cut off anywhere runs nothing.

Without a terminal (cloud-init, CI, `ssh host 'curl … | sudo sh'` without
`-t`) the interactive installer cannot run; the script says so and shows
the unattended form:

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- install --answers answers.json --admin-password-file pw.txt
```

`answers.json` holds the mode (`panel`, `terminal` or `headless`) and its
settings; see "Unattended install" below. A password comes from a file:
standard input is the script's pipe.

### Options

| Option | What it does |
|---|---|
| `--version X.Y.Z[-pre]` | Install that release instead of the latest (`releases/download/vX.Y.Z`). |
| `--from <https URL>` | A mirror: the URL of the folder that holds `manifest.json` and the files. Also the environment variable `PLOYRIX_GATEWAY_RELEASE_URL`. |
| `--from <folder>` | A release folder on this machine (also `file:///path`): an offline install. Nothing is downloaded, so `curl` is not needed. The folder must belong to root, to you, or (under `sudo`) to the account that called `sudo`, and nobody else may be able to write it: its files are read as root, and another account could swap them meanwhile. Its group may not write it, also not a group whose number is the owner's: `chmod g-w` it or copy it. A folder with an access control list (`ls -ld` shows a `+`) is refused: `setfacl -b` it or copy it. Links are resolved first, and every folder above it, up to `/`, must be root's, yours or the `sudo` caller's, without an access control list, and not writable by group or others (unless sticky); the same holds for `TMPDIR` and the folders above it. busybox's `ls` cannot show access control lists, so on a system whose `ls` is busybox's they go unseen. A folder you downloaded into your home directory works as it is; one in `/tmp` that everyone can write does not. |
| `--dry-run` | Download and verify only; print the command that would be run. Needs neither root nor systemd. |
| `--allow-downgrade` | Accept a release older than the installed one, or older than the script's own release (passed on to the installer). Back from a newer release it runs the installer that is installed, which puts the panel's kept database back ("Going back to the release before" below); without one (headless mode) that of the older release. |
| `--allow-unsigned` | Only for a copy of the script without a release key (a development checkout): install without verifying, with a loud warning; passed on to the installer. A release's script has a key and refuses this option. |
| `-h`, `--help` | The usage text. |

Everything else goes to the installer as it is: nothing (interactive, or
`upgrade` where the gateway is installed), `install --answers … [--admin-password-file …] [--smtp-password-file …]`,
`upgrade`, `repair`, `uninstall [--purge]`, `status` or `check`. `--bundle`
is set by the script. For the rest, run the installed
`ployrix-gateway-installer`. The script ends with the installer's exit
status.

`repair`, `uninstall` and `status` are done by the release that is installed,
as `/etc/ployrix-gateway/install.json` names it: the script downloads and
verifies that one, not the latest, and takes it also when it is older than the
script. So the server needs no copy of the installer for them; headless mode
keeps none, and an uninstall removes the one that was kept. After a plain
uninstall no release is recorded, and the latest does it. With `--version` or
`--from` you name another release: a newer one may show and remove the
installation, and `repair` refuses it, because it would write the services of
its own programs.

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- --version 0.1.0-beta.2        # a fixed release
curl -fsSL https://get.ployrix.com/gateway | sh -s -- --dry-run                   # verify only, as any user
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- check                  # system checks only
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- status                 # what is installed and running
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- uninstall --purge      # remove it, with data and accounts
```

Sources other than `https://` URLs and local folders are refused
(`http://`, `ftp://` and so on), whatever they would serve. A mirror serves
the same signed files; it cannot change them without the check failing,
and with `--version` it cannot hand out another release than the one
asked for.

### The cautious path: download, read, then run

A script piped into a root shell is trusted as it arrives. The release it
installs is verified with the key inside the script; the script itself is
vouched for only by the HTTPS server it came from. To take that out:

```bash
curl -fsSLo install.sh https://github.com/ployrix/gateway/releases/latest/download/install.sh
less install.sh                      # read it; the key is the line RELEASE_KEY="…"
sh install.sh --dry-run              # download and verify, change nothing
sudo sh install.sh
```

`install.sh` is listed in each release's signed manifest (asset
`install-script`), so a copy can be compared with a release you already
verified: `sha256sum install.sh` against the manifest's line. The key in
the script must be the project's release key (SECURITY.md, "Verifying a
release"); an installed `ployrix-gateway-installer release-key` prints the
same key.

### Verifying by hand, mirrors and offline installs

Download the whole release (every asset of it) into a folder, check it with
`scripts/verify-release.sh` from the repository (it needs `scripts/install.sh`
next to it, as in a checkout: the rules are in that file), carry the folder
to the server and install from it:

```bash
gh release download v0.1.0-beta.2 --repo ployrix/gateway --dir gateway-0.1.0-beta.2     # or fetch each asset with curl
scripts/verify-release.sh gateway-0.1.0-beta.2 --public-key <base64 key> [--min-version X.Y.Z] [--max-age-days N]
scp -r gateway-0.1.0-beta.2 server:
ssh -t server sudo sh gateway-0.1.0-beta.2/install.sh --from gateway-0.1.0-beta.2
```

`--from` reads the folder; the script verifies it again on the server
before the installer runs. The same folder behind an HTTPS server of your
own is a mirror: `--from https://mirror.example/gateway/0.1.0-beta.2`.

### Where the one-liner comes from

`https://get.ployrix.com/gateway` answers with a redirect to
`https://github.com/ployrix/gateway/releases/latest/download/install.sh`,
the `install.sh` of the latest release. If that name does not answer, use
the GitHub address directly; it is the same file:

```bash
curl -fsSL https://github.com/ployrix/gateway/releases/latest/download/install.sh | sudo sh
```

Tests: `scripts/test-install.sh` (the script under dash and busybox ash:
changed, missing and foreign-signed files, older releases, cut-off scripts,
refused sources, folders and temporary directories of other accounts,
downloads without an end, missing tools, which release repairs, shows and
removes an installation; and that `verify-release.sh` has
no rule of its own) and `scripts/test-install.sh --e2e` (a real install through the
pipe on systemd in a container).

## What the installer accepts

Before it places anything, `install` (interactive or unattended) and
`upgrade` verify the release folder:

1. `manifest.json` must be there with its signature `manifest.json.sig`,
   and the signature must hold for the release public key built into the
   installer (Ed25519). `ployrix-gateway-installer release-key` prints that
   key, or `none`.
2. Every program it is about to install must have exactly the SHA-256 the
   signed manifest lists. `SHA256SUMS` is checked too when it is there, but
   it is not signed and proves nothing by itself.

The manifest is read strictly: a name given twice (at any depth), anything
after its end, a version not written canonically (`01.2.3`) or a hash that
is not 64 lower-case hex digits is refused, even with a good signature, so
that this check and `scripts/verify-release.sh` cannot understand one
signed file differently.

A missing manifest, a missing or wrong signature, a manifest signed by
another key, or a program that differs from the manifest is a refusal that
says which; nothing has been written at that point. There is no option
that makes an official installer skip this.

The manifest carries the time it was signed (`released`). A release signed
more than a year ago, or dated in the future, is installed with a warning
that says so; it is not refused, because the newest release may be that
old, a new server's clock is often wrong and offline installs are normal.
What keeps an old release from replacing a newer one is the version check
of `upgrade` below. To refuse by age, check the folder first with
`scripts/verify-release.sh --max-age-days N`.

An installer built without a release key (a developer or self-built
binary) cannot verify anything. It says so and stops, unless you pass
`--allow-unsigned`, which installs the programs in the folder unverified
and prints a warning. An installer that has a key refuses `--allow-unsigned`.
Building with a key is described in STANDALONE.md ("Checking a release").

## Modes

| Mode | What runs | Configuration |
|---|---|---|
| Gateway + Admin Panel | `ployrix-gateway`, `ployrix-gateway-admin serve --root-socket …` | applied from the panel; history and rollback there; also `sudo ployrix-gateway manage` on this server, with no token |
| Gateway + terminal management | `ployrix-gateway`, `ployrix-gateway-admin serve --root-socket … --no-web --listen off` (no TCP port) | `sudo ployrix-gateway manage` and the `ployrix-gateway` commands on this server; the same history, rollback and audit as the panel, no web panel |

Both modes open root's socket; the only difference is that terminal mode
adds `--no-web` and no TCP listener. On the server, `sudo ployrix-gateway
manage` needs no token in either mode; an API token is for managing from
elsewhere. `upgrade` and `repair` rewrite the admin unit, so an earlier
panel installation gains the socket with either. A unit with changes of
the operator's is kept as `ployrix-gateway-admin.service.bak`, and both
say so at the end, naming the options the new unit has not; options of
your own belong in a drop-in (`ployrix-gateway-admin.service.d/*.conf`),
which the installer never rewrites. The last owner guards (disable, demote,
remove) do not count the terminal-management account: the last person's
owner stays.
| Gateway only (headless) | `ployrix-gateway` | `/etc/ployrix-gateway/gateway.json`, `systemctl reload ployrix-gateway` |
| Connect to Ployrix Platform | — | not done by this installer: add the server in the Ployrix dashboard (Servers → Add) and run the agent command it shows |

Terminal management asks for no account: there is nobody to sign in, and
nothing secret is stored. The management API listens on no TCP port: only
on root's socket, `/run/ployrix-gateway-admin/root.sock` (the panel
account's, 0600, so only that account and root can open it). For each
connection the panel asks the kernel who the peer is (`SO_PEERCRED`) and
admits uid 0 only; every other peer is refused before any request is
handled. Requests from root act as a hidden owner account,
`terminal@ployrix-gateway.local`, which has no usable password, no second
factor anyone holds and no API token. `ployrix-gateway manage` and the CLI
use the socket when no `--url`, token file or token variable is given, so
on that server `sudo ployrix-gateway manage` works as is.

What is left is root itself: whoever is root on that server can manage the
gateway, as they could edit its file in headless mode, read the panel's
database or replace its binaries. No design removes that on a host root
controls; what this mode removes is everything else (a port, a password, a
token on disk that could be copied). The account shows under Users and access →
Users and its changes are audited as `terminal@ployrix-gateway.local
(root)`. Its address is reserved (no one else can be given it), the panel
refuses any password for it, and the host's `user` commands
(`reset-password`, `reset-2fa`, `disable`, `enable`, `remove`) leave it alone. What needs a person signed in (new accounts,
new API tokens, downloading backups) is refused on the socket; use the
host commands (`ployrix-gateway-admin user …`, `backup …`) as root
instead. `repair` removes an earlier installation's
`/etc/ployrix-gateway/terminal.json` and revokes any API token of the
account (in panel mode too, where the account exists for root's socket
as well; it is never counted as a person's owner). The security posture
reports this as TRM-001. In terminal mode steps 6 to 13 are skipped.

## The seventeen steps

1. System requirements: Linux, x86_64 or aarch64, root, systemd, earlier installation.
2. Port conflicts: 80, 443, 9443 (panel, loopback); the gateway's admin API has no port (Unix socket `/run/ployrix-gateway/admin.sock`, 0660, in a 0750 directory); running nginx, Apache, Caddy, Traefik, HAProxy, lighttpd or Envoy. A port that is taken is shown with the program that has it (from `ss`), and the step asks for another one: 8080, 8443 and 9444 are offered where they are free. The last page then says how to move to port 80. Kept data is served on the ports it had, so the choice does not apply to it: "Keep the existing accounts" is refused while another program has one of them.
3. Installation mode.
4. Installation directories (fixed system paths, shown; the units' sandboxing depends on them).
5. Gateway hostname (node id in logs and metrics).
6. Admin panel address: a hostname the gateway serves the panel on over HTTPS (the gateway reaches the panel on its socket `/run/ployrix-gateway-admin/panel.sock`), or none (loopback only, reach it over SSH: `ssh -L 9443:127.0.0.1:9443 server`). Only with a hostname does the installer add the HTTPS listener (port 443) and the ACME settings; without one there is neither until the first domain with HTTPS brings both.
7. TLS certificate for that hostname: Let's Encrypt (you accept its terms with Ctrl+T) or your own PEM files.
8. Administrator email.
9. Password: masked, pasting from a password manager works, long passphrases welcome; weak and common passwords are refused.
10. Password confirmation.
11. Two-factor enrollment: a QR code drawn in the terminal and the key; the code you type is checked before going on. The QR code fits a window of 80×24: there it comes first and alone, `Enter` or the first digit goes on to the code, and `Tab` shows it again. Where it does not fit, the step says so and shows the key to type into the app.
12. Recovery codes: ten single-use codes, shown once; you confirm you saved them.
13. Email (optional SMTP) for password resets and security notices.
14. Firewall review: ufw, firewalld and nftables are inspected and the needed rules suggested. **The installer never changes the firewall.**
15. Service installation (the only step that changes the system). Before you press `i` the step lists what runs as root: the system accounts it creates (the services run as them, not as root), the programs it copies, the folders and systemd units it creates, and that the firewall, DNS and other services stay as they are. While it runs, each step shows as it starts with the time taken so far; keys (Ctrl+C included) only say that it cannot be stopped halfway, since a failure undoes every change on its own. After a failure the message names what to fix, the answers and secrets are kept, and `i` tries again.
16. Health checks: the gateway's `/healthz`, the panel's `/api/v1/health` (in panel mode on its port and on root's socket), and, for a panel with a hostname, that the gateway routes to it: `GET /upstreams/ployrix-admin-panel` on the gateway's admin API has a target with `"healthy": true` whose `health` is neither `unhealthy` nor `failing` (`healthy` when its health check passed, `unchecked` for an upstream without one); until then the panel's address answers 503. Waited for at most 30 s in all, each question at most 2 s (an upgrade's rollback waits the same); `Installed` (and `Upgraded`, `Repaired`) is printed only after it.
17. Summary: where to sign in, how to recover. For a panel on loopback it has the whole `ssh -L` command to run on your own computer, with the user and the address of the SSH connection the installer runs in (without one, or when you come from outside and the server's address is a private one, `<this server>` stands in its place).

The sidebar lists the steps: finished ones ticked, the current one in brand
orange, the ones this mode skips crossed out; the title says how far along
("Step 5 of 9" for headless) over a progress bar. The mouse works too: a
click on a finished step goes back to it (answers kept), on an option, a
field or the checkbox picks it, the wheel moves between options. Mouse
reporting is off on the two-factor, recovery code and summary steps so their
text can be selected and copied. Below 100 columns the sidebar is hidden;
below 50×16 the wizard asks for a larger window instead of drawing a
broken step. The footer names the keys the step takes and has buttons
(Back, Next, Install) a click presses.

Text fields edit like a shell's line: a field entered from the keyboard has
its value selected (typing or a paste replaces it, Backspace clears it);
←/→ (Alt or Ctrl for a word), Home/End and Ctrl+A/E move, Backspace,
Delete, Ctrl+W, Ctrl+U and Ctrl+K delete, a click on the value puts the
cursor there. Long values scroll sideways, with ‹ › marks. On steps with
options as well as fields (certificate files, email), ←/→ change the option
until you start editing a field. A step taller than the terminal scrolls
with PgUp/PgDn or the wheel, keeps the focused field in view and says on
its last row that there is more.
`PLOYRIX_GATEWAY_THEME=light` and `NO_COLOR` work as in `manage` (the QR code
stays black on white).

In panel mode the installer also asks "Static site uploads" (off by
default; see "Static site uploads" below). The step numbers here do not
count it.

Nothing is written before step 15. If any part of step 15 fails, the changes
are undone in reverse order: files restored or removed, units stopped and
disabled, created service accounts deleted, a new admin data directory
removed. Where the installation took over the data of an earlier one, some of
what that changed stays (ended sessions, for example); the message names it
after "Not undone:". An existing installation is never overwritten: `install` refuses
and points at `upgrade`, `repair` and `uninstall`.

## What is installed

| Path | Mode | Purpose |
|---|---|---|
| `/usr/local/bin/ployrix-gateway`, `ployrix-gateway-admin` | 0755 | binaries |
| `/usr/local/bin/ployrix-gateway-installer` | 0755 | panel mode: carries out the panel's host requests |
| `/etc/systemd/system/ployrix-gateway-host.{path,service}` | 0644 | panel mode: root service started when the panel leaves a request |
| `/var/lib/ployrix-gateway-host` | 0750 root:ployrix-gw-admin | the request status the panel reads; root's private work copy |
| `/etc/ployrix-gateway/admin-token` | 0640 root:ployrix-gateway | the gateway's admin API token; the panel reads it through `SupplementaryGroups=` |
| `/etc/ployrix-gateway/gateway.json` | 0644 | headless mode only |
| `/run/ployrix-gateway-admin/root.sock` | 0600 panel account | panel and terminal mode: root's socket (created by the service; the kernel-reported peer must be root) |
| `/etc/ployrix-gateway/tls/` | key 0600 | the panel certificate when you gave files |
| `/etc/ployrix-gateway/install.json` | 0644 | installation record (no secrets) |
| `/etc/ployrix-gateway/installer.lock` | 0600 root | only while a run of the installer changes something ("One run at a time" below) |
| `/etc/systemd/system/ployrix-gateway{,-admin}.service` | 0644 | units |
| `/var/lib/ployrix-gateway` | 0700 | ACME data, last known good configuration |
| `/var/lib/ployrix-gateway-admin` | 0700 | accounts, sessions, history, audit (panel) |
| `/var/log/ployrix-gateway` | 0750, files 0600 | the log of requests: `access.log`, and `access.log.1` (the newest) to `access.log.5`, each full at 100 MiB (`GATEWAY_ACCESS_LOG_MAX_MIB` and `GATEWAY_ACCESS_LOG_KEEP` in a drop-in say otherwise). The journal (`journalctl -u ployrix-gateway`) has what the gateway itself says; systemd makes the folder (`LogsDirectory=`) |
| `/var/lib/ployrix-gateway-admin/admin.db.release-<version>` | 0600 panel account | after an upgrade: the panel's database as the release before left it ("Going back to the release before"), with its log (`admin.db-wal.release-<version>`) |
| `/var/lib/ployrix-gateway-admin/admin.db.before-upgrade-from-<version>` | 0600 panel account | while an upgrade runs, and after one that was cut off or could not put everything back: the panel's database from before it, with its log |

Both services run as their own system accounts (`ployrix-gateway`,
`ployrix-gw-admin`) with `NoNewPrivileges`, a read-only system, no home,
a system-call filter and only the address families they need; the gateway
keeps only `CAP_NET_BIND_SERVICE`, the panel no capability. The panel
listens on loopback; with a hostname, the gateway terminates TLS for it.

The root service of panel mode (`ployrix-gateway-host.service`) must be
root to replace programs and units, and has the same sandbox with these
differences: two capabilities (`CAP_CHOWN`, `CAP_DAC_OVERRIDE`) instead of
all of root's; the system is read-only except `/usr/local/bin`,
`/etc/ployrix-gateway`, `/etc/systemd/system`, `/var/lib/ployrix-gateway-host`
and `/var/lib/ployrix-gateway-admin`; the network is loopback only
(`IPAddressDeny=any`, `IPAddressAllow=localhost`: it asks the services for
their health and downloads nothing). The unit sets
`SYSTEMD_IGNORE_CHROOT=1` for the `systemctl` calls it makes: without
`CAP_SYS_PTRACE` systemctl cannot tell that it is not in a chroot and
would skip restarts. `systemd-analyze security ployrix-gateway-host
ployrix-gateway ployrix-gateway-admin` shows what systemd makes of the
three units; a drop-in that adds paths or capabilities shows up there.

In panel mode the gateway starts without a configuration file: the panel
applies documents through the gateway's admin API, and the gateway serves
the last applied one after a restart. The installer applies the first one
(version 1 in the panel's history, author "installer"); a reinstall that
reuses a plain uninstall's data sends the kept version instead (see
"Reinstall after a plain uninstall").

## Unattended install

```bash
sudo ./ployrix-gateway-installer-linux-$(uname -m) install --answers answers.json --admin-password-file pw.txt
```

Before it changes anything, `install` prints the system checks (as
`check` does). With `"tls": {"type": "acme", …}` they include "CA
certificates": a warning when the system has no CA bundle (none of
`/etc/ssl/certs/ca-certificates.crt`,
`/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`,
`/etc/pki/tls/certs/ca-bundle.crt`, `/etc/ssl/ca-bundle.pem`,
`/etc/ssl/cert.pem` and the like). Without one the gateway cannot verify
the ACME server, so no certificate is obtained (the doctor reports
ACME-001 as critical): install the `ca-certificates` package first. The
wizard shows the same check with the firewall's.

`answers.json` (all fields: `crates/installer/src/plan.rs`, `Answers`):

```json
{
  "mode": "panel",
  "hostname": "gw1",
  "panel_host": "admin.example.com",
  "tls": {"type": "acme", "email": "ops@example.com", "staging": false, "agreed_to_terms": true},
  "admin_email": "ops@example.com",
  "smtp": {"host": "smtp.example.com", "port": 587, "security": "starttls", "username": "gw", "from": "gw@example.com"},
  "breached_passwords": "https://api.pwnedpasswords.com/range/",
  "update": {"url": "https://github.com/ployrix/gateway/releases/latest/download/", "public_key": "<base64 Ed25519 public key>"},
  "site_uploads": false,
  "sources": {"kind": "none"}
}
```

For terminal management, `"mode": "terminal"` with `hostname` (and
optionally ports, `sources`, `update`) is enough; no password file is read.

Where another web server has port 80 or 443, `"http_port": 8080` and
`"https_port": 8443` put the gateway on others, and the output says how to
move to port 80 afterwards. (`"panel_port"` is the panel's own port on
loopback, 9443 where it is left out.) Until the move there are no
certificates from Let's Encrypt, which asks port 80. A panel with a
`panel_host` keeps the `https_port` it was installed with. `check --answers
answers.json` prints the checks alone, for the ports the file names or, over
kept data, for those its configuration listens on. It also says what is wrong
with the answers. A key that the installer does not know is named and ignored.

Without `panel_host`, panel mode puts the panel on loopback only (reach it
over `ssh -L 9443:127.0.0.1:9443 server` and open exactly
`http://127.0.0.1:9443`: the panel accepts sign-in only from pages at its
own address, so `localhost` or another local port is refused with a message
that names the expected origin) and adds no HTTPS listener (port
443) and no ACME settings to the first configuration. With a `panel_host`
the installer adds the 443 listener and the ACME (or certificate-file)
settings for that name. Without one, the first domain with HTTPS brings
both: "Add a domain" in the panel, or `ployrix-gateway domain add <name>
--target <address> --agree-tos` (a target can be a port alone, for a
program on the server, or a folder with the site's files).

`site_uploads` (default `false`) lets the panel keep static sites: see
"Static site uploads" below.

`breached_passwords` (default as shown) is where new passwords are looked
up in known data breaches; `off` turns the check off, an `http://` URL is
accepted only for a mirror on the same machine.

In panel mode the installer also creates `/var/lib/ployrix-gateway-geoip`
(the panel's account, the gateway's group, mode 0750) and passes it as
`--geoip-dir`: Settings → Country and network databases can then keep DB-IP Lite files
current, in a place the gateway can read (CONFIGURATION.md, "Automatic
updates"). `uninstall --purge` removes it. Its name is a protected one
(`/var/lib/ployrix-gateway-*`), but a configuration saved through the panel
or `PUT /api/v1/config` may name exactly the databases the panel keeps
there (`dbip-country-lite-YYYY-MM.mmdb` and `dbip-asn-lite-YYYY-MM.mmdb`
directly in the folder, not a link) as `geoip.database` and
`geoip.asn_database`, so country and network rules can be added; nothing else
in it.

`panel_host` is used in lowercase (in `--public-url`, the gateway's routes
and the recorded exposure): browsers send the host in lowercase in
`Origin`, which the panel compares with its address.

`update` is where the panel looks for new releases: a folder with
`manifest.json`, `manifest.json.sig` and the release files, and the key
that signs them. Left out, a fresh installation takes the latest release
of `ployrix/gateway` on GitHub Releases
(`https://github.com/ployrix/gateway/releases/latest/download/`) with the
release key built into the installer; an installer without a built-in key
(a developer build) sets no source, the panel shows no updates and you
upgrade by hand. `"update": null` turns panel updates off. A source that an
installation already records is never changed by an upgrade; change it
with `update-source` (see "Where updates come from"). `sources` is where the gateway also
finds routes: `none`, `docker`, `consul` or `nomad` (see the panel's System
page).

Secrets come from files that only their owner can read (`chmod 600`) or
from standard input (`-`): `--admin-password-file`, `--smtp-password-file`.
They are refused as arguments. A password file must be a regular file, at
most 4 KiB (a larger one is refused, never cut short), mode exactly 600 or
400, with no setuid, setgid or sticky bit, and owned by the user running the
installer. One exception: when the installer runs as root (`sudo`), it also
accepts a file owned by another user, still only with mode 600 or 400; this
keeps `sudo … --admin-password-file pw` working for a file you created
yourself. A symbolic link is refused when it is opened, except links that
stay inside the file's own directory and are owned by root or by you: that
is how a Kubernetes Secret volume presents its keys (`key -> ..data/key`).
Secret files from systemd (`--admin-password-file "$CREDENTIALS_DIRECTORY/admin"`,
mode 400), Docker (`secrets:` with `mode: 0400`; the swarm default 0444 is
refused) and Kubernetes (`defaultMode: 0400`, read as root or as the file's
owner) work. The same rules apply to API token files of
`ployrix-gateway-admin` and `ployrix-gateway manage` (`--token-file`,
`PLOYRIX_GATEWAY_TOKEN_FILE`).
Standard input is read up to 4 KiB. The owner created this way has no second
factor yet; the panel requires enrolling one at the first sign-in.

## Static site uploads

Off by default, because uploads let the panel write files that the gateway
serves. Turn it on in the answers file (`"site_uploads": true`), by
answering yes to "Static site uploads" in the interactive installer (panel
mode), or on an existing installation (panel and terminal mode, not
headless):

```bash
sudo ployrix-gateway-installer site-uploads --on     # turn on
sudo ployrix-gateway-installer site-uploads --off    # turn off
sudo ployrix-gateway-installer site-uploads          # show the setting
```

Turning it on makes `/srv/ployrix-sites` (owner `ployrix-gw-admin`, group
`ployrix-gateway`, mode 0750), starts the panel with `--sites-dir
/srv/ployrix-sites` and restarts the panel. The panel gives every release
folder 0750 and every file 0640 and the folder's group itself, on its own
handles (its unit's `UMask=0077` would make them unreadable for the
gateway, and its `RestrictSUIDSGID=yes` refuses any mode with a setgid
bit, so none is used; with uploads on, the panel's unit allows the `@chown`
system calls after `~@privileged` for this, without any capability, so
the panel can only give its own files a group it is in); other accounts
read nothing. A folder an earlier
installer made 2750 works as well, and `repair` sets it to 0750. `upgrade` and `repair` keep the
setting. `--off` keeps the folder and its files.

If `/srv/ployrix-sites` exists already, it is used only when it is empty or
already owned by `ployrix-gw-admin`. A folder with someone else's files in
it is refused (nothing is changed): move it away, or leave site uploads
off. An empty folder is taken over with a note; since the installer did not
make it, `uninstall --purge` leaves it in place. A folder the installer
made stays the installer's across a plain `uninstall` and a reinstall, so
a later purge removes it. Releases are then uploaded
with `ployrix-gateway site upload` or in the panel (see MANAGE.md,
"Static sites").

## Upgrade, repair, uninstall

```bash
sudo ./ployrix-gateway-installer-linux-$(uname -m) upgrade   # binaries from the new release folder
sudo ployrix-gateway-installer repair             # units, token, accounts; restart; health
sudo ployrix-gateway-installer uninstall          # keeps data and changed files
sudo ./ployrix-gateway-installer-linux-$(uname -m) uninstall --purge  # also data and service accounts
sudo ployrix-gateway-installer status
```

The one line does each of them too, in every mode and without a release
folder: `curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- repair` (or
`uninstall`, `uninstall --purge`, `status`); without a command it upgrades.
In headless mode there is no installed copy, so it is this line or the
installer in the release folder.

A plain `uninstall` keeps the data folders, the log of requests, the
accounts it created, the files you changed and the panel's certificate files (`/etc/ployrix-gateway/tls`,
which the kept configuration names), and writes a small record of what it left
(`/etc/ployrix-gateway/uninstalled.json`). It also removes the installed
copy of the installer (`/usr/local/bin/ployrix-gateway-installer`), so a
later purge runs with the one line,
`curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- uninstall --purge`,
or from the release folder:
`sudo ./ployrix-gateway-installer-linux-$(uname -m) uninstall --purge` reads
that record and removes the data folders, the log and the accounts too. The
plain uninstall prints that command when it finishes.

`upgrade` writes the gateway's unit in every mode, because a new version may
have settings the old unit lacks, and tells systemd. When the upgrade is undone,
the unit before comes back with the program before. The gateway of an older
release starts with a newer unit too: what it does not know is a variable there
(`Environment=`), which it ignores, and no option, at which it would end. So the
unit is no obstacle when you go back, whichever release's installer does it, or
when you put the old program back by hand; the requests are in the journal
again then. A gateway's unit that you changed is left as it is by `upgrade`; the
output names the settings it lacks and how to get them: move your changes to a
drop-in (`systemctl edit ployrix-gateway`), then run `repair`.

### Reinstall after a plain uninstall

A new `install`, with the one line or from the release folder, reuses what a
plain uninstall kept, as its record (`/etc/ployrix-gateway/uninstalled.json`) names it:

```bash
sudo ./ployrix-gateway-installer-linux-$(uname -m) install --answers answers.json
```

- The panel's data (`/var/lib/ployrix-gateway-admin`): the same accounts
  with their passwords and second factors, the settings (panel address,
  mail) and the configuration history. No administrator password is
  needed. Credentials are never reset without being asked: if a password
  is lost, use `sudo ployrix-gateway-admin user reset-password <email>
  --data-dir /var/lib/ployrix-gateway-admin`. The answers' panel address
  and SMTP settings do not overwrite the kept ones (the output names a
  difference); change them in the panel. In terminal mode the terminal
  account is put right and its API tokens are revoked, as `repair` does.
- The gateway's state (`/var/lib/ployrix-gateway`) is given back to the
  gateway's account, and the kept configuration is sent again under its
  own version, so the configuration history continues from it (the next
  change is the next version, never version 1 again: the gateway refuses
  a version older than the one it ran). The answers' first configuration
  is not applied over it.
- How the panel was reached (panel mode): a plain uninstall records it as
  `exposure` in `uninstalled.json` (`panel_host`, `panel_port`,
  `http_port`, `https_port`, `tls`, certificate files named as the
  installation's copies), and a reuse serves the panel exactly so. The
  panel unit's `--public-url`, `--proxy-socket` and `--listen`, the gateway
  unit's `SupplementaryGroups=`, the kept route to the panel's socket and
  the kept `__Host-` session cookie belong together; a panel unit written
  from other answers would leave the kept route without a socket (503) and
  the cookie and allowed origin out of step. Exposure keys left out of the
  answers take the kept values (the output says `The kept panel is served
  as it was: …`); keys given must match them. Answers that ask for another
  exposure are refused before anything changes, with the kept values as the
  keys to give (or leave out) and `--fresh` to start anew with the new
  answers. This comparison comes before the general check of the answers:
  `"tls": null` for a kept hostname names the kept certificate and
  `--fresh`, not "the panel's hostname needs a certificate". The installer has no command that changes how an installed
  panel is reached. A record without `exposure` (an earlier installer wrote
  it) is not reused in panel mode.
- The ports (panel and terminal mode): the gateway listens where the kept
  configuration says. It may have been moved since the installation, so
  `http_port` and `https_port` of the record are only those of the first
  day. The output names the ports in use (`Ports, as they were kept: …`),
  and so do the wizard's screens. A program that has one of them is named
  before anything is installed: the gateway would not start.
- The panel's certificate files (`/etc/ployrix-gateway/tls/admin-panel.crt`
  and `.key`, when the panel's hostname had its certificate as files): a
  plain uninstall keeps them with the gateway's state, with their SHA-256
  in the record, because the kept configuration names them and the gateway
  does not start on it without them. A reinstall whose answers give
  certificate files replaces them without checking them (they are not
  used, whatever they hold), and its output says so: `note: the panel's
  certificate files kept by the uninstall (…) are not checked or reused:
  the answers' certificate files replace them`; one that takes the kept exposure reuses
  them as they are, after the same kind of check as the kept folders: the
  record names them, each holds exactly what its recorded SHA-256 says,
  `/etc/ployrix-gateway`, its `tls` folder and the certificate are root's
  and writable by nobody else, the key is root's or the gateway's account's
  with mode 0600, and each is a regular file with one name, reached without
  following a link. The kept configuration, including the panel's route and
  certificate, is served as it was. When the kept configuration names the
  files and they are gone or fail the check, the install is refused before
  anything changes, with both ways on: give the certificate in the answers
  (`"tls": {"type": "files", ...}`) or start anew with `--fresh`.
  `--fresh` never adopts them: it says so and leaves them as they are,
  unused (no record names them; answers with files replace them).
- The country databases (`/var/lib/ployrix-gateway-geoip`) are checked like
  the other kept folders (the panel's account, its group or the gateway's)
  before they are given back as a fresh install leaves them: the folder
  `ployrix-gw-admin:ployrix-gateway` 0750 (the gateway reads the
  databases), each file in it exactly as the panel's own download leaves
  it: `ployrix-gw-admin:ployrix-gw-admin` 0644, whatever group or mode it
  had (a file of the gateway's group at 0640 would otherwise end unreadable
  to the gateway).
- Files the installer rewrites (units, a headless `gateway.json`) are
  copied to `<file>.bak` first when you had changed them, as above.

#### Who owns the kept data is checked first

A plain uninstall records the user id, group id and group name that
`ployrix-gateway` and `ployrix-gw-admin` had (`owners` in
`uninstalled.json`). The record itself is believed only as root left it:
it is read without following a link, at most 1 MiB, and refused when it or
`/etc/ployrix-gateway` belongs to another account or can be written by a
group or others. Before root opens or adopts anything in
`/var/lib/ployrix-gateway-admin`, `/var/lib/ployrix-gateway` or
`/var/lib/ployrix-gateway-geoip`, `install` (and the wizard, before it
shows the kept accounts) refuses when:

- a recorded user id now belongs to another account, or a recorded group id
  to another group: a package installed since (`useradd --system`) can be
  given the id of a deleted service account, and that account could have
  changed the kept data, for example added an owner to the panel's
  database;
- the record names no ids (an earlier installer wrote it), so it cannot be
  told whether the folders still belong to the service accounts;
- the walk of either folder, which follows no link and opens nothing but
  folders, finds an entry that is a symbolic link, a FIFO, socket or
  device, a file with more than one name (a hard link), on another file
  system (something mounted inside), owned by anyone but the recorded user
  and group or root, writable by group or others, or with a setuid or
  setgid bit. The services write their data with umask 077, so none of
  these is ever the installer's.

Before the walk, `install` gives each kept folder itself to root alone
(root:root 0700): from then on nothing still running as a service account
can reach into it while root judges and opens it. The owner and mode the
folder had are judged as its top would be (owned by the recorded account or
root, not writable by group or others, no setuid or setgid bit); when the
install is refused or fails, they are put back (the undo is recorded before
the folder is changed, so a change that fails half-way is put back too).
Each folder stays root's until it is given back, right before the first
unit that reads it starts: the gateway's state and the country databases
before the gateway (it reads both; a gateway started on a root:root 0700
country folder cannot open its database), the panel's data before the
panel (setting up the host-request service in between leaves them alone).
The order of a reuse is thus: give the folder to root alone, check it,
read or open what is in it, give it back, start its unit; the install says
each of these steps as it goes. Each is given back exactly as a fresh install
leaves it, whatever mode it had: `/var/lib/ployrix-gateway`
`ployrix-gateway:ployrix-gateway` 0700 and `/var/lib/ployrix-gateway-admin`
`ployrix-gw-admin:ployrix-gw-admin` 0700 (as their units'
`StateDirectoryMode=0700`), `/var/lib/ployrix-gateway-geoip`
`ployrix-gw-admin:ployrix-gateway` 0750; everything in them to the folder's
account and its group (the country databases also mode 0644, as the panel's
download writes them). The wizard's summary only looks and changes nothing.

If the install is killed while it works on them (`kill -9`, a power cut),
the kept folders stay root's alone (root:root 0700) and there is no
installation record: `repair`, `upgrade` and the other commands say
`an install was interrupted; run the same `install` again`, and `status`
says `Not installed.` with the kept data it found and that running
`install` again continues with it (also after a plain uninstall, or an
install that failed and was undone). Run the same `install` command: it accepts folders in that state (root's is an owner
the check allows), judges them as they are, and gives them back as above.

Only after that walk is the panel's database opened, and a link in the
place of `admin.db` or `admin.key` is refused once more right before. It is
opened read-only first: nothing is migrated, no database or key is made,
and nothing is written beside it. `admin.key`, `admin.db` and
`admin.db-wal` are each opened once, without following a link or waiting
(`O_NOFOLLOW|O_NONBLOCK`), and must be regular files (a FIFO in their
place is refused at once instead of holding the installer) with one name
(no hard link), owned by the panel's account (when it does not exist yet,
by the user id the uninstall recorded for it) or root. `admin.key` is read
only up to 64 KiB, `admin.db` and `admin.db-wal` up to 1 GiB each: a
larger file is refused before it is read, and a copy that grows past the
limit is refused too, each naming the file, the limit and `--fresh`.
`admin.db` and `admin.db-wal` are judged (private mode, size) and copied through those
same descriptors to root's own folder for this run,
`/run/ployrix-gateway-installer/<process id>` (0700, in memory on systemd
systems; never `/tmp`), and only the copy is read: SQLite never opens a name
in the kept folder, so a name swapped after the check is never read. The
summary of kept accounts (the unattended check and the wizard's "Earlier
installation") changes nothing before the operator decides, so it does not
give the folders to root alone: it reads the database only this way, and
the install that follows locks, checks and reads again. The run's folder is
removed when the installer ends, whether it succeeded or refused. Copies a
run left behind (it crashed or was stopped with `kill -9`) hold password
hashes: the next run removes the folders of runs whose process is gone. So
the summary and every check before the decision write nothing in the kept
folder. A database whose
schema differs in any way from the one the panel's own migrations make is
refused, because code in it (a trigger, a view, a virtual table) would run
as root: every row of `sqlite_master` (type, name, table and text, runs of
white space aside) and every entry of `pragma_table_list` (with its virtual
and shadow tables) is compared with what the migrations the database
records as applied leave when they are replayed in memory. An object they
do not make, one they make with another text, one missing, or a record of
applied migrations no release makes is named. It is checked again right
before the install opens it for writing, and root's connections run with
`PRAGMA trusted_schema=OFF`. If you suspect the server
was broken into, start anew with `--fresh` (and look at how it happened):
ending sessions and tokens does not undo an owner or a change someone put
in the data. When
a service account was deleted after the uninstall and its recorded id is
still free, it is made again with that id and the output says so: if
another account could have had the id in between, start anew. The kept
folders are then given back to the accounts; anything that cannot be given
(a link, a special file or a file with a second name that appeared since)
stops the install, which is undone.

#### The kept accounts are shown, not silently kept

- Unattended: the output lists what is kept: `Kept existing accounts:
  owners <emails>; <n> other account(s); <n> live API token(s) and <n>
  session(s)` (in terminal mode `the terminal account; …`), and the final
  `Panel:` line repeats it. When the answers' `admin_email` is not one of
  the kept owners, a line starting `WARNING:` says so on standard error: no
  account is made for that address. An
  `--admin-password-file` given for a reuse is refused, because that
  password would not be used: the message explains both ways on.
  `--keep-accounts` keeps the kept accounts anyway (the password is not
  used, and the output says so); `--fresh` starts anew with the owner
  given (below).
- By default a reuse ends every kept session, revokes every kept API
  token, and withdraws every unused password-reset link and node
  enrollment invite (with the panel's own revocations; the accounts,
  passwords and second factors stay), and says how many of each. It is
  recorded in the panel's audit log (`sessions.revoke_all`).
  `--keep-sessions` keeps them working; `--revoke-sessions`, the default,
  is still accepted (not together with `--keep-sessions`). The revocation
  is the last step before the panel starts, after the gateway is up and
  serving the kept configuration, so the panel never serves an old
  session. All of it happens in one transaction of the panel's store, so
  a failure in the middle revokes nothing. If the install fails or is
  refused before it, the kept
  credentials stay as they were and the message ends with `No sessions or
  tokens were revoked.`; if it fails after it, the output says `Not undone:
  sessions and tokens revoked during this attempt stay revoked (…)`. A failed reuse
  also says that the kept panel data was brought up to this release's
  database schema and that its audit log records the attempt; everything
  else is undone.
- Remote gateway nodes enrolled in the kept panel keep valid management
  certificates: a reuse does not revoke them. The unattended output (`note:
  <n> remote gateway node(s) …`) and the wizard ("Nodes") give their number.
  To revoke a node's certificates, remove the node in the panel (Nodes) or
  with `sudo ployrix-gateway-admin node remove <name>` on this server.
  There is no installer option for it: the panel's store has no way to
  revoke a node's certificate other than removing the node.
- The wizard asks before the owner steps: after the mode comes the screen
  "Earlier installation" with the owners, the number of other accounts,
  live API tokens and sessions, enrolled nodes, how the kept panel is
  reached, the ports of the kept configuration and any note about a
  re-created account.
  "Keep the existing accounts" skips the panel hostname, certificate,
  owner, password, two-factor, recovery code and SMTP steps (the panel is
  served as it was reached); the box "End the kept sessions and revoke
  the kept API tokens, reset links and node invites" is ticked by default
  (`r` or a click toggles it).
  "Start fresh" is `--fresh`, with the owner steps. Kept data that cannot
  be reused shows why, and only "Start fresh" goes on. The installation
  step shows "Owner: kept existing accounts: …", and the summary "Kept
  existing accounts: …".

#### Refusals

The installer also refuses, before anything changes, when:

- the uninstall's record cannot be believed (a link, too large, or it or
  `/etc/ployrix-gateway` is another account's or writable by others): the
  message names `uninstalled.json` before anything else is asked for, a
  password included;
- the answers ask for another panel exposure than the kept one (above);
- another program has a port that the kept configuration listens on;

- `/var/lib/ployrix-gateway-admin`, `/var/lib/ployrix-gateway` or (panel
  and terminal mode) `/var/lib/ployrix-gateway-geoip` is there but no
  uninstall record names it (it is not known to be this installer's), or it
  is a link or a file;
- the record says the data is from another mode (a terminal installation's
  data is not taken for a panel, nor the other way round);
- the panel's data has no enabled owner account to sign in with;
- the gateway's state ran a newer configuration version than the panel's
  data would send, for example when `/var/lib/ployrix-gateway-admin` was
  moved away and `/var/lib/ployrix-gateway` was kept (a new panel would
  start at version 1, which the gateway refuses as older).

Every refusal names the folder, says why in plain words and gives a
command that works from the release folder:

```bash
sudo ./ployrix-gateway-installer-linux-$(uname -m) install --fresh --answers answers.json [--admin-password-file pw]
```

`--fresh` moves `/var/lib/ployrix-gateway-admin`, `/var/lib/ployrix-gateway`
and `/var/lib/ployrix-gateway-geoip` (those that are there) aside to
`<folder>.old-<seconds since 1970>` and installs anew, with a new
administrator account (so a password is needed again in panel mode).
Nothing is deleted: the moved folders are yours to keep or remove, no
record names them, and uninstall and purge leave them. If the install fails,
they are moved back. `--fresh` cannot be combined with `--keep-accounts`,
`--keep-sessions` or `--revoke-sessions`.

`repair` and a reinstall rewrite the systemd units, and a headless
reinstall writes `gateway.json`. When such a file holds something the
installer did not write (its record, or a plain uninstall's record, has
another hash), it is first copied to `<file>.bak` with its mode, and the
output names the copy; no record lists the copy, so uninstall and purge
leave it. On a
running installation, `uninstall --purge` does all of it at once.

Either way, purge keeps what is not the installer's and names it in its
output:

- A file you changed after installing (an edited configuration, a replaced
  program) is never removed, by a plain `uninstall` or by `--purge`, in
  either order. The record names it only so purge can say it is kept.
- A file the record still lists (one that could not be removed) is removed
  only while its sha256 is the one the installer wrote; something put at
  that path since is kept.
- A service account is deleted only while its name still has the user id
  the installer recorded when it created it. An account whose id changed
  (deleted and made again by someone else), or one created by an installer
  that recorded no id, is kept, with the reason; remove it with `userdel`
  yourself if nothing else uses it.

`upgrade` verifies the folder as above, then restarts the services and
checks their health; if they do not come up, the previous binaries are put
back and started again. A service that does not come up again after that is
named, with the command that shows its log.

In panel and terminal mode the admin panel's database is part of this. A
newer panel changes its database as soon as it starts, and the older one
does not open it any more. So the panel is stopped first and its database
copied in its own folder (`admin.db.before-upgrade-from-<version>`, and
`admin.db-wal.before-upgrade-from-<version>` for its log). When that is not
possible, nothing is installed and the panel is started again. Then the
gateway is restarted and checked, and only after that the new panel starts.

- **The upgrade stands:** the copy is kept for going back (next part).
- **It is undone:** the database is put back with the programs, and the
  services are started again. What was changed in the panel while the new
  release was checked is gone from it; the gateway keeps what was applied
  to it. The panel's next change can then be refused ("a second controller
  may be writing to this gateway"): apply it again. The copy goes when the
  previous panel runs again with all that is in it. When that is not sure, or
  the database or the panel's program cannot be put back, it stays, and the
  message says where it is and what to do.
- **It is cut off** (the power lost, the process killed): run the same
  command again. It ends what was begun, and the copy that the first run
  made stays the one that counts. Until then the panel may be stopped:
  `sudo systemctl start ployrix-gateway-admin`. If the panel then says that
  its database is missing, `repair` puts the copy in its place. `status`
  names a copy that was left and what to do with it. To go back to the release
  of before instead, use the command in the next part, which puts that copy in
  place. If you install another release, and the copy has something that the
  database in use lacks (going back was cut off half-way), the run says so and
  changes nothing. It does the same when it cannot compare the two, on a full
  disk for example.

Once an upgrade has begun to change the server, Ctrl-C, a closed terminal and
a plain `kill` do not end it, nor its undo: it comes to its end by itself, and
says so.

The disk needs room for one more copy of `admin.db`, and going back for three
more for a moment. An undo makes one more as well, if there is room. A panel
whose data folder was set elsewhere by a drop-in is not covered: the upgrade
says that it found no database, and an undo does not bring that one back.

A command of root's can use the database at the same time, a `backup create`
from a timer for example. When it writes while the database is copied, that is
done again, a few times; then the upgrade ends with that reason. When it has
the database open that is about to be replaced, it gets three seconds to end.
Afterwards the installer looks whether the panel has the right one, and puts
it in place again if not.

### Going back to the release before

An upgrade that stands keeps the panel's database as the release before left
it, for the panel's account alone:
`/var/lib/ployrix-gateway-admin/admin.db.release-<version>`. There is one; the
next upgrade that stands replaces it. `status` names it with its time, its
size and this command:

```bash
sudo ployrix-gateway-installer upgrade --bundle <folder of the release before> --allow-downgrade
```

The one line fetches and verifies that folder and then runs the same:

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- --version X.Y.Z --allow-downgrade
```

Use the installed installer, as both do: it is the newer one of the two and
knows both forms of the database. Before anything is stopped it says what is
lost: what was changed in the panel since the upgrade (accounts, passwords,
second factors, API tokens, settings, history) is not in that database, and
everybody signs in again. An account or API token removed since then is valid
again: remove it once more, and set anew what was changed because somebody
knew it. The gateway keeps the configuration it serves, and the panel takes
that into its history. When the older gateway cannot load it (a field that
release does not know), the run is undone as any other upgrade.

The database in use until then is kept in turn. To go forward again with it,
run the newer release's own installer in its folder:

```bash
sudo ./ployrix-gateway-installer-linux-$(uname -m) upgrade --allow-downgrade
```

Without `--allow-downgrade` that upgrade goes on with the database in use, and
the kept one goes when it stands; it says so first.

A plain `uninstall` leaves the kept database with the panel's data, and
`uninstall --purge` removes it with them.

### Going back without a kept database

None is kept when 0.1.0-beta.1 carried the upgrade out (an update started in
its panel), or when the release you want is not the one before. Going back is
then refused at once, with nothing stopped. Instead the older panel can begin
with a backup that the older release made (docs/admin/BACKUP.md; the panel
makes one a day). In the verified folder of the older release:

```bash
sudo systemctl stop ployrix-gateway-admin
sudo mkdir -m 0700 /root/panel-database
sudo sh -c 'mv /var/lib/ployrix-gateway-admin/admin.db* /root/panel-database/'
chmod +x ployrix-gateway-admin-linux-$(uname -m)
sudo ./ployrix-gateway-admin-linux-$(uname -m) backup restore <file> --data-dir /var/lib/ployrix-gateway-admin
sudo ployrix-gateway-installer upgrade --bundle "$PWD" --allow-downgrade
```

`<file>` is one of `/var/lib/ployrix-gateway-admin/backups/` from before the
upgrade: the older release refuses a backup of the newer one. The gateway
takes no change with a lower number than the one it runs. If it refuses the
panel's next change as older, apply it again: each try takes the next number.

The newer database is only in `/root/panel-database` then. The installer keeps
none for going forward again, because the one in use was the backup, and says
so. A later `upgrade` to the newer release goes on with the database in use.
To have the newer one back instead, put its files in place after that upgrade:

```bash
sudo systemctl stop ployrix-gateway-admin
sudo mkdir -m 0700 /root/panel-database-older
sudo sh -c 'mv /var/lib/ployrix-gateway-admin/admin.db* /root/panel-database-older/'
sudo sh -c 'mv /root/panel-database/admin.db* /var/lib/ployrix-gateway-admin/'
sudo systemctl start ployrix-gateway-admin
```

### One run at a time

A run that changes something (`install`, `upgrade`, `repair`, `uninstall`,
`sources`, `site-uploads`, `update-source`, and what the panel asks for) holds
`/etc/ployrix-gateway/installer.lock`. A second one says who is at work and
ends with nothing changed; it does not wait. A run that was killed holds
nothing. `status` and `check` need no lock.

`repair` and `site-uploads` open the panel's database, which a newer release
changes. So only the installed release's own installer does them: another
one ends at once and names the installed command.

### A key in the panel's certificate file

0.1.0-beta.1 copied the certificate file you gave it for the panel as it was
to `/etc/ployrix-gateway/tls/admin-panel.crt`, which every account of the
server can read. If that file held the private key as well (one PEM file with
both), so does the copy. `upgrade` and `repair` leave the certificate alone in
it and say so; an upgrade that is undone does not undo this. Have the
certificate issued anew, with a new key: others may have read the old one.

An update started in the panel of 0.1.0-beta.1 is carried out by that release,
which leaves the key there and the services as it wrote them. Run
`sudo ployrix-gateway-installer repair` once after it. `status` says to root
when a key is still in that file.

### What an upgrade checks in the gateway

A gateway that served its stored configuration before the upgrade must serve
one after it: if the new program starts without a configuration (its `/readyz`
says so although `/healthz` answers), the upgrade has failed and is undone the
same way. A stored configuration that uses the AI gateway (a preview that the
release binaries do not contain) starts: the gateway serves the rest, its AI
routes answer 503 ("this route needs a module that is not in this build"), it
logs each part it leaves out as an error and lists them in `GET /status` and
`GET /modules` (`left_out`); the stored document is not changed. Such an
upgrade is rolled back all the same, with a message listing what would stop
being served, unless one of these was done:

- remove those parts first: `ployrix-gateway config remove-unavailable
  --dry-run` lists them, `--yes` applies the configuration without them as
  a new version (the old version stays in the history; the AI routes stay
  and answer 503, delete them yourself if their requests should go to
  another route), then upgrade again;
- or run the upgrade with `--accept-left-out`, which keeps the release; the
  parts stay in the stored configuration, unserved, and every edit is
  refused until `config remove-unavailable` removes them (or a build with
  the module is installed again).

Parts the running gateway already left out before the upgrade do not
count; when that is not known (the gateway was stopped), every part the
new gateway leaves out counts, and the new gateway is asked whether or not
the old one was serving. Whether the gateway serves its stored configuration is asked up to
four times before the upgrade, half a second apart, so one missed answer
does not switch these checks off. It takes all three programs from the folder; one
that is there but damaged fails the upgrade before anything is replaced.

In panel mode the installer itself is installed too
(`/usr/local/bin/ployrix-gateway-installer`, the root service's program).
An upgrade always brings it along: from the folder when it holds one
(verified like the others), otherwise the installer that is running copies
itself there, so the root service is never older than the release it last
installed.

`repair` and `install` give the data directories back to their service
accounts without running `chown -R`: the tree is walked through
descriptors, links are never followed, and a regular file with a second
name (a hard link) that belongs to another account is left as it is and
named in the output ("was not given to ..."). If you see that note, look
at the file: the service's account cannot normally make such a link
(`fs.protected_hardlinks`), so someone with more rights did.

`upgrade` does not go back by itself. A release older than the installed one
is refused (the same release again is accepted), and so is a folder that
names no version, because nothing shows that it is not older. To install an
older release on purpose, pass `--allow-downgrade` ("Going back to the
release before" above); verification stays as it is.
After programs were installed from a folder that names no version
(`--allow-unsigned --allow-downgrade` on a developer build), the record
says the version is unknown: `status` shows it, and updates from the panel
are refused until a release that names its version is installed by hand.

```bash
sudo ployrix-gateway-installer update-source --url https://releases.example.com/gateway/latest/ --public-key <base64>
sudo ployrix-gateway-installer update-source --off
sudo ployrix-gateway-installer update-source        # show it
```

### Where updates come from

- **GitHub Releases (the default of a fresh installation).** The source is
  `https://github.com/ployrix/gateway/releases/latest/download/`. GitHub
  answers every download there with a redirect, first to the release's own
  folder (`…/releases/download/v<version>/<file>`) and from there to its
  asset host. The panel follows these itself, one at a time, under fixed
  rules: at most 5 redirects for a file; each one to an `https://` URL and
  nothing else; never to this machine, a link-local or a cloud metadata
  address (the rule the gateway uses for upstream targets) nor into a
  private network (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
  `100.64.0.0/10`, `fc00::/7`) or a range that is no public destination
  (`0.0.0.0/8`, `192.0.0.0/24`, `198.18.0.0/15`, `240.0.0.0/4`, the
  local-use NAT64 prefix `64:ff9b:1::/48`, Teredo `2001::/32`), whether
  written as an address or as a name that resolves to one; the connection
  goes to
  the very address that was checked, the name is not looked up a second
  time; a place visited twice ends the download; the size limits
  (256 KiB for the manifest, 64 MiB for a program) and the time limits
  (20 s for the manifest and the signature each, 5 minutes for a program)
  hold for the whole chain. The panel sends no credentials to a release
  source, and nothing one host sets (a cookie) is sent to the next.
- **A mirror.** Any HTTPS folder that holds the files of a release as
  `scripts/install.sh` expects them (`manifest.json`, `manifest.json.sig`,
  `SHA256SUMS`, the three programs of each architecture, `install.sh`):
  `update-source --url https://mirror.example.com/gateway/latest/
  --public-key <base64>`. The mirror may redirect under the same rules. The
  configured URL itself is the operator's choice: a mirror on a private
  address is accepted, and it may redirect to another path of itself (the
  same scheme, host and port); a redirect to any other private address,
  or to another port of the same host, is refused like everyone's. The
  `Host` header names the mirror's port when it is not 443 (80 for
  `http://`), so a mirror on another port sees the origin it was asked
  as. `http://` only for a mirror on this machine.
- **Offline.** `update-source --off`, then bring a release folder to the
  server and run `sh install.sh --from <folder>` (or the new installer's
  `upgrade`): the folder is verified with the release key before anything
  is installed, as a download is.

Whatever the source, it decides nothing about what is installed. The panel
accepts a manifest only with the signature of this installation's release
key, a program only with the SHA-256 that manifest gives it, both before a
file is put into the staging directory; root then checks its own copy
again (below). A source, a mirror or a redirect that serves anything else
makes the update fail and installs nothing. Because `latest` can move to a
newer release between the check and the download, the panel refuses a
release other than the one the owner confirmed and asks to check again.

## Updates and host settings from the panel

The panel runs as an unprivileged account and cannot replace binaries or
rewrite units. On the System page an owner (after confirming their
password) can install an update, change the route sources (Docker labels,
Consul, Nomad) or restart the gateway. The panel:

1. for an update, fetches `manifest.json` and its signature from the
   configured URL (following redirects as "Where updates come from"
   describes), checks the signature with the configured key and that
   the version is newer, downloads this machine's three programs by their
   fixed names (never from URLs in the manifest), checks each SHA-256, and
   puts them in `/var/lib/ployrix-gateway-admin/host/staging/`;
2. leaves one typed request (`upgrade`, `sources` or `restart-gateway`,
   nothing else) in `host/request.json`.

`ployrix-gateway-host.path` then starts `ployrix-gateway-installer
apply-request` as root, which holds the request directory by a descriptor
opened without following links (and refuses the request when it cannot,
for instance without `/proc`, instead of using the path), removes the
request, reads it without
following links (64 KiB at most), copies the staged files into its own
directory while checking the signature with the key in the root-owned
installation record, the version (newer than installed: no downgrades) and
every hash again, and installs from that copy with the same code as
`upgrade` (the same checks once more on root's copy, restart, health check,
the previous binaries back on failure).
Source changes rewrite the gateway's unit (flags checked word by word) and
roll back if the gateway is not healthy afterwards. The outcome is written
to `/var/lib/ployrix-gateway-host/status.json`, which the panel shows.

An update stops the panel for a while. However the root service ends (done,
killed, out of memory, after its 20 minutes), systemd starts the panel again
(`ExecStopPost=` in `ployrix-gateway-host.service`). The installed release's
installer does the work: 0.1.0-beta.1's keeps no copy of the panel's
database, so from there run the new release's `upgrade` on the server if you
want to be able to go back.

A compromised panel can therefore ask only for these actions; it cannot
install anything the release key did not sign or change the key or URL.
The request directory is opened once without following links, and a FIFO
or directory left as the request is refused and removed without waiting.

Route sources from the panel are narrower than root's:

- **Docker labels are turned on only by root**, because a local engine puts
  the gateway in the `docker` group (root on that server) and a remote one
  could claim any host name. The panel may tune an engine root chose
  (network, constraints, allowed hosts, swarm), never change its endpoint or
  TLS files. Prefer a socket proxy or `tcp://` with TLS and allowed hosts:
  ```bash
  sudo ployrix-gateway-installer sources --json '{"kind":"docker","endpoint":"unix:///var/run/docker.sock","allow_hosts":["*.example.com"]}'
  ```
- A Consul or Nomad token file or CA bundle set from the panel must be in
  `/etc/ployrix-gateway/sources/` (create it as root, mode 0750, group
  `ployrix-gateway`), so the panel cannot send another secret elsewhere.
  A token file is accepted from the panel only for the catalog root
  installed it for: the same kind, the same URL and the same file. The
  panel can keep such a source and tune it, but cannot give a token to a
  new catalog or a new address; set those as root:
  ```bash
  sudo ployrix-gateway-installer sources --json '{"kind":"consul","url":"https://consul.example.com:8501","token_file":"/etc/ployrix-gateway/sources/consul.token","tls_ca":"/etc/ployrix-gateway/sources/consul-ca.pem"}'
  ```
- A catalog over plain `http://` is reached from the panel only at a
  loopback or private IP address; use `https://` otherwise, with the CA
  that signed the catalog's certificate as `tls_ca`.
- If the gateway does not start with the new sources (a file that is not
  there, for example), it runs with those of before again, and the answer
  says why. Ctrl-C and a closed terminal do not end the change before that.
- The gateway never proxies to a Unix socket named `docker.sock`.

When the gateway does not start with new sources (a CA bundle that is not
there, for example), the unit from before is put back and the gateway serves
as before. `journalctl -u ployrix-gateway` names the reason.

## Recovery

On the server (needs root or the panel's account; never reachable over
HTTP):

```bash
sudo ployrix-gateway-admin user list --data-dir /var/lib/ployrix-gateway-admin
sudo ployrix-gateway-admin user reset-password <email> --data-dir /var/lib/ployrix-gateway-admin
sudo ployrix-gateway-admin user reset-2fa <email> --data-dir /var/lib/ployrix-gateway-admin
sudo ployrix-gateway-admin user revoke-sessions <email> --data-dir /var/lib/ployrix-gateway-admin
sudo ployrix-gateway-admin user create <email> --role owner --data-dir /var/lib/ployrix-gateway-admin
sudo ployrix-gateway-admin user disable <email> --data-dir /var/lib/ployrix-gateway-admin
sudo ployrix-gateway-admin user enable <email> --data-dir /var/lib/ployrix-gateway-admin
sudo ployrix-gateway-admin user remove <email> --data-dir /var/lib/ployrix-gateway-admin
```

`create` and `reset-password` print a one-time link (15 minutes) instead of
taking a password. `disable` ends the account's sessions and revokes its API
tokens; `enable` lets it sign in again (its tokens stay revoked). `remove`
deletes the account with its sessions, tokens, recovery codes and passkeys; it
asks you to type the address again, and off a terminal (a script) it needs
`--yes`. As in the panel, the last enabled owner who is a person cannot be
disabled or removed (add or enable another owner first); the
terminal-management account is not counted and cannot be targeted. In
terminal mode, where nobody signs in to the web panel, these are the way to
lock an account out. Each command is written to the audit log as `local-cli`.

## Limits

- Passwords are checked against length, variety, sequences and common
  words, and against known data breaches through a k-anonymity range
  service: only the first five hex digits of the password's SHA-1 leave
  the server (`breached_passwords` in the answers; `off` or a mirror's URL
  for servers without outbound access). If the service cannot be reached
  the local rules decide, and the panel logs and audits it.
- The installer manages systemd on Linux only; other init systems and
  macOS are refused in the first step.
- Mode "Connect to Ployrix Platform" only explains the agent path.
- Updates from the panel need an update source. A release installer sets
  GitHub Releases on a fresh installation (`PLOYRIX_GATEWAY_RELEASE_URL`
  at build time names another default); an installation made before that
  default, or by an installer without a release key, has the source it
  recorded (possibly none) until `update-source` sets one.

Tests: `cargo test -p ployrix-gateway-installer` (the whole wizard on a
temporary root, rollback, upgrade, repair, uninstall; release verification
with throwaway keys in `tests/release_verification.rs`; upgrades with a real
panel database in `tests/release_folder_checks.rs`: undone, cut off at every
step, taken back and gone forward again; one test needs root and says that it
did nothing without it, CI runs it as root) and
`scripts/installer-e2e.sh` (a real systemd in a container; it signs its
release folders with a throwaway key, and takes binaries built with
`--unsigned-dev` or, with `RELEASE_KEY_FILE`, binaries built for a
throwaway key). For another
architecture under emulation (amd64 on an Apple Silicon host), build a
`linux/amd64` systemd image and run with `EMULATED=1`: qemu's JIT cannot
run under `MemoryDenyWriteExecute`, so only that option is turned off, and
only inside the test container.
