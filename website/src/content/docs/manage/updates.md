---
title: Update and roll back
description: Upgrade the gateway with the installer, from the panel or by hand, and go back if something is wrong.
---

An update replaces the gateway's programs with a newer release. At the end you run the new version and know how to go back to the old one. Your configuration and certificates are not touched by an update. Before you start, take a [backup](/manage/backup/) of the panel's data if you use panel mode.

## With the installer

1. Download the new release folder and verify it, as in [Installation](/install/#verify-the-release).
2. In that folder, run the new installer:

The installer in the release folder is named `ployrix-gateway-installer-linux-x86_64` or `ployrix-gateway-installer-linux-aarch64`; `$(uname -m)` picks the right one. Make it executable first (`chmod +x`).

```bash
chmod +x ployrix-gateway-installer-linux-$(uname -m)
sudo ./ployrix-gateway-installer-linux-$(uname -m) upgrade
```

What happens: `upgrade` verifies the folder first. Then it restarts the services and checks their health. If they do not come up, the previous programs are put back and started again. It refuses a release older than the installed one. To install an older release on purpose, add `--allow-downgrade`.

3. Check:

```bash
sudo ployrix-gateway-installer status      # headless mode: sudo ./ployrix-gateway-installer-linux-$(uname -m) status
ployrix-gateway --version
```

The one-line installer does the same: running `curl -fsSL https://get.ployrix.com/gateway | sudo sh` again on a server that has the gateway upgrades it.

## From the panel

An owner can install an update from the panel's System page. The panel checks the signature, the version and every hash. A small root service carries out the change. A compromised panel can only ask for typed actions and cannot install anything the release key did not sign.

```bash
sudo ployrix-gateway-installer update-source        # show it
sudo ployrix-gateway-installer update-source --url <url> --public-key <base64>
sudo ployrix-gateway-installer update-source --off
```

### Where updates come from

| Source | How |
|---|---|
| GitHub Releases | The default of a fresh installation: `https://github.com/ployrix/gateway/releases/latest/download/`. An installation that already records a source (or none) keeps it. |
| A mirror | `update-source --url https://mirror.example.com/gateway/latest/ --public-key <base64>`. The folder holds what a release holds: `manifest.json`, `manifest.json.sig`, `SHA256SUMS`, the programs and `install.sh`. |
| Offline | `update-source --off`, copy a release folder to the server, then `sh install.sh --from <folder>`. |

The source does not decide what is installed. The panel accepts a manifest only with the signature of this installation's release key and a program only with the hash in that manifest, before anything is staged. The root service checks its own copy again. A source, mirror or redirect that serves anything else makes the update fail. Downgrades are refused, and so is an update while the installed version is unknown.

Redirects from the source are followed under fixed rules: at most 5 per file, only to `https://`, never to this machine, a private network, a link-local or a cloud metadata address, and no credentials are sent on.

## By hand (gateway only)

Use this for a gateway you started yourself, without the installer.

1. Verify the new release.
2. Check your file with the new program: `./ployrix-gateway-linux-x86_64 --check-config /etc/ployrix-gateway/gateway.json`.
3. Keep the old program, install the new one, restart:

```bash
cp /usr/local/bin/ployrix-gateway /usr/local/bin/ployrix-gateway.previous
install -m 0755 ployrix-gateway-linux-x86_64 /usr/local/bin/ployrix-gateway
systemctl restart ployrix-gateway
curl -s 127.0.0.1:9901/readyz
```

The last line works only if your gateway has the admin API on `127.0.0.1:9901`. A gateway installed with the installer has its admin API on a socket only: use `sudo ployrix-gateway-installer status` instead (in headless mode the installer from the release folder).

A restart closes the listening sockets for the moment the new process needs to start. Where that matters, run two or more gateways behind a load balancer and upgrade one at a time.

## Roll back

| What went wrong | What to do |
|---|---|
| The new version does not work | Put the previous program back and restart: `install -m 0755 /usr/local/bin/ployrix-gateway.previous /usr/local/bin/ployrix-gateway`, then `systemctl restart ployrix-gateway`. An older program rejects fields only a newer one knows: check the file with the older program first and remove those fields. With the installer, `upgrade` already puts the previous programs back when the health check fails. |
| A configuration change broke a site | In the panel use History. With the CLI: `ployrix-gateway config history`, then `ployrix-gateway config rollback <version> --yes`. In the terminal UI: screen History, key `R`, or `Z` to undo the last change. |
| The panel's data is damaged | Restore a backup. See [Backup and restore](/manage/backup/). |
| The installation is broken | `sudo ployrix-gateway-installer repair` (in headless mode the installer from the release folder) |

A configuration that fails to load never replaces a working one: the gateway logs `reload skipped; previous configuration stays live` and keeps serving.
