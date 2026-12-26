---
title: Update and roll back
description: Upgrade the gateway with the installer, from the panel or by hand, and go back if something is wrong.
---

An update replaces the gateway's programs with a newer release. At the end you run the new version and know how to go back to the old one. Your configuration and certificates are not touched by an update. Before you start, take a [backup](/manage/backup/) of the panel's data if you use panel mode.

Do you come from 0.1.0-beta.1? Read [Coming from beta.1](https://github.com/ployrix/gateway/blob/main/docs/CHANGELOG.md#coming-from-beta1) first. It says what to do before the update and what to look at afterwards, such as the sites that beta.1 imported.

## With the installer

1. Download the new release folder and verify it, as in [Installation](/install/#verify-the-release).
2. In that folder, run the new installer:

The installer in the release folder is named `ployrix-gateway-installer-linux-x86_64` or `ployrix-gateway-installer-linux-aarch64`; `$(uname -m)` picks the right one. Make it executable first (`chmod +x`).

```bash
chmod +x ployrix-gateway-installer-linux-$(uname -m)
sudo ./ployrix-gateway-installer-linux-$(uname -m) upgrade
```

What happens: `upgrade` verifies the folder first and refuses a release older than the installed one. If there is a panel, it stops it and copies its database. Then it installs the programs, restarts the services and checks their health.

- If they come up, the copy stays, so that you can [go back](#go-back-to-the-release-before).
- If they do not come up, the previous programs and the panel's database are put back and started again. What was changed in the panel during the check is then gone from the panel, but the gateway keeps what was applied to it. If the panel's next change is refused ("a second controller"), apply it again.
- If the upgrade is cut off (a power cut, a killed process), run the same command again, or [go back](#go-back-to-the-release-before). Until then the panel may be stopped; `sudo systemctl start ployrix-gateway-admin` starts it. `sudo ployrix-gateway-installer status` names the copy that was left.

Ctrl-C or a closed terminal does not stop an upgrade that has begun to change the server.

The services' systemd units are written again too, because a new version may have new settings. A gateway's unit that you changed stays as it is; the output names the settings it lacks. Settings of your own belong in a drop-in, `sudo systemctl edit ployrix-gateway`, which an upgrade never touches.

3. Check:

```bash
sudo ployrix-gateway-installer status      # headless mode: sudo ./ployrix-gateway-installer-linux-$(uname -m) status
ployrix-gateway --version
```

The one-line installer does the same: running `curl -fsSL https://get.ployrix.com/gateway | sudo sh` again on a server that has the gateway upgrades it.

## From the panel

An owner can install an update from the panel's System page. The panel checks the signature, the version and every hash. A small root service carries out the change. A compromised panel can only ask for typed actions and cannot install anything the release key did not sign. The panel stops for the update and starts again by itself, also when the update is cut off.

The installed release does the work, and 0.1.0-beta.1 keeps no copy of the panel's database: from an update that you start in its panel you can go back only with a backup. Update from beta.1 on the command line, as above. If you did start it in the panel, run `sudo ployrix-gateway-installer repair` once afterwards: it writes the services as the new release has them, and takes a private key out of the panel's certificate file if beta.1 left one there.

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

### Go back to the release before

An upgrade keeps the panel's database as the release before left it, because an older panel does not open a newer database. The copy is as large as `admin.db` and lies beside it, in `/var/lib/ployrix-gateway-admin`. The next upgrade replaces it.

Name the release before:

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- --version X.Y.Z --allow-downgrade
```

With a folder of it that you have verified already, run the installed installer: `sudo ployrix-gateway-installer upgrade --bundle <folder> --allow-downgrade`.

You lose what was changed in the panel since the upgrade: accounts, passwords, second factors, API tokens, settings and history. Everybody signs in again. An account or API token that you removed since then is valid again, and so is an old password: remove or change them once more. Your sites stay as they are, because the gateway keeps its configuration. If the older gateway cannot read that configuration, everything is put back and the newer release stays.

The newer database is kept in turn. To go forward again with it, run this in the folder of the newer release:

```bash
sudo ./ployrix-gateway-installer-linux-$(uname -m) upgrade --allow-downgrade
```

`sudo ployrix-gateway-installer status` names the database that is kept. Without one, going back is refused before anything is stopped. [Going back without a kept database](https://github.com/ployrix/gateway/blob/main/docs/admin/INSTALLER.md#going-back-without-a-kept-database) says how to begin with a backup instead. The installer then keeps no newer database for going forward again: you moved it away yourself, and the same part says how to put it back. In headless mode there is no database: run the older release's installer in its own folder, with `--allow-downgrade`.

### If something else is wrong

| What went wrong | What to do |
|---|---|
| The new version does not work, and you installed by hand | Put the previous program back and restart: `install -m 0755 /usr/local/bin/ployrix-gateway.previous /usr/local/bin/ployrix-gateway`, then `systemctl restart ployrix-gateway`. An older program rejects fields only a newer one knows: check the file with the older program first and remove those fields. |
| A configuration change broke a site | In the panel use History. With the CLI: `ployrix-gateway config history`, then `ployrix-gateway config rollback <version> --yes`. In the terminal UI: screen History, key `R`, or `Z` to undo the last change. |
| The panel's data is damaged | Restore a backup. See [Backup and restore](/manage/backup/). |
| The installation is broken | `sudo ployrix-gateway-installer repair` (in headless mode the installer from the release folder) |

A configuration that fails to load never replaces a working one: the gateway logs `reload skipped; previous configuration stays live` and keeps serving.
