---
title: Backup and restore
description: Back up the admin panel's data, keep the key safe, and restore on the same or a new server.
---

The panel's database holds accounts, sessions, API tokens, the configuration history and the audit log. The gateway itself keeps only the last applied configuration, so the panel's history is what you back up. This page shows how to make a backup, check it, and restore it. It applies to panel mode. In headless mode, your backup is your `gateway.json`.

## What a backup is

A backup is a consistent copy of the database, sealed with the key file `admin.key` from the data directory (AES-256-GCM). Backups are files named `admin-<time>-<random>.pgwb` in `/var/lib/ployrix-gateway-admin/backups/`, mode `0600`.

**The key is not in the backup.** Without `admin.key` no backup can be opened. Copy it once to a safe place away from the server, such as a password manager:

```bash
sudo cat /var/lib/ployrix-gateway-admin/admin.key
```

## Automatic backups

The panel makes a backup every 24 hours and keeps the newest 14. Change this in the panel under Settings, Backups. Copy the files off the server: a backup on the same disk does not help when the disk fails. They are safe to store anywhere because they are sealed.

## Make and check a backup by hand

```bash
sudo ployrix-gateway-admin backup create --data-dir /var/lib/ployrix-gateway-admin
sudo ployrix-gateway-admin backup list   --data-dir /var/lib/ployrix-gateway-admin
sudo ployrix-gateway-admin backup verify <file> --data-dir /var/lib/ployrix-gateway-admin
```

`verify` decrypts the file into a private folder, runs SQLite's integrity check and prints what the backup holds. Run it on a backup before you rely on it. Creating and downloading backups in the panel needs the owner role.

## Restore on the same server

Only on the server, never over HTTP. Stop the panel first:

1. Stop the panel: `sudo systemctl stop ployrix-gateway-admin`
2. Restore: `sudo ployrix-gateway-admin backup restore <file> --data-dir /var/lib/ployrix-gateway-admin`
3. Start the panel: `sudo systemctl start ployrix-gateway-admin`

What happens:

- The file is verified first. A damaged file changes nothing.
- The current database is kept as `admin.db.before-restore-<time>`, so you can undo the restore. If there is a file with the same name and `-wal` at its end, it belongs to it: put both back together.
- Every session in the restored database is ended. Everybody signs in again.
- The gateway keeps serving its last configuration. To go back to an earlier one, sign in and roll back (see [Update and roll back](/manage/updates/)).

## Restore on a new server

1. Install on the new server in panel mode ([Install on a server](/guides/install-server/)).
2. Stop the panel. Put your saved `admin.key` into `/var/lib/ployrix-gateway-admin/` (owner `ployrix-gw-admin`, mode `0600`). Copy the backup file into the `backups` folder there. Restore it as above.
3. Start the panel, sign in with your old account and second factor, and roll back to the version you want.

ACME certificates are issued again by the new gateway (the domain's DNS must point at it first). Copy your own certificate files separately: they are not part of the panel's backup.

## If it does not work

| Message or symptom | What to do |
|---|---|
| `verify` fails | The file is damaged or the key is not the one that sealed it. Try an older backup, and check you have the right `admin.key`. |
| After restore nobody can sign in | The restored database has the accounts of the time of the backup. Use `ployrix-gateway-admin user reset-password <email>` on the server. |

Full guide: [BACKUP.md](https://github.com/ployrix/gateway/blob/main/docs/admin/BACKUP.md).
