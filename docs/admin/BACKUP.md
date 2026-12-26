# Backups and disaster recovery

The admin panel's database holds accounts, sessions, API tokens, the
configuration history (every version the gateway ran), settings and the
audit log. The gateway itself keeps only the last applied configuration
(`/var/lib/ployrix-gateway`), so the panel's history is what you restore.

## What a backup is

- A consistent copy of the database (`VACUUM INTO`, safe while the panel runs).
- Sealed with the data directory's key, `admin.key`: AES-256-GCM in 64 KiB
  chunks with a key derived per file (`ployrix-security::file_box`).
  Reordered, cut or changed files fail to open.
- Secrets inside (TOTP keys, the SMTP password) are sealed a second time;
  passwords, recovery codes, session and API tokens are stored only as hashes.
- Files: `/var/lib/ployrix-gateway-admin/backups/admin-<unix time>-<random>.pgwb`, mode 0600.

**The key is not in the backup.** Without `admin.key` no backup can be
opened. Copy it once to a safe place apart from the server (a password
manager's file attachment, offline storage):

```bash
sudo cat /var/lib/ployrix-gateway-admin/admin.key
```

## Automatic backups and retention

The panel makes a backup every 24 hours and keeps the newest 14 (Settings →
Backups; 0 hours turns them off, 1–365 kept). Each run, success or failure,
is in the audit log (`backup.created`, `backup.failed`). Copy backups off
the server with your usual tooling (they are safe to store anywhere: sealed).

## By hand

Panel: Settings → Backups → Create, Verify, Download (Owner role; download
and delete ask for the password again).

On the server:

```bash
sudo ployrix-gateway-admin backup create --data-dir /var/lib/ployrix-gateway-admin
sudo ployrix-gateway-admin backup list --data-dir /var/lib/ployrix-gateway-admin
sudo ployrix-gateway-admin backup verify <file> --data-dir /var/lib/ployrix-gateway-admin
```

`verify` decrypts into a file in a folder of its own inside the data
directory (`.verify-<random>`, mode 0700, removed when the check ends,
whatever its outcome; one left behind by a killed process is removed by a
later check), never into the shared temporary directory. It runs SQLite's
integrity check, checks the schema is one this binary knows and that an
active owner exists, and prints what the backup holds. The panel's
**Verify** does the same, one backup at a time.

`verify` and `restore` read a backup of the data directory's `backups`
folder through the folder itself and do not follow a link there (neither a
`backups` entry that is a link nor a backup name that is one); a file you
name elsewhere is read as you named it, but not through a link in its last
part. The data directory itself must be a real directory: a link in its
place is refused (give the real path to `--data-dir`).

Backups made on request in the panel are limited to twelve per account and
hour; the automatic ones are not counted.

## Restore

Only on the server, never over HTTP:

```bash
sudo systemctl stop ployrix-gateway-admin
sudo ployrix-gateway-admin backup restore <file> --data-dir /var/lib/ployrix-gateway-admin
sudo systemctl start ployrix-gateway-admin
```

- Refused while the panel runs (it holds a lock on the data directory).
- The file is verified first; a damaged or foreign file changes nothing.
- The current database is kept as `admin.db.before-restore-<time>`, and its
  log, if it has one, as `admin.db.before-restore-<time>-wal`: to undo the
  restore, put both back together.
- Every session in the restored database is ended; API tokens stay as they
  were at backup time.
- An older backup is migrated forward when the panel opens it; a backup
  from a newer version is refused.
- Gateway traffic is not touched: the gateway keeps serving its last
  configuration. To go back to a configuration from the restored history,
  sign in and roll back to that version (History).

## Lost server

1. Install on the new server (`ployrix-gateway-installer`), headless or
   with the panel.
2. Stop the panel, put your saved `admin.key` into
   `/var/lib/ployrix-gateway-admin/` (owner `ployrix-gw-admin`, mode 0600),
   then restore the backup as above.
3. Start the panel, sign in with your old account and second factor, and
   roll back to the configuration version you want.

Certificates: ACME certificates are issued again by the new gateway;
your own certificate files must be copied separately.

## Tests

`crates/admin/tests/api.rs::backups_are_sealed_verified_and_restored_only_locally`:
nothing readable in the file, mode 0600, names from requests cannot leave
the backups directory, a changed byte or another key fails, a restore is
refused while the panel holds the lock and for a damaged file, the previous
database is kept, sessions are ended, the restore is audited.
