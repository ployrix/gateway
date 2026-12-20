-- The audit log stays append-only, except that entries older than 400 days
-- may be removed (the admin process prunes them hourly; AUDIT_KEEP_SECS).
DROP TRIGGER audit_no_delete;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit
WHEN OLD.at >= CAST(strftime('%s', 'now') AS INTEGER) - 400 * 86400
BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
