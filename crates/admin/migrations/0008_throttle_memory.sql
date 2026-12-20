-- Failed attempts are remembered from the last one, not from the first of a
-- fixed window: a key that keeps failing keeps its count (and its longest
-- wait) until it has been quiet for a while or a success clears it.
ALTER TABLE login_throttle RENAME COLUMN first_at TO last_at;

-- When the pending authenticator secret was made: it can be confirmed for
-- a few minutes only, so an abandoned one cannot be guessed later.
ALTER TABLE users ADD COLUMN totp_pending_at INTEGER;
