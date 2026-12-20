-- Passkeys (WebAuthn credentials), a second factor next to TOTP. The
-- credential holds only a public key and a signature counter.
CREATE TABLE passkeys (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    -- base64url of the credential id; unique across accounts.
    cred_id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    -- webauthn-rs' Passkey (public key, counter, flags) as JSON.
    credential TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER
);
CREATE INDEX passkeys_user ON passkeys(user_id);
-- The WebAuthn user handle: random, never the email or the row id.
ALTER TABLE users ADD COLUMN webauthn_handle TEXT;
