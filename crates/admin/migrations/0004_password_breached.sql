-- Set when a sign-in finds the account's password in the breached-password
-- corpus; the panel asks for a new one. Cleared when the password changes.
ALTER TABLE users ADD COLUMN password_breached INTEGER NOT NULL DEFAULT 0;
