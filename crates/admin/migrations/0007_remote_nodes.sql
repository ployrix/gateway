-- Remote gateway nodes over mutual TLS (ADR-G0011).
-- `kind`: 'local' (loopback or Unix socket, token file on this host) or
-- 'remote' (mTLS; the node's admin token sealed here, no file path).
-- `cert_serial` / `prev_serial`: the node certificates the panel accepts
-- (the previous one only while a renewal is being installed).
ALTER TABLE gateway_nodes ADD COLUMN kind TEXT NOT NULL DEFAULT 'local';
ALTER TABLE gateway_nodes ADD COLUMN token_sealed TEXT;
ALTER TABLE gateway_nodes ADD COLUMN renew_sealed TEXT;
ALTER TABLE gateway_nodes ADD COLUMN cert_serial TEXT;
ALTER TABLE gateway_nodes ADD COLUMN prev_serial TEXT;
ALTER TABLE gateway_nodes ADD COLUMN cert_not_after INTEGER;

-- The node CA and the panel's client identity (keys sealed).
CREATE TABLE node_pki (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    ca_cert TEXT NOT NULL,
    ca_key_sealed TEXT NOT NULL,
    client_cert TEXT,
    client_key_sealed TEXT,
    client_not_after INTEGER,
    created_at INTEGER NOT NULL
);

-- Single-use enrollment invites (the secret sealed; withdrawn after use,
-- expiry or too many wrong proofs).
CREATE TABLE node_invites (
    name TEXT PRIMARY KEY NOT NULL,
    address TEXT NOT NULL,
    secret_sealed TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

-- Certificates withdrawn from nodes (audit and Doctor; the panel's check
-- pins the current serials, so this list is a record, not the control).
CREATE TABLE node_revoked (
    serial TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    revoked_at INTEGER NOT NULL
);
