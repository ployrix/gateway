-- Further gateway nodes the panel feeds with each applied version (ADR
-- G0010). `token_file` is a path on the panel's host; the token itself is
-- never stored here.
CREATE TABLE gateway_nodes (
    name TEXT PRIMARY KEY NOT NULL,
    address TEXT NOT NULL,
    token_file TEXT NOT NULL,
    added_at INTEGER NOT NULL
);
