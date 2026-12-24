-- What the panel found wrong with the installation, one row per time it
-- happened (see `alerts.rs`). `mailed` and `hooked` say what was last told
-- on each channel: 0 nothing, 1 a warning, 2 a critical alert, 3 its end.
CREATE TABLE alerts (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    key        TEXT NOT NULL,
    kind       TEXT NOT NULL,
    critical   INTEGER NOT NULL,
    title      TEXT NOT NULL,
    detail     TEXT NOT NULL,
    opened_at  INTEGER NOT NULL,
    ended_at   INTEGER,
    mailed     INTEGER NOT NULL DEFAULT 0,
    mailed_at  INTEGER,
    hooked     INTEGER NOT NULL DEFAULT 0,
    hooked_at  INTEGER
);
CREATE UNIQUE INDEX alerts_open ON alerts (key) WHERE ended_at IS NULL;
CREATE INDEX alerts_opened ON alerts (opened_at);
