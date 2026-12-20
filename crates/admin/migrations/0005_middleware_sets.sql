-- Named groups of route middlewares kept by the panel and copied onto
-- routes (`middleware_sets`). `middlewares` is a JSON object holding only
-- the fields of the set, as the gateway writes them.
CREATE TABLE middleware_sets (
    name TEXT PRIMARY KEY NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    middlewares TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
