-- SPDX-License-Identifier: GPL-3.0-or-later
-- ProxyKeep schema 2 (SQLite): certificate switch runs, one row per host, and the lock
-- that keeps two switches (also from two containers) from running at the same time.
-- Times are UTC. Nothing is ever deleted; the running user needs no DELETE.

CREATE TABLE IF NOT EXISTS run (
    id              INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    kind            VARCHAR(10) NOT NULL,
    cert_from       INTEGER NOT NULL,
    cert_to         INTEGER NOT NULL,
    cert_from_name  VARCHAR(255) NOT NULL,
    cert_to_name    VARCHAR(255) NOT NULL,
    undo_of         INTEGER NULL REFERENCES run (id),
    actor           VARCHAR(64) NOT NULL,
    started_at      DATETIME NOT NULL,
    finished_at     DATETIME NULL,
    status          VARCHAR(10) NOT NULL,
    hosts_planned   INTEGER NOT NULL,
    hosts_done      INTEGER NOT NULL DEFAULT 0,
    message         VARCHAR(64) NULL,
    params          TEXT NULL
);

CREATE TABLE IF NOT EXISTS run_host (
    id              INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    run_id          INTEGER NOT NULL REFERENCES run (id),
    npm_host_id     INTEGER NOT NULL,
    domains         TEXT NOT NULL,
    cert_from       INTEGER NOT NULL,
    cert_to         INTEGER NOT NULL,
    status          VARCHAR(10) NOT NULL,
    nginx_online    BOOLEAN NULL,
    duration_ms     INTEGER NULL,
    message         VARCHAR(64) NULL,
    params          TEXT NULL,
    at              DATETIME NOT NULL,
    UNIQUE (run_id, npm_host_id)
);

CREATE TABLE IF NOT EXISTS run_lock (
    name            VARCHAR(32) NOT NULL PRIMARY KEY,
    holder          VARCHAR(64) NULL,
    run_id          INTEGER NULL,
    heartbeat_at    DATETIME NULL
);
