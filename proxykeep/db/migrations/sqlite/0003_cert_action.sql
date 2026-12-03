-- SPDX-License-Identifier: GPL-3.0-or-later
-- ProxyKeep schema 3 (SQLite): the log of certificate uploads and deletions (stage 2b).
-- A row is written as `running` before the first call to NPM; one left in `running` means
-- the process ended half-way (NPM may hold an entry `npm_cert_id`). Never stored: keys and
-- certificates themselves. Times are UTC. Nothing is ever deleted.

CREATE TABLE IF NOT EXISTS cert_action (
    id              INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    kind            VARCHAR(10) NOT NULL,
    npm_cert_id     INTEGER NULL,
    name            VARCHAR(255) NOT NULL,
    sha256          VARCHAR(95) NULL,
    not_after       DATETIME NULL,
    actor           VARCHAR(64) NOT NULL,
    started_at      DATETIME NOT NULL,
    finished_at     DATETIME NULL,
    status          VARCHAR(10) NOT NULL,
    message         VARCHAR(64) NULL,
    params          TEXT NULL
);
