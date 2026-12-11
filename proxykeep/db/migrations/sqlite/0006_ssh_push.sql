-- SPDX-License-Identifier: GPL-3.0-or-later
-- ProxyKeep schema 6 (SQLite): the log of pushes to SSH targets (stage 3b).
-- `ssh_push` is one push of a certificate to some targets: after an upload (`cert_action_id`)
-- or from the form "push to SSH targets" (NULL). It names the certificate (name, SHA-256 of
-- the leaf, expiry), never the key. `ssh_push_target` holds one row per target with its
-- result: colour, kind, the receiver's line (cleaned, at most 200 characters) and exit code.
-- A push left `running` by a process that ended is closed once it is older than any push
-- of its size can take: targets not started become `not_delivered`, one in flight `interrupted`.
-- Times are UTC. Nothing is ever deleted.

CREATE TABLE IF NOT EXISTS ssh_push (
    id              INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    cert_action_id  INTEGER NULL,
    name            VARCHAR(255) NOT NULL,
    sha256          VARCHAR(64) NOT NULL,
    not_after       DATETIME NOT NULL,
    actor           VARCHAR(64) NOT NULL,
    started_at      DATETIME NOT NULL,
    finished_at     DATETIME NULL,
    status          VARCHAR(10) NOT NULL
);

CREATE TABLE IF NOT EXISTS ssh_push_target (
    id              INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    push_id         INTEGER NOT NULL REFERENCES ssh_push(id),
    target_id       INTEGER NOT NULL,
    target_name     VARCHAR(64) NOT NULL,
    address         VARCHAR(300) NOT NULL,
    status          VARCHAR(10) NOT NULL,
    color           VARCHAR(10) NULL,
    kind            VARCHAR(20) NULL,
    line            VARCHAR(255) NULL,
    exit_status     INTEGER NULL,
    started_at      DATETIME NULL,
    finished_at     DATETIME NULL
);
