-- SPDX-License-Identifier: GPL-3.0-or-later
-- ProxyKeep schema 4 (MySQL 8.0+): the log of host and rewrite changes (stage 3).
-- A row is written as `running` before the first call to NPM or the DNS server; one left in
-- `running` means the process ended half-way (NPM may hold a host `npm_host_id`). `before`
-- and `after` hold the changed entry as JSON (names, forward, rewrite), never secrets.
-- Rewrites created together with a host point at its row (`parent_id`). Times are UTC.
-- Nothing is ever deleted.

CREATE TABLE IF NOT EXISTS change_action (
    id              INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    kind            VARCHAR(20) NOT NULL,
    parent_id       INT NULL,
    subject         VARCHAR(255) NOT NULL,
    npm_host_id     INT NULL,
    before_state    TEXT NULL,
    after_state     TEXT NULL,
    actor           VARCHAR(64) NOT NULL,
    started_at      DATETIME NOT NULL,
    finished_at     DATETIME NULL,
    status          VARCHAR(10) NOT NULL,
    message         VARCHAR(64) NULL,
    params          TEXT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
