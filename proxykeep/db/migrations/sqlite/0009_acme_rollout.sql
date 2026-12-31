-- SPDX-License-Identifier: GPL-3.0-or-later
-- ProxyKeep schema 9 (SQLite): the roll-out of an ordered certificate without a person
-- (stage 4d). One row per order at most, so an order is never rolled out twice. `status`:
-- running, done, failed (given up), stopped. The proxy hosts go from the NPM certificate
-- `cert_from` to `cert_to` (NULL until it is in NPM); `run_id` and `push_id` are the last
-- switch run and the last push to SSH targets. `tries` counts the tries in a row that did not
-- finish, `next_at` is when the background job goes on (NULL when it ended), `error` is a
-- translation key, `params` its JSON. Times are UTC. Nothing is ever deleted.

CREATE TABLE IF NOT EXISTS acme_rollout (
    order_id        INTEGER NOT NULL PRIMARY KEY,
    status          VARCHAR(12) NOT NULL,
    cert_from       INTEGER NOT NULL,
    cert_to         INTEGER NULL,
    run_id          INTEGER NULL,
    push_id         INTEGER NULL,
    tries           INTEGER NOT NULL,
    next_at         DATETIME NULL,
    error           VARCHAR(64) NULL,
    params          TEXT NULL,
    started_at      DATETIME NOT NULL,
    updated_at      DATETIME NOT NULL,
    finished_at     DATETIME NULL
);
