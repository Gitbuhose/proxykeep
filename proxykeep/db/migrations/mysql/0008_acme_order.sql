-- SPDX-License-Identifier: GPL-3.0-or-later
-- ProxyKeep schema 8 (MySQL 8.0+): orders at the ACME CA (stage 4c).
-- One row per order at the ACME CA. `open_slot` is 1 while the CA's part runs and NULL
-- afterwards: its unique index allows one running order at a time. `status`: new, dns,
-- checking, ready, issuing (running); fetched, uploading, uploaded (with a certificate);
-- failed, stopped, discarded. `next_at` is when the background job looks at the row again,
-- NULL when nothing is left to do. `records` are the TXT records that were (or were about
-- to be) added, as JSON, NULL once they are gone for good; `removals` counts how often they
-- were deleted. `certificate` is the chain as PEM; the private key is never here but under
-- /data/acme, encrypted, until `key_until`; `key_gone` says that it is deleted, `store` names
-- the folder it lies in (only a container with that folder goes on with the order). `error`
-- is a translation key, `params` its JSON with the CA's own words, cleaned and cut. `version`
-- counts the changes, so that two of them never overwrite each other. Times are UTC. Nothing
-- is ever deleted.

CREATE TABLE IF NOT EXISTS acme_order (
    id              INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    open_slot       INT NULL UNIQUE,
    names           TEXT NOT NULL,
    directory       TEXT NOT NULL,
    actor           VARCHAR(64) NOT NULL,
    automatic       TINYINT(1) NOT NULL,
    status          VARCHAR(12) NOT NULL,
    order_url       TEXT NULL,
    records         TEXT NULL,
    records_at      DATETIME NULL,
    answered_at     DATETIME NULL,
    handed_in_at    DATETIME NULL,
    removals        INT NOT NULL,
    tries           INT NOT NULL,
    next_at         DATETIME NULL,
    error           VARCHAR(64) NULL,
    params          TEXT NULL,
    certificate     TEXT NULL,
    sha256          VARCHAR(95) NULL,
    not_after       DATETIME NULL,
    npm_cert_id     INT NULL,
    cert_action_id  INT NULL,
    key_until       DATETIME NULL,
    started_at      DATETIME NOT NULL,
    updated_at      DATETIME NOT NULL,
    finished_at     DATETIME NULL,
    key_gone        TINYINT(1) NOT NULL,
    store           VARCHAR(32) NOT NULL,
    version         INT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
