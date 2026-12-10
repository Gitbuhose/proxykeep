-- SPDX-License-Identifier: GPL-3.0-or-later
-- ProxyKeep schema 5 (MySQL 8.0+): SSH targets for chain and key (stage 3b).
-- One row per target: address, port, user and the pinned host key (`type base64`, a public
-- key, no secret). `push_default` ticks the target in the upload form. `last_*` hold the
-- last confirmed answer of the target (`ok`/`unchanged`): expiry (UTC) and SHA-256 of the
-- certificate it serves, and when. A removed target keeps its row with `removed_at` (the
-- running user needs no DELETE); names are unique among targets not removed, checked by
-- the code, so a removed name can be used again.

CREATE TABLE IF NOT EXISTS ssh_target (
    id              INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    name            VARCHAR(64) NOT NULL,
    host            VARCHAR(255) NOT NULL,
    port            INT NOT NULL,
    username        VARCHAR(32) NOT NULL,
    host_key        TEXT NOT NULL,
    push_default    BOOLEAN NOT NULL,
    last_not_after  DATETIME NULL,
    last_sha256     VARCHAR(64) NULL,
    last_at         DATETIME NULL,
    created_at      DATETIME NOT NULL,
    updated_at      DATETIME NOT NULL,
    removed_at      DATETIME NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
