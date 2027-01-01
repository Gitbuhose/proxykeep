-- SPDX-License-Identifier: GPL-3.0-or-later
-- ProxyKeep schema 10 (MySQL 8.0+): targets with an agent that fetches its certificate (stage 3d).
-- `agent_target` is one target. `code_sha256` is the digest of the one-time code of the set-up
-- line, `token_sha256` the digest of the token the agent made; neither is stored itself.
-- `public_key` is what a parcel for this target is encrypted with; `wrapped_key` is its private
-- half, encrypted with the token, so nothing here opens a parcel. `store` names the folder under
-- /data that has the parcels and the identity the agent knows. `setup` (JSON) is what the set-up
-- writes on the target. A removed target keeps its row, without token and keys.
-- `agent_delivery` is one certificate for one target: name, SHA-256 of the leaf and expiry, never
-- the key. `new` until its parcel is on the disk, then `waiting`, in the end `done`; colour, kind,
-- line and exit code are those of the last answer. Times are UTC. Nothing is ever deleted.

CREATE TABLE IF NOT EXISTS agent_target (
    id              INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    name            VARCHAR(64) NOT NULL,
    setup           TEXT NULL,
    push_default    BOOLEAN NOT NULL,
    code_sha256     VARCHAR(64) NULL,
    code_until      DATETIME NULL,
    token_sha256    VARCHAR(64) NULL UNIQUE,
    public_key      VARCHAR(64) NULL,
    wrapped_key     VARCHAR(255) NULL,
    store           VARCHAR(32) NULL,
    paired_at       DATETIME NULL,
    address         VARCHAR(64) NULL,
    hostname        VARCHAR(64) NULL,
    version         VARCHAR(32) NULL,
    seen_at         DATETIME NULL,
    last_not_after  DATETIME NULL,
    last_sha256     VARCHAR(64) NULL,
    last_at         DATETIME NULL,
    created_at      DATETIME NOT NULL,
    updated_at      DATETIME NOT NULL,
    removed_at      DATETIME NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS agent_delivery (
    id              INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    target_id       INT NOT NULL,
    target_name     VARCHAR(64) NOT NULL,
    cert_action_id  INT NULL,
    name            VARCHAR(255) NOT NULL,
    sha256          VARCHAR(64) NOT NULL,
    not_after       DATETIME NOT NULL,
    actor           VARCHAR(64) NOT NULL,
    status          VARCHAR(10) NOT NULL,
    color           VARCHAR(10) NULL,
    kind            VARCHAR(20) NULL,
    line            VARCHAR(255) NULL,
    exit_status     INT NULL,
    tries           INT NOT NULL,
    next_at         DATETIME NULL,
    created_at      DATETIME NOT NULL,
    fetched_at      DATETIME NULL,
    answered_at     DATETIME NULL,
    finished_at     DATETIME NULL,
    CONSTRAINT fk_agent_delivery_target FOREIGN KEY (target_id) REFERENCES agent_target (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
