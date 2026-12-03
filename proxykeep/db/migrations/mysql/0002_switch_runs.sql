-- SPDX-License-Identifier: GPL-3.0-or-later
-- ProxyKeep schema 2 (MySQL 8.0+): certificate switch runs, one row per host, and the lock
-- that keeps two switches (also from two containers) from running at the same time.
-- Times are UTC. Nothing is ever deleted; the running user needs no DELETE.

CREATE TABLE IF NOT EXISTS run (
    id              INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    kind            VARCHAR(10) NOT NULL,
    cert_from       INT NOT NULL,
    cert_to         INT NOT NULL,
    cert_from_name  VARCHAR(255) NOT NULL,
    cert_to_name    VARCHAR(255) NOT NULL,
    undo_of         INT NULL,
    actor           VARCHAR(64) NOT NULL,
    started_at      DATETIME NOT NULL,
    finished_at     DATETIME NULL,
    status          VARCHAR(10) NOT NULL,
    hosts_planned   INT NOT NULL,
    hosts_done      INT NOT NULL DEFAULT 0,
    message         VARCHAR(64) NULL,
    params          TEXT NULL,
    CONSTRAINT fk_run_undo_of FOREIGN KEY (undo_of) REFERENCES run (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS run_host (
    id              INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    run_id          INT NOT NULL,
    npm_host_id     INT NOT NULL,
    domains         TEXT NOT NULL,
    cert_from       INT NOT NULL,
    cert_to         INT NOT NULL,
    status          VARCHAR(10) NOT NULL,
    nginx_online    BOOLEAN NULL,
    duration_ms     INT NULL,
    message         VARCHAR(64) NULL,
    params          TEXT NULL,
    at              DATETIME NOT NULL,
    UNIQUE KEY uq_run_host (run_id, npm_host_id),
    CONSTRAINT fk_run_host_run FOREIGN KEY (run_id) REFERENCES run (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS run_lock (
    name            VARCHAR(32) NOT NULL PRIMARY KEY,
    holder          VARCHAR(64) NULL,
    run_id          INT NULL,
    heartbeat_at    DATETIME NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
