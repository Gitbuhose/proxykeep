-- SPDX-License-Identifier: GPL-3.0-or-later
-- ProxyKeep schema 1 (MySQL 8.0+): version table, sign-in account, settings.
-- Migrations only add: CREATE TABLE IF NOT EXISTS, ALTER TABLE ... ADD.

CREATE TABLE IF NOT EXISTS schema_version (
    version     INT NOT NULL PRIMARY KEY,
    applied_at  DATETIME NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS account (
    id             INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    name           VARCHAR(64) NOT NULL,
    password_hash  VARCHAR(255) NOT NULL,
    generation     INT NOT NULL DEFAULT 1,
    created_at     DATETIME NOT NULL,
    updated_at     DATETIME NOT NULL,
    UNIQUE KEY uq_account_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS setting (
    name        VARCHAR(64) NOT NULL PRIMARY KEY,
    value       TEXT NOT NULL,
    updated_at  DATETIME NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
