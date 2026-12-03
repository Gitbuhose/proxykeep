-- SPDX-License-Identifier: GPL-3.0-or-later
-- ProxyKeep schema 1 (SQLite): version table, sign-in account, settings.
-- Migrations only add: CREATE TABLE IF NOT EXISTS, ALTER TABLE ... ADD.

CREATE TABLE IF NOT EXISTS schema_version (
    version     INTEGER NOT NULL PRIMARY KEY,
    applied_at  DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS account (
    id             INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    name           VARCHAR(64) NOT NULL UNIQUE,
    password_hash  VARCHAR(255) NOT NULL,
    generation     INTEGER NOT NULL DEFAULT 1,
    created_at     DATETIME NOT NULL,
    updated_at     DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS setting (
    name        VARCHAR(64) NOT NULL PRIMARY KEY,
    value       TEXT NOT NULL,
    updated_at  DATETIME NOT NULL
);
