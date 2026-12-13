-- SPDX-License-Identifier: AGPL-3.0-or-later
-- The mailing list of www.lintune.com. Run once, as an administrator:
--   sudo mysql < sql/schema.sql

CREATE DATABASE IF NOT EXISTS lintune_site CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
USE lintune_site;

-- One row per address. A pending row holds only the hash of the link sent
-- to confirm it, and is deleted after seven days if not confirmed. Leaving
-- the list deletes the row.
CREATE TABLE IF NOT EXISTS subscribers (
  id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  email           VARCHAR(254)    NOT NULL,
  interest        ENUM('self','cloud','both') NOT NULL,
  state           ENUM('pending','confirmed') NOT NULL,
  confirm_hash    CHAR(64)        NULL,
  token_at        DATETIME        NOT NULL,
  consent_version VARCHAR(20)     NOT NULL,
  created_at      DATETIME        NOT NULL,
  confirmed_at    DATETIME        NULL,
  UNIQUE KEY uq_email (email),
  UNIQUE KEY uq_confirm (confirm_hash),
  KEY ix_state (state, token_at)
) ENGINE=InnoDB;

-- Requests counted for rate limits, by a keyed hash of the network address
-- or the email address. Deleted after a day.
CREATE TABLE IF NOT EXISTS rate_events (
  id     BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  bucket CHAR(64)        NOT NULL,
  at     DATETIME        NOT NULL,
  KEY ix_bucket (bucket, at),
  KEY ix_at (at)
) ENGINE=InnoDB;
