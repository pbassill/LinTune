-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Version 0.18.0: requests for help from the desktop companion, and security
-- keys enrolled from it for workstation sign-in, which wait for the person to
-- confirm them in the portal.

CREATE TABLE help_requests (
  id              CHAR(36)      NOT NULL PRIMARY KEY,
  tenant_id       CHAR(36)      NOT NULL,
  system_id       CHAR(36)      NOT NULL,
  user_id         CHAR(36)      NOT NULL,
  agent_ref       CHAR(24)      NOT NULL,
  topic           ENUM('working','software','access','device','other') NOT NULL,
  message         TEXT          NOT NULL,
  status          ENUM('open','answered','closed') NOT NULL DEFAULT 'open',
  reply           TEXT          NULL,
  replied_by      CHAR(36)      NULL,
  replied_by_name VARCHAR(120)  NULL,
  replied_at      DATETIME(6)   NULL,
  closed_at       DATETIME(6)   NULL,
  created_at      DATETIME(6)   NOT NULL,
  updated_at      DATETIME(6)   NOT NULL,
  UNIQUE KEY uq_help_ref (system_id, agent_ref),
  KEY ix_help_tenant (tenant_id, status, created_at),
  KEY ix_help_user (user_id),
  CONSTRAINT fk_help_user FOREIGN KEY (user_id) REFERENCES users(id),
  CONSTRAINT fk_help_system FOREIGN KEY (system_id) REFERENCES systems(id)
) ENGINE=InnoDB;

CREATE TABLE u2f_enrolments (
  id              CHAR(36)      NOT NULL PRIMARY KEY,
  tenant_id       CHAR(36)      NOT NULL,
  user_id         CHAR(36)      NOT NULL,
  system_id       CHAR(36)      NOT NULL,
  -- The computer's name as it was, for the portal, which cannot read systems.
  hostname        VARCHAR(255)  NOT NULL DEFAULT '',
  agent_ref       CHAR(24)      NOT NULL,
  credential      VARCHAR(2100) NOT NULL,
  credential_hash CHAR(64)      NOT NULL,
  code            CHAR(6)       NOT NULL,
  state           ENUM('pending','confirmed','rejected','expired') NOT NULL DEFAULT 'pending',
  attempts        TINYINT       NOT NULL DEFAULT 0,
  created_at      DATETIME(6)   NOT NULL,
  expires_at      DATETIME(6)   NOT NULL,
  decided_at      DATETIME(6)   NULL,
  UNIQUE KEY uq_u2fe_ref (system_id, agent_ref),
  KEY ix_u2fe_user (user_id, state),
  CONSTRAINT fk_u2fe_user FOREIGN KEY (user_id) REFERENCES users(id),
  CONSTRAINT fk_u2fe_system FOREIGN KEY (system_id) REFERENCES systems(id)
) ENGINE=InnoDB;
