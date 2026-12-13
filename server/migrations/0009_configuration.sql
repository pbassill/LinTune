-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Phase 4, part 1: operating system configuration from the settings catalogue.

-- A profile is a named set of settings from the catalogue. Every change makes
-- a new revision; the profile points at the revision in force.
CREATE TABLE config_profiles (
  id          CHAR(36)      NOT NULL PRIMARY KEY,
  tenant_id   CHAR(36)      NOT NULL,
  name        VARCHAR(80)   NOT NULL,
  description VARCHAR(500)  NOT NULL DEFAULT '',
  revision    INT           NOT NULL DEFAULT 1,
  created_by  CHAR(36)      NULL,
  created_at  DATETIME(6)   NOT NULL,
  updated_at  DATETIME(6)   NOT NULL,
  UNIQUE KEY uq_config_profile (tenant_id, name),
  CONSTRAINT fk_cp_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id)
) ENGINE=InnoDB;

-- Revisions are never changed or deleted. Reverting makes a new revision
-- with an earlier one's settings.
CREATE TABLE config_revisions (
  profile_id    CHAR(36)     NOT NULL,
  revision      INT          NOT NULL,
  settings      JSON         NOT NULL,
  note          VARCHAR(500) NOT NULL DEFAULT '',
  author_id     CHAR(36)     NULL,
  author        VARCHAR(64)  NOT NULL,
  reverted_from INT          NULL,
  created_at    DATETIME(6)  NOT NULL,
  PRIMARY KEY (profile_id, revision),
  CONSTRAINT fk_cr_profile FOREIGN KEY (profile_id) REFERENCES config_profiles(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE config_assignments (
  id          CHAR(36)    NOT NULL PRIMARY KEY,
  tenant_id   CHAR(36)    NOT NULL,
  profile_id  CHAR(36)    NOT NULL,
  target_type ENUM('tenant','group','system') NOT NULL,
  target_id   CHAR(36)    NULL,
  mode        ENUM('enforce','audit') NOT NULL DEFAULT 'audit',
  exclusions  JSON        NOT NULL,
  created_by  CHAR(36)    NULL,
  created_at  DATETIME(6) NOT NULL,
  UNIQUE KEY uq_config_assignment (profile_id, target_type, target_id),
  CONSTRAINT fk_ca_profile FOREIGN KEY (profile_id) REFERENCES config_profiles(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- Each setting's state on each system, as the agent last reported it.
CREATE TABLE system_settings (
  system_id  CHAR(36)     NOT NULL,
  setting_id VARCHAR(80)  NOT NULL,
  mode       ENUM('enforce','audit') NOT NULL,
  profile    VARCHAR(80)  NOT NULL,
  desired    TEXT         NOT NULL,
  current    TEXT         NULL,
  state      ENUM('compliant','changed','different','failed','not_applicable','provisional','reverted','pending_restart','unknown') NOT NULL,
  detail     VARCHAR(500) NULL,
  updated_at DATETIME(6)  NOT NULL,
  PRIMARY KEY (system_id, setting_id),
  KEY ix_ss_state (state),
  CONSTRAINT fk_ss_system FOREIGN KEY (system_id) REFERENCES systems(id)
) ENGINE=InnoDB;

-- What the agent noticed: changes made by hand, corrections, provisional
-- changes confirmed or reversed, failures.
CREATE TABLE config_events (
  system_id   CHAR(36)     NOT NULL,
  seq         BIGINT       NOT NULL,
  at          DATETIME(6)  NOT NULL,
  kind        ENUM('drift','corrected','reverted','confirmed','failed') NOT NULL,
  settings    JSON         NOT NULL,
  detail      VARCHAR(500) NOT NULL DEFAULT '',
  received_at DATETIME(6)  NOT NULL,
  PRIMARY KEY (system_id, seq, at),
  KEY ix_ce_at (at),
  CONSTRAINT fk_ce_system FOREIGN KEY (system_id) REFERENCES systems(id)
) ENGINE=InnoDB;

ALTER TABLE systems
  ADD COLUMN settings_reported_at DATETIME(6) NULL;
