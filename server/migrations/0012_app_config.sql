-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Phase 5, part 1: application configuration.

-- A profile sets the configuration of one application, named by its
-- definition in the catalogue. Every change makes a new revision.
CREATE TABLE appcfg_profiles (
  id          CHAR(36)      NOT NULL PRIMARY KEY,
  tenant_id   CHAR(36)      NOT NULL,
  app         VARCHAR(41)   NOT NULL,
  name        VARCHAR(80)   NOT NULL,
  description VARCHAR(500)  NOT NULL DEFAULT '',
  revision    INT           NOT NULL DEFAULT 1,
  created_by  CHAR(36)      NULL,
  created_at  DATETIME(6)   NOT NULL,
  updated_at  DATETIME(6)   NOT NULL,
  UNIQUE KEY uq_app_profile (tenant_id, name),
  CONSTRAINT fk_ap_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id)
) ENGINE=InnoDB;

CREATE TABLE appcfg_revisions (
  profile_id    CHAR(36)     NOT NULL,
  revision      INT          NOT NULL,
  items         JSON         NOT NULL,
  note          VARCHAR(500) NOT NULL DEFAULT '',
  author_id     CHAR(36)     NULL,
  author        VARCHAR(64)  NOT NULL,
  reverted_from INT          NULL,
  created_at    DATETIME(6)  NOT NULL,
  PRIMARY KEY (profile_id, revision),
  CONSTRAINT fk_apr_profile FOREIGN KEY (profile_id) REFERENCES appcfg_profiles(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE appcfg_assignments (
  id          CHAR(36)    NOT NULL PRIMARY KEY,
  tenant_id   CHAR(36)    NOT NULL,
  profile_id  CHAR(36)    NOT NULL,
  target_type ENUM('tenant','group','system') NOT NULL,
  target_id   CHAR(36)    NULL,
  mode        ENUM('enforce','audit') NOT NULL DEFAULT 'audit',
  exclusions  JSON        NOT NULL,
  created_by  CHAR(36)    NULL,
  created_at  DATETIME(6) NOT NULL,
  UNIQUE KEY uq_app_assignment (profile_id, target_type, target_id),
  CONSTRAINT fk_aa_profile FOREIGN KEY (profile_id) REFERENCES appcfg_profiles(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- Variables, at tenant, group or system level. A secret is held only sealed
-- to the signing service's secrets key: nothing here can read it.
CREATE TABLE appcfg_variables (
  id          CHAR(36)      NOT NULL PRIMARY KEY,
  tenant_id   CHAR(36)      NOT NULL,
  scope_type  ENUM('tenant','group','system') NOT NULL,
  scope_id    CHAR(36)      NOT NULL DEFAULT '',
  name        VARCHAR(40)   NOT NULL,
  kind        ENUM('value','secret') NOT NULL,
  value       JSON          NULL,
  sealed      TEXT          NULL,
  version     INT           NOT NULL DEFAULT 1,
  description VARCHAR(200)  NOT NULL DEFAULT '',
  updated_by  VARCHAR(64)   NOT NULL,
  updated_at  DATETIME(6)   NOT NULL,
  UNIQUE KEY uq_app_variable (tenant_id, scope_type, scope_id, name),
  CONSTRAINT fk_av_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id)
) ENGINE=InnoDB;

-- Each secret sealed again to one system's key, kept so that it is sealed
-- once for each version of the secret and each key of the system.
CREATE TABLE appcfg_secret_copies (
  variable_id CHAR(36)    NOT NULL,
  system_id   CHAR(36)    NOT NULL,
  version     INT         NOT NULL,
  system_key  VARCHAR(44) NOT NULL,
  sealed      TEXT        NOT NULL,
  created_at  DATETIME(6) NOT NULL,
  PRIMARY KEY (variable_id, system_id),
  CONSTRAINT fk_asc_variable FOREIGN KEY (variable_id) REFERENCES appcfg_variables(id) ON DELETE CASCADE,
  CONSTRAINT fk_asc_system FOREIGN KEY (system_id) REFERENCES systems(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- Each application's state on each system, as the agent last reported it.
CREATE TABLE system_appcfg (
  system_id  CHAR(36)     NOT NULL,
  app        VARCHAR(41)  NOT NULL,
  installed  TINYINT(1)   NOT NULL,
  state      ENUM('compliant','changed','different','failed','not_installed') NOT NULL,
  detail     VARCHAR(500) NOT NULL DEFAULT '',
  items      JSON         NOT NULL,
  updated_at DATETIME(6)  NOT NULL,
  PRIMARY KEY (system_id, app),
  KEY ix_sac_state (state),
  CONSTRAINT fk_sac_system FOREIGN KEY (system_id) REFERENCES systems(id)
) ENGINE=InnoDB;

CREATE TABLE appcfg_events (
  system_id   CHAR(36)     NOT NULL,
  seq         BIGINT       NOT NULL,
  at          DATETIME(6)  NOT NULL,
  kind        ENUM('drift','corrected','failed') NOT NULL,
  items       JSON         NOT NULL,
  detail      VARCHAR(500) NOT NULL DEFAULT '',
  received_at DATETIME(6)  NOT NULL,
  PRIMARY KEY (system_id, seq, at),
  KEY ix_ace_at (at),
  CONSTRAINT fk_ace_system FOREIGN KEY (system_id) REFERENCES systems(id)
) ENGINE=InnoDB;

-- The public half of the key each system's secrets are sealed to, as its
-- agent reports it.
ALTER TABLE systems
  ADD COLUMN secrets_key VARCHAR(44) NULL,
  ADD COLUMN apps_reported_at DATETIME(6) NULL;
