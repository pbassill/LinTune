-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Phase 3, part 1: repositories, the application catalogue, assignments with
-- intents, self-service installation, and the component policy.

ALTER TABLE system_packages ADD COLUMN component VARCHAR(16) NULL;
-- When two groups' assignments disagree, the higher priority wins.
ALTER TABLE system_groups ADD COLUMN priority INT NOT NULL DEFAULT 0;
ALTER TABLE tenants
  ADD COLUMN component_policy ENUM('open','strict') NOT NULL DEFAULT 'open',
  ADD COLUMN component_exceptions TEXT NULL;

-- Package repositories LinTune configures, each with its own signing key.
CREATE TABLE repositories (
  id            CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id     CHAR(36)     NOT NULL,
  name          VARCHAR(41)  NOT NULL,
  description   VARCHAR(300) NOT NULL DEFAULT '',
  uri           VARCHAR(300) NOT NULL,
  suites        VARCHAR(400) NOT NULL,
  components    VARCHAR(400) NOT NULL DEFAULT '',
  architectures VARCHAR(200) NOT NULL DEFAULT '',
  keyring       MEDIUMBLOB   NOT NULL,
  fingerprints  VARCHAR(500) NOT NULL,
  priority      INT          NOT NULL DEFAULT 500,
  created_by    CHAR(36)     NOT NULL,
  created_at    DATETIME(6)  NOT NULL,
  UNIQUE KEY uq_repo_name (tenant_id, name),
  CONSTRAINT fk_repo_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id)
) ENGINE=InnoDB;

-- The catalogue: what an application is and where it comes from.
CREATE TABLE applications (
  id            CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id     CHAR(36)     NOT NULL,
  name          VARCHAR(100) NOT NULL,
  publisher     VARCHAR(100) NOT NULL DEFAULT '',
  description   VARCHAR(500) NOT NULL DEFAULT '',
  kind          ENUM('deb','snap') NOT NULL,
  package       VARCHAR(100) NOT NULL,
  repository_id CHAR(36)     NULL,
  version       VARCHAR(100) NOT NULL DEFAULT '',
  hold          TINYINT(1)   NOT NULL DEFAULT 0,
  channel       VARCHAR(100) NOT NULL DEFAULT '',
  classic       TINYINT(1)   NOT NULL DEFAULT 0,
  created_by    CHAR(36)     NOT NULL,
  created_at    DATETIME(6)  NOT NULL,
  UNIQUE KEY uq_app_package (tenant_id, kind, package),
  CONSTRAINT fk_app_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id),
  CONSTRAINT fk_app_repo FOREIGN KEY (repository_id) REFERENCES repositories(id)
) ENGINE=InnoDB;

-- An assignment joins an application to a system, a group or the tenant,
-- with an intent, and may exclude groups.
CREATE TABLE app_assignments (
  id             CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id      CHAR(36)     NOT NULL,
  application_id CHAR(36)     NOT NULL,
  target_type    ENUM('system','group','tenant') NOT NULL,
  target_id      CHAR(36)     NULL,
  intent         ENUM('required','available','prohibited') NOT NULL,
  mode           ENUM('enforce','audit') NOT NULL DEFAULT 'enforce',
  exclusions     TEXT         NULL,
  created_by     CHAR(36)     NOT NULL,
  created_at     DATETIME(6)  NOT NULL,
  KEY ix_assign_app (application_id),
  KEY ix_assign_tenant (tenant_id),
  CONSTRAINT fk_assign_app FOREIGN KEY (application_id) REFERENCES applications(id)
) ENGINE=InnoDB;

-- What people may install for themselves, and where: kept by the worker,
-- so that the portal needs to read neither grants nor systems.
CREATE TABLE self_service (
  tenant_id      CHAR(36)     NOT NULL,
  user_id        CHAR(36)     NOT NULL,
  system_id      CHAR(36)     NOT NULL,
  hostname       VARCHAR(255) NOT NULL,
  application_id CHAR(36)     NOT NULL,
  PRIMARY KEY (user_id, system_id, application_id),
  KEY ix_selfservice_tenant (tenant_id)
) ENGINE=InnoDB;

-- What people chose to install, or took away again.
CREATE TABLE app_self_installs (
  id             CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id      CHAR(36)     NOT NULL,
  user_id        CHAR(36)     NOT NULL,
  system_id      CHAR(36)     NOT NULL,
  application_id CHAR(36)     NOT NULL,
  state          ENUM('installed','removed') NOT NULL,
  changed_at     DATETIME(6)  NOT NULL,
  UNIQUE KEY uq_selfinstall (user_id, system_id, application_id),
  KEY ix_selfinstall_system (system_id),
  CONSTRAINT fk_selfinstall_app FOREIGN KEY (application_id) REFERENCES applications(id)
) ENGINE=InnoDB;
