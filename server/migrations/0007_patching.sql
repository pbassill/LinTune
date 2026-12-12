-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Phase 3, part 2: daily patching from snapshots, rings, maintenance windows,
-- the health gate, the expedited lane and restart debt.

-- A patching policy is the standing rule a system patches under.
CREATE TABLE patch_policies (
  id                 CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id          CHAR(36)     NOT NULL,
  name               VARCHAR(100) NOT NULL,
  description        VARCHAR(300) NOT NULL DEFAULT '',
  stage              ENUM('pilot','broad') NOT NULL DEFAULT 'broad',
  window_days        VARCHAR(20)  NOT NULL,
  window_start       CHAR(5)      NOT NULL,
  window_hours       INT          NOT NULL,
  other_updates      ENUM('daily','weekly') NOT NULL DEFAULT 'weekly',
  other_weekday      INT          NOT NULL DEFAULT 0,
  restart_services   TINYINT(1)   NOT NULL DEFAULT 1,
  reboot_days_workstation INT     NOT NULL DEFAULT 3,
  reboot_days_server INT          NOT NULL DEFAULT 7,
  created_by         CHAR(36)     NOT NULL,
  created_at         DATETIME(6)  NOT NULL,
  UNIQUE KEY uq_patch_policy_name (tenant_id, name),
  CONSTRAINT fk_patch_policy_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id)
) ENGINE=InnoDB;

CREATE TABLE patch_assignments (
  id          CHAR(36)    NOT NULL PRIMARY KEY,
  tenant_id   CHAR(36)    NOT NULL,
  policy_id   CHAR(36)    NOT NULL,
  target_type ENUM('system','group','tenant') NOT NULL,
  target_id   CHAR(36)    NULL,
  exclusions  TEXT        NULL,
  created_by  CHAR(36)    NOT NULL,
  created_at  DATETIME(6) NOT NULL,
  KEY ix_patch_assign_tenant (tenant_id),
  CONSTRAINT fk_patch_assign_policy FOREIGN KEY (policy_id) REFERENCES patch_policies(id)
) ENGINE=InnoDB;

-- Each day's snapshot of the archive, and what the health gate decided.
CREATE TABLE patch_snapshots (
  id          BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
  tenant_id   CHAR(36)     NOT NULL,
  snapshot    CHAR(16)     NOT NULL,
  state       ENUM('pilot','promoted','halted') NOT NULL DEFAULT 'pilot',
  created_at  DATETIME(6)  NOT NULL,
  decided_at  DATETIME(6)  NULL,
  decided_by  CHAR(36)     NULL,
  gate_detail VARCHAR(500) NOT NULL DEFAULT '',
  UNIQUE KEY uq_snapshot (tenant_id, snapshot),
  CONSTRAINT fk_snapshot_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id)
) ENGINE=InnoDB;

-- What each run did, as the agent reported it.
CREATE TABLE patch_runs (
  id            BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
  system_id     CHAR(36)     NOT NULL,
  kind          ENUM('daily','expedite') NOT NULL,
  expedite_id   CHAR(36)     NULL,
  snapshot      CHAR(16)     NOT NULL,
  started_at    DATETIME(6)  NOT NULL,
  finished_at   DATETIME(6)  NOT NULL,
  status        ENUM('succeeded','failed') NOT NULL,
  detail        VARCHAR(600) NOT NULL DEFAULT '',
  upgraded      INT          NOT NULL DEFAULT 0,
  security      INT          NOT NULL DEFAULT 0,
  pending       INT          NOT NULL DEFAULT 0,
  failed_units  INT          NOT NULL DEFAULT 0,
  report        JSON         NOT NULL,
  received_at   DATETIME(6)  NOT NULL,
  KEY ix_patch_run_system (system_id, id),
  KEY ix_patch_run_snapshot (snapshot),
  CONSTRAINT fk_patch_run_system FOREIGN KEY (system_id) REFERENCES systems(id)
) ENGINE=InnoDB;

-- A fix that cannot wait: named packages, a scope, one approval.
CREATE TABLE expedited_updates (
  id           CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id    CHAR(36)     NOT NULL,
  packages     VARCHAR(1000) NOT NULL,
  target_type  ENUM('system','group','tenant') NOT NULL,
  target_id    CHAR(36)     NULL,
  reason       VARCHAR(300) NOT NULL,
  state        ENUM('pending','approved','rejected') NOT NULL DEFAULT 'pending',
  snapshot     CHAR(16)     NULL,
  requested_by CHAR(36)     NOT NULL,
  requested_at DATETIME(6)  NOT NULL,
  approved_at  DATETIME(6)  NULL,
  expires_at   DATETIME(6)  NULL,
  KEY ix_expedite_tenant (tenant_id, state),
  CONSTRAINT fk_expedite_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id)
) ENGINE=InnoDB;

ALTER TABLE tenants ADD COLUMN gate_failure_percent INT NOT NULL DEFAULT 10;
ALTER TABLE systems
  ADD COLUMN patch_failures INT NOT NULL DEFAULT 0,
  ADD COLUMN last_patch_at DATETIME(6) NULL,
  ADD COLUMN reboot_required TINYINT(1) NOT NULL DEFAULT 0,
  ADD COLUMN reboot_due DATETIME(6) NULL;
