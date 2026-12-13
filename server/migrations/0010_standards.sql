-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Phase 4, part 2: the standard configurations and their exceptions.

-- A standard configuration (Cyber Essentials, Level 1, Level 2) assigned to
-- a system, a group or every system. Each system receives the variant for
-- its class. The version is pinned: a newer one is offered, never applied
-- silently. Variables hold the values an organisation may vary, within the
-- standard's range.
CREATE TABLE standard_assignments (
  id          CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id   CHAR(36)     NOT NULL,
  standard    VARCHAR(40)  NOT NULL,
  version     VARCHAR(20)  NOT NULL,
  target_type ENUM('tenant','group','system') NOT NULL,
  target_id   CHAR(36)     NULL,
  mode        ENUM('enforce','audit') NOT NULL DEFAULT 'audit',
  exclusions  JSON         NOT NULL,
  variables   JSON         NOT NULL,
  created_by  CHAR(36)     NULL,
  created_at  DATETIME(6)  NOT NULL,
  updated_at  DATETIME(6)  NOT NULL,
  KEY ix_sa_tenant (tenant_id, standard),
  CONSTRAINT fk_sa_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id)
) ENGINE=InnoDB;

-- An exception disapplies one setting of one standard for one system or
-- group, for a reason, with a named owner of the risk and an expiry. It is
-- in force only once a second administrator has approved it, and only until
-- it expires; the setting is then enforced again.
CREATE TABLE config_exceptions (
  id           CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id    CHAR(36)     NOT NULL,
  standard     VARCHAR(40)  NOT NULL,
  setting_id   VARCHAR(80)  NOT NULL,
  target_type  ENUM('group','system') NOT NULL,
  target_id    CHAR(36)     NOT NULL,
  reason       VARCHAR(500) NOT NULL,
  owner_id     CHAR(36)     NOT NULL,
  expires_at   DATETIME(6)  NOT NULL,
  state        ENUM('pending','approved','rejected','revoked','expired') NOT NULL DEFAULT 'pending',
  requested_by CHAR(36)     NOT NULL,
  requested_at DATETIME(6)  NOT NULL,
  approval_id  CHAR(36)     NULL,
  decided_at   DATETIME(6)  NULL,
  ended_by     CHAR(36)     NULL,
  ended_at     DATETIME(6)  NULL,
  notice_at    DATETIME(6)  NULL,
  KEY ix_cx_tenant (tenant_id, state, expires_at),
  CONSTRAINT fk_cx_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id),
  CONSTRAINT fk_cx_owner FOREIGN KEY (owner_id) REFERENCES admins(id)
) ENGINE=InnoDB;
