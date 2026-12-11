-- SPDX-License-Identifier: AGPL-3.0-or-later
-- LinTune schema, phase 1. All times are UTC. Identifiers are UUIDs.

CREATE TABLE tenants (
  id            CHAR(36)     NOT NULL PRIMARY KEY,
  slug          VARCHAR(63)  NOT NULL UNIQUE,
  name          VARCHAR(200) NOT NULL,
  created_at    DATETIME(6)  NOT NULL
) ENGINE=InnoDB;

CREATE TABLE admins (
  id                 CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id          CHAR(36)     NOT NULL,
  username           VARCHAR(64)  NOT NULL,
  display_name       VARCHAR(200) NOT NULL,
  email              VARCHAR(254) NOT NULL,
  role               ENUM('global_admin','systems_admin','auditor') NOT NULL,
  password_hash      VARCHAR(255) NOT NULL,
  must_change_password TINYINT(1) NOT NULL DEFAULT 1,
  totp_secret_enc    VARBINARY(255) NULL,
  totp_last_counter  BIGINT       NULL,
  status             ENUM('active','disabled') NOT NULL DEFAULT 'active',
  failed_attempts    INT          NOT NULL DEFAULT 0,
  locked_until       DATETIME(6)  NULL,
  theme              ENUM('auto','light','dark','vt100') NOT NULL DEFAULT 'auto',
  vt100_variant      ENUM('green','amber','white') NOT NULL DEFAULT 'green',
  created_at         DATETIME(6)  NOT NULL,
  last_login_at      DATETIME(6)  NULL,
  UNIQUE KEY uq_admin_user (tenant_id, username),
  CONSTRAINT fk_admin_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id)
) ENGINE=InnoDB;

CREATE TABLE admin_sessions (
  token_hash     CHAR(64)    NOT NULL PRIMARY KEY,
  admin_id       CHAR(36)    NOT NULL,
  created_at     DATETIME(6) NOT NULL,
  last_seen_at   DATETIME(6) NOT NULL,
  expires_at     DATETIME(6) NOT NULL,
  ip             VARCHAR(45) NOT NULL,
  ua_hash        CHAR(64)    NOT NULL,
  mfa_passed     TINYINT(1)  NOT NULL DEFAULT 0,
  csrf_token     CHAR(64)    NOT NULL,
  pending_totp_enc VARBINARY(255) NULL,
  KEY ix_session_admin (admin_id),
  CONSTRAINT fk_session_admin FOREIGN KEY (admin_id) REFERENCES admins(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE system_groups (
  id          CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id   CHAR(36)     NOT NULL,
  name        VARCHAR(120) NOT NULL,
  description VARCHAR(500) NOT NULL DEFAULT '',
  kind        ENUM('static','builtin_all','builtin_workstations','builtin_servers') NOT NULL DEFAULT 'static',
  created_at  DATETIME(6)  NOT NULL,
  UNIQUE KEY uq_group_name (tenant_id, name),
  CONSTRAINT fk_group_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id)
) ENGINE=InnoDB;

CREATE TABLE enrolment_tokens (
  id           CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id    CHAR(36)     NOT NULL,
  name         VARCHAR(120) NOT NULL,
  secret_hash  CHAR(64)     NOT NULL UNIQUE,
  group_id     CHAR(36)     NULL,
  max_uses     INT          NOT NULL,
  uses         INT          NOT NULL DEFAULT 0,
  pre_approved TINYINT(1)   NOT NULL DEFAULT 0,
  expires_at   DATETIME(6)  NOT NULL,
  revoked_at   DATETIME(6)  NULL,
  created_by   CHAR(36)     NOT NULL,
  created_at   DATETIME(6)  NOT NULL,
  KEY ix_token_tenant (tenant_id),
  CONSTRAINT fk_token_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id),
  CONSTRAINT fk_token_group FOREIGN KEY (group_id) REFERENCES system_groups(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE systems (
  id                  CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id           CHAR(36)     NOT NULL,
  hostname            VARCHAR(255) NOT NULL DEFAULT '',
  machine_id          VARCHAR(64)  NOT NULL DEFAULT '',
  product_serial      VARCHAR(128) NOT NULL DEFAULT '',
  status              ENUM('pending','active','retired') NOT NULL,
  class               ENUM('workstation','server') NOT NULL DEFAULT 'server',
  os_pretty           VARCHAR(200) NOT NULL DEFAULT '',
  os_version          VARCHAR(32)  NOT NULL DEFAULT '',
  kernel              VARCHAR(128) NOT NULL DEFAULT '',
  agent_version       VARCHAR(32)  NOT NULL DEFAULT '',
  enrolled_at         DATETIME(6)  NOT NULL,
  enrolled_with       CHAR(36)     NULL,
  approved_at         DATETIME(6)  NULL,
  approved_by         CHAR(36)     NULL,
  retired_at          DATETIME(6)  NULL,
  last_seen_at        DATETIME(6)  NULL,
  last_inventory_at   DATETIME(6)  NULL,
  inventory_requested TINYINT(1)   NOT NULL DEFAULT 1,
  desired_generation  BIGINT       NOT NULL DEFAULT 0,
  reported_generation BIGINT       NOT NULL DEFAULT 0,
  KEY ix_system_tenant (tenant_id, status),
  KEY ix_system_machine (tenant_id, machine_id),
  CONSTRAINT fk_system_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id)
) ENGINE=InnoDB;

CREATE TABLE system_certificates (
  sha256      CHAR(64)    NOT NULL PRIMARY KEY,
  system_id   CHAR(36)    NOT NULL,
  serial      VARCHAR(64) NOT NULL,
  not_after   DATETIME(6) NOT NULL,
  issued_at   DATETIME(6) NOT NULL,
  revoked_at  DATETIME(6) NULL,
  KEY ix_cert_system (system_id),
  CONSTRAINT fk_cert_system FOREIGN KEY (system_id) REFERENCES systems(id)
) ENGINE=InnoDB;

CREATE TABLE group_members (
  group_id   CHAR(36)    NOT NULL,
  system_id  CHAR(36)    NOT NULL,
  added_at   DATETIME(6) NOT NULL,
  PRIMARY KEY (group_id, system_id),
  KEY ix_member_system (system_id),
  CONSTRAINT fk_member_group FOREIGN KEY (group_id) REFERENCES system_groups(id) ON DELETE CASCADE,
  CONSTRAINT fk_member_system FOREIGN KEY (system_id) REFERENCES systems(id)
) ENGINE=InnoDB;

CREATE TABLE system_facts (
  system_id   CHAR(36)    NOT NULL PRIMARY KEY,
  facts       JSON        NOT NULL,
  updated_at  DATETIME(6) NOT NULL,
  CONSTRAINT fk_facts_system FOREIGN KEY (system_id) REFERENCES systems(id)
) ENGINE=InnoDB;

CREATE TABLE system_packages (
  system_id  CHAR(36)     NOT NULL,
  name       VARCHAR(255) NOT NULL,
  arch       VARCHAR(32)  NOT NULL,
  version    VARCHAR(255) NOT NULL,
  PRIMARY KEY (system_id, name, arch),
  CONSTRAINT fk_pkg_system FOREIGN KEY (system_id) REFERENCES systems(id)
) ENGINE=InnoDB;

CREATE TABLE manifests (
  system_id   CHAR(36)    NOT NULL,
  generation  BIGINT      NOT NULL,
  signed      MEDIUMTEXT  NOT NULL,
  not_after   DATETIME(6) NOT NULL,
  created_at  DATETIME(6) NOT NULL,
  PRIMARY KEY (system_id, generation),
  CONSTRAINT fk_manifest_system FOREIGN KEY (system_id) REFERENCES systems(id)
) ENGINE=InnoDB;

CREATE TABLE reports (
  id          BIGINT      NOT NULL AUTO_INCREMENT PRIMARY KEY,
  system_id   CHAR(36)    NOT NULL,
  generation  BIGINT      NOT NULL,
  status      VARCHAR(16) NOT NULL,
  result      JSON        NOT NULL,
  received_at DATETIME(6) NOT NULL,
  KEY ix_report_system (system_id, generation),
  CONSTRAINT fk_report_system FOREIGN KEY (system_id) REFERENCES systems(id)
) ENGINE=InnoDB;

-- Append-only audit record. Each entry carries the hash of the one before it.
-- The application accounts are granted INSERT and SELECT on this table only.
CREATE TABLE audit_log (
  seq          BIGINT       NOT NULL PRIMARY KEY,
  tenant_id    CHAR(36)     NULL,
  at           DATETIME(6)  NOT NULL,
  actor_type   VARCHAR(16)  NOT NULL,
  actor_id     VARCHAR(64)  NOT NULL,
  actor_name   VARCHAR(200) NOT NULL,
  action       VARCHAR(64)  NOT NULL,
  target_type  VARCHAR(32)  NOT NULL,
  target_id    VARCHAR(64)  NOT NULL,
  detail       JSON         NOT NULL,
  ip           VARCHAR(45)  NOT NULL,
  prev_hash    CHAR(64)     NOT NULL,
  hash         CHAR(64)     NOT NULL,
  KEY ix_audit_tenant (tenant_id, seq)
) ENGINE=InnoDB;

-- Single-row head of the audit chain, locked while an entry is appended.
CREATE TABLE audit_head (
  id    TINYINT     NOT NULL PRIMARY KEY,
  seq   BIGINT      NOT NULL,
  hash  CHAR(64)    NOT NULL
) ENGINE=InnoDB;
INSERT INTO audit_head (id, seq, hash) VALUES (1, 0, '0000000000000000000000000000000000000000000000000000000000000000');
