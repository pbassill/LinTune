-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Phase 2: managed users, user groups, grants, sudo roles, administrative
-- accounts, the self-service portal and the SSH authority.

ALTER TABLE tenants
  ADD COLUMN home_policy ENUM('retain','remove') NOT NULL DEFAULT 'retain',
  ADD COLUMN deletion_retention_days INT NOT NULL DEFAULT 30,
  ADD COLUMN inactivity_days INT NOT NULL DEFAULT 90;

ALTER TABLE admins MODIFY role ENUM('global_admin','systems_admin','user_admin','auditor') NOT NULL;

-- Every numeric ID ever issued, so that none is issued twice.
CREATE TABLE id_allocations (
  tenant_id    CHAR(36)    NOT NULL,
  num          INT         NOT NULL,
  kind         ENUM('user','admin','group') NOT NULL,
  name         VARCHAR(64) NOT NULL,
  allocated_at DATETIME(6) NOT NULL,
  PRIMARY KEY (tenant_id, num),
  CONSTRAINT fk_alloc_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id)
) ENGINE=InnoDB;

CREATE TABLE users (
  id                   CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id            CHAR(36)     NOT NULL,
  username             VARCHAR(32)  NOT NULL,
  display_name         VARCHAR(100) NOT NULL,
  email                VARCHAR(254) NOT NULL DEFAULT '',
  uid                  INT          NOT NULL,
  kind                 ENUM('person','admin') NOT NULL DEFAULT 'person',
  person_id            CHAR(36)     NULL,
  status               ENUM('staged','active','disabled','deleted','removed') NOT NULL,
  status_reason        VARCHAR(200) NOT NULL DEFAULT '',
  start_date           DATE         NULL,
  shell                VARCHAR(64)  NOT NULL DEFAULT '/bin/bash',
  password_hash        VARCHAR(255) NULL,
  password_changed_at  DATETIME(6)  NULL,
  totp_secret_enc      VARBINARY(255) NULL,
  totp_last_counter    BIGINT       NULL,
  enrolment_code_hash  CHAR(64)     NULL,
  enrolment_expires_at DATETIME(6)  NULL,
  failed_attempts      INT          NOT NULL DEFAULT 0,
  locked_until         DATETIME(6)  NULL,
  last_login_at        DATETIME(6)  NULL,
  last_portal_at       DATETIME(6)  NULL,
  deleted_at           DATETIME(6)  NULL,
  removed_at           DATETIME(6)  NULL,
  created_by           CHAR(36)     NOT NULL,
  created_at           DATETIME(6)  NOT NULL,
  UNIQUE KEY uq_user_name (tenant_id, username),
  UNIQUE KEY uq_user_uid (tenant_id, uid),
  KEY ix_user_person (person_id),
  CONSTRAINT fk_user_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id),
  CONSTRAINT fk_user_person FOREIGN KEY (person_id) REFERENCES users(id)
) ENGINE=InnoDB;

CREATE TABLE user_groups (
  id          CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id   CHAR(36)     NOT NULL,
  name        VARCHAR(32)  NOT NULL,
  gid         INT          NOT NULL,
  kind        ENUM('normal','sysadmin') NOT NULL DEFAULT 'normal',
  description VARCHAR(500) NOT NULL DEFAULT '',
  created_at  DATETIME(6)  NOT NULL,
  UNIQUE KEY uq_ugroup_name (tenant_id, name),
  UNIQUE KEY uq_ugroup_gid (tenant_id, gid),
  CONSTRAINT fk_ugroup_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id)
) ENGINE=InnoDB;

CREATE TABLE user_group_members (
  group_id  CHAR(36)    NOT NULL,
  user_id   CHAR(36)    NOT NULL,
  added_at  DATETIME(6) NOT NULL,
  PRIMARY KEY (group_id, user_id),
  KEY ix_ugm_user (user_id),
  CONSTRAINT fk_ugm_group FOREIGN KEY (group_id) REFERENCES user_groups(id) ON DELETE CASCADE,
  CONSTRAINT fk_ugm_user FOREIGN KEY (user_id) REFERENCES users(id)
) ENGINE=InnoDB;

CREATE TABLE sudo_roles (
  id          CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id   CHAR(36)     NOT NULL,
  name        VARCHAR(40)  NOT NULL,
  description VARCHAR(500) NOT NULL DEFAULT '',
  commands    TEXT         NOT NULL,
  created_at  DATETIME(6)  NOT NULL,
  UNIQUE KEY uq_role_name (tenant_id, name),
  CONSTRAINT fk_role_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id)
) ENGINE=InnoDB;

-- Entitlement: members of a user group may log in to the systems of a system
-- group, and, for the sysadmin group only, hold a sudo role there.
CREATE TABLE grants (
  id              CHAR(36)    NOT NULL PRIMARY KEY,
  tenant_id       CHAR(36)    NOT NULL,
  user_group_id   CHAR(36)    NOT NULL,
  system_group_id CHAR(36)    NOT NULL,
  sudo_role_id    CHAR(36)    NULL,
  created_by      CHAR(36)    NOT NULL,
  created_at      DATETIME(6) NOT NULL,
  KEY ix_grant_ug (user_group_id),
  KEY ix_grant_sg (system_group_id),
  CONSTRAINT fk_grant_ug FOREIGN KEY (user_group_id) REFERENCES user_groups(id) ON DELETE CASCADE,
  CONSTRAINT fk_grant_sg FOREIGN KEY (system_group_id) REFERENCES system_groups(id) ON DELETE CASCADE,
  CONSTRAINT fk_grant_role FOREIGN KEY (sudo_role_id) REFERENCES sudo_roles(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE user_recovery_codes (
  user_id   CHAR(36)    NOT NULL,
  code_hash CHAR(64)    NOT NULL,
  created_at DATETIME(6) NOT NULL,
  used_at   DATETIME(6) NULL,
  PRIMARY KEY (user_id, code_hash),
  CONSTRAINT fk_rc_user FOREIGN KEY (user_id) REFERENCES users(id)
) ENGINE=InnoDB;

CREATE TABLE user_ssh_keys (
  id          CHAR(36)     NOT NULL PRIMARY KEY,
  user_id     CHAR(36)     NOT NULL,
  public_key  VARCHAR(2000) NOT NULL,
  key_type    VARCHAR(64)  NOT NULL,
  fingerprint VARCHAR(100) NOT NULL,
  label       VARCHAR(100) NOT NULL DEFAULT '',
  added_at    DATETIME(6)  NOT NULL,
  revoked_at  DATETIME(6)  NULL,
  UNIQUE KEY uq_sshkey_fp (user_id, fingerprint),
  CONSTRAINT fk_sshkey_user FOREIGN KEY (user_id) REFERENCES users(id)
) ENGINE=InnoDB;

CREATE TABLE ssh_certificates (
  id           BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
  user_id      CHAR(36)     NOT NULL,
  key_id       CHAR(36)     NOT NULL,
  status       ENUM('queued','issued','refused') NOT NULL,
  certificate  TEXT         NULL,
  serial       VARCHAR(24)  NOT NULL DEFAULT '',
  valid_before DATETIME(6)  NULL,
  detail       VARCHAR(500) NOT NULL DEFAULT '',
  requested_at DATETIME(6)  NOT NULL,
  issued_at    DATETIME(6)  NULL,
  KEY ix_sshcert_status (status),
  CONSTRAINT fk_sshcert_user FOREIGN KEY (user_id) REFERENCES users(id),
  CONSTRAINT fk_sshcert_key FOREIGN KEY (key_id) REFERENCES user_ssh_keys(id)
) ENGINE=InnoDB;

-- Changes that need a second administrator.
CREATE TABLE approvals (
  id           CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id    CHAR(36)     NOT NULL,
  kind         VARCHAR(64)  NOT NULL,
  payload      JSON         NOT NULL,
  summary      VARCHAR(300) NOT NULL,
  state        ENUM('pending','approved','rejected') NOT NULL DEFAULT 'pending',
  requested_by CHAR(36)     NOT NULL,
  requested_at DATETIME(6)  NOT NULL,
  decided_by   CHAR(36)     NULL,
  decided_at   DATETIME(6)  NULL,
  KEY ix_approval_tenant (tenant_id, state),
  CONSTRAINT fk_approval_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id)
) ENGINE=InnoDB;

-- Mail to people (not alerts): password resets and similar notices.
CREATE TABLE mail_outbox (
  id         BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
  recipient  VARCHAR(254) NOT NULL,
  subject    VARCHAR(300) NOT NULL,
  body       TEXT         NOT NULL,
  status     ENUM('queued','sent','failed') NOT NULL DEFAULT 'queued',
  attempts   INT          NOT NULL DEFAULT 0,
  next_at    DATETIME(6)  NULL,
  last_error VARCHAR(500) NOT NULL DEFAULT '',
  created_at DATETIME(6)  NOT NULL,
  sent_at    DATETIME(6)  NULL,
  KEY ix_mail_status (status)
) ENGINE=InnoDB;

CREATE TABLE portal_sessions (
  token_hash   CHAR(64)    NOT NULL PRIMARY KEY,
  user_id      CHAR(36)    NOT NULL,
  created_at   DATETIME(6) NOT NULL,
  last_seen_at DATETIME(6) NOT NULL,
  expires_at   DATETIME(6) NOT NULL,
  ua_hash      CHAR(64)    NOT NULL,
  csrf_token   CHAR(64)    NOT NULL,
  purpose      ENUM('signin','enrol') NOT NULL DEFAULT 'signin',
  mfa_passed   TINYINT(1)  NOT NULL DEFAULT 0,
  pending_totp_enc VARBINARY(255) NULL,
  KEY ix_psession_user (user_id),
  CONSTRAINT fk_psession_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;
