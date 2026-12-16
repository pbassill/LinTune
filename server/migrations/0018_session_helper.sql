-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Phase 5, parts 10 and 11: the per-person session helper, with the mail
-- account in Thunderbird and login and logout scripts; and network shares.

-- A session profile: the organisation's mail service, which each person's
-- account in Thunderbird is made from with their own details from the
-- directory; and the network shares offered to each person, reached with
-- their own credentials. Assigned to every workstation of the tenant or to
-- system groups.
CREATE TABLE session_profiles (
  id             CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id      CHAR(36)     NOT NULL,
  name           VARCHAR(80)  NOT NULL,
  description    VARCHAR(300) NOT NULL DEFAULT '',
  mail_label     VARCHAR(60)  NULL,
  imap_host      VARCHAR(253) NULL,
  imap_port      INT          NULL,
  imap_security  ENUM('ssl','starttls') NULL,
  smtp_host      VARCHAR(253) NULL,
  smtp_port      INT          NULL,
  smtp_security  ENUM('ssl','starttls') NULL,
  mail_login     ENUM('email','username') NULL,
  shares_json    TEXT         NOT NULL,
  created_by     CHAR(36)     NULL,
  created_at     DATETIME(6)  NOT NULL,
  updated_at     DATETIME(6)  NOT NULL,
  UNIQUE KEY session_profiles_name (tenant_id, name)
) ENGINE=InnoDB;

CREATE TABLE session_profile_assignments (
  id           CHAR(36)    NOT NULL PRIMARY KEY,
  tenant_id    CHAR(36)    NOT NULL,
  profile_id   CHAR(36)    NOT NULL,
  target_type  ENUM('tenant','group') NOT NULL,
  target_id    CHAR(36)    NULL,
  created_by   CHAR(36)    NULL,
  created_at   DATETIME(6) NOT NULL,
  UNIQUE KEY session_assignment (profile_id, target_type, target_id),
  KEY session_assignments_tenant (tenant_id),
  CONSTRAINT session_assignments_profile FOREIGN KEY (profile_id) REFERENCES session_profiles (id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- Login and logout scripts, revision by revision. A revision is sent to
-- workstations only once a second administrator has approved it; the latest
-- approved revision of each script is the one in force. Nothing is sent at
-- all unless the tenant has switched scripts on.
CREATE TABLE session_scripts (
  id               CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id        CHAR(36)     NOT NULL,
  profile_id       CHAR(36)     NOT NULL,
  phase            ENUM('login','logout') NOT NULL,
  name             VARCHAR(60)  NOT NULL,
  revision         INT          NOT NULL,
  interpreter      ENUM('/bin/sh','/bin/bash') NOT NULL DEFAULT '/bin/sh',
  timeout_seconds  INT          NOT NULL DEFAULT 60,
  body             MEDIUMTEXT   NOT NULL,
  sha256           CHAR(64)     NOT NULL,
  state            ENUM('pending','approved','rejected','superseded','withdrawn') NOT NULL DEFAULT 'pending',
  author_id        CHAR(36)     NULL,
  author_name      VARCHAR(64)  NOT NULL,
  created_at       DATETIME(6)  NOT NULL,
  decided_by       CHAR(36)     NULL,
  decided_by_name  VARCHAR(64)  NULL,
  decided_at       DATETIME(6)  NULL,
  reason           VARCHAR(300) NOT NULL DEFAULT '',
  UNIQUE KEY session_script_revision (profile_id, phase, name, revision),
  KEY session_scripts_state (tenant_id, state),
  CONSTRAINT session_scripts_profile FOREIGN KEY (profile_id) REFERENCES session_profiles (id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- What each person's session helper reported: the scripts it ran, with their
-- exit status and the start of their output, and the shares and mail account
-- it set up.
CREATE TABLE session_runs (
  id           BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
  tenant_id    CHAR(36)     NOT NULL,
  system_id    CHAR(36)     NOT NULL,
  username     VARCHAR(32)  NOT NULL,
  agent_ref    CHAR(24)     NOT NULL,
  item         TINYINT      NOT NULL,
  phase        ENUM('login','logout') NOT NULL,
  kind         ENUM('script','share','mail') NOT NULL,
  name         VARCHAR(60)  NOT NULL,
  revision     INT          NULL,
  outcome      ENUM('done','failed','skipped') NOT NULL,
  exit_value   INT          NULL,
  output       TEXT         NOT NULL,
  at           DATETIME(6)  NOT NULL,
  UNIQUE KEY session_runs_once (system_id, agent_ref, item),
  KEY session_runs_system (system_id, at),
  KEY session_runs_tenant (tenant_id, at)
) ENGINE=InnoDB;

ALTER TABLE tenants ADD COLUMN session_scripts_enabled TINYINT(1) NOT NULL DEFAULT 0;
