-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Observe mode, events and notifications, backups and restore drills.

ALTER TABLE systems ADD COLUMN mode ENUM('enforce','observe') NOT NULL DEFAULT 'enforce';
ALTER TABLE enrolment_tokens ADD COLUMN mode ENUM('enforce','observe') NOT NULL DEFAULT 'enforce';

-- One row per condition on one subject while it lasts. A condition that
-- recurs on the same subject while still open is counted, not repeated.
CREATE TABLE events (
  id              BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
  tenant_id       CHAR(36)     NOT NULL,
  type            VARCHAR(64)  NOT NULL,
  severity        ENUM('info','warning','critical') NOT NULL,
  subject_type    VARCHAR(32)  NOT NULL,
  subject_id      VARCHAR(64)  NOT NULL,
  summary         VARCHAR(500) NOT NULL,
  detail          JSON         NOT NULL,
  state           ENUM('open','cleared') NOT NULL DEFAULT 'open',
  occurrences     INT          NOT NULL DEFAULT 1,
  first_at        DATETIME(6)  NOT NULL,
  last_at         DATETIME(6)  NOT NULL,
  cleared_at      DATETIME(6)  NULL,
  acknowledged_at DATETIME(6)  NULL,
  acknowledged_by CHAR(36)     NULL,
  open_key        VARCHAR(200) NULL,
  UNIQUE KEY uq_event_open (open_key),
  KEY ix_event_tenant (tenant_id, state, first_at),
  CONSTRAINT fk_event_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id)
) ENGINE=InnoDB;

CREATE TABLE notification_rules (
  id                     CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id              CHAR(36)     NOT NULL,
  name                   VARCHAR(120) NOT NULL,
  event_types            VARCHAR(1000) NOT NULL DEFAULT '*',
  min_severity           ENUM('info','warning','critical') NOT NULL DEFAULT 'warning',
  channel                ENUM('email','matrix','webhook') NOT NULL,
  target                 VARCHAR(500) NOT NULL,
  matrix_homeserver      VARCHAR(300) NOT NULL DEFAULT '',
  secret_enc             VARBINARY(600) NULL,
  delivery               ENUM('immediate','digest') NOT NULL DEFAULT 'immediate',
  escalate_after_minutes INT          NULL,
  escalate_rule_id       CHAR(36)     NULL,
  enabled                TINYINT(1)   NOT NULL DEFAULT 1,
  last_run_at            DATETIME(6)  NULL,
  created_by             CHAR(36)     NOT NULL,
  created_at             DATETIME(6)  NOT NULL,
  UNIQUE KEY uq_rule_name (tenant_id, name),
  CONSTRAINT fk_rule_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id)
) ENGINE=InnoDB;

-- Which event each rule has already told someone about, so that nothing is
-- sent twice and escalation is sent once.
CREATE TABLE event_notifications (
  event_id   BIGINT      NOT NULL,
  rule_id    CHAR(36)    NOT NULL,
  kind       ENUM('notified','escalated') NOT NULL,
  at         DATETIME(6) NOT NULL,
  PRIMARY KEY (event_id, rule_id, kind),
  CONSTRAINT fk_en_event FOREIGN KEY (event_id) REFERENCES events(id) ON DELETE CASCADE,
  CONSTRAINT fk_en_rule FOREIGN KEY (rule_id) REFERENCES notification_rules(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE notification_deliveries (
  id         BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
  rule_id    CHAR(36)     NOT NULL,
  kind       ENUM('alert','escalation','digest','test') NOT NULL,
  status     ENUM('queued','sent','failed') NOT NULL,
  subject    VARCHAR(300) NOT NULL,
  body       TEXT         NOT NULL,
  attempts   INT          NOT NULL DEFAULT 0,
  last_error VARCHAR(500) NOT NULL DEFAULT '',
  created_at DATETIME(6)  NOT NULL,
  sent_at    DATETIME(6)  NULL,
  KEY ix_delivery_status (status, created_at),
  CONSTRAINT fk_delivery_rule FOREIGN KEY (rule_id) REFERENCES notification_rules(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE backups (
  id         BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
  at         DATETIME(6)  NOT NULL,
  file       VARCHAR(500) NOT NULL,
  bytes      BIGINT       NOT NULL,
  sha256     CHAR(64)     NOT NULL,
  host       VARCHAR(255) NOT NULL
) ENGINE=InnoDB;

CREATE TABLE restore_drills (
  id         BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
  at         DATETIME(6)  NOT NULL,
  backup_sha256 CHAR(64)  NOT NULL,
  backup_at  DATETIME(6)  NULL,
  ok         TINYINT(1)   NOT NULL,
  detail     JSON         NOT NULL,
  host       VARCHAR(255) NOT NULL
) ENGINE=InnoDB;
