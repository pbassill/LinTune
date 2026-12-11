-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Asset records (machines registered in advance by serial number, with the
-- role group they belong in and their primary user) and labels on systems.

CREATE TABLE assets (
  id             CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id      CHAR(36)     NOT NULL,
  serial         VARCHAR(128) NOT NULL,
  hostname_hint  VARCHAR(255) NOT NULL DEFAULT '',
  role_group_id  CHAR(36)     NULL,
  primary_user   VARCHAR(200) NOT NULL DEFAULT '',
  notes          VARCHAR(1000) NOT NULL DEFAULT '',
  system_id      CHAR(36)     NULL,
  linked_at      DATETIME(6)  NULL,
  created_by     CHAR(36)     NOT NULL,
  created_at     DATETIME(6)  NOT NULL,
  UNIQUE KEY uq_asset_serial (tenant_id, serial),
  KEY ix_asset_system (system_id),
  CONSTRAINT fk_asset_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id),
  CONSTRAINT fk_asset_group FOREIGN KEY (role_group_id) REFERENCES system_groups(id) ON DELETE SET NULL,
  CONSTRAINT fk_asset_system FOREIGN KEY (system_id) REFERENCES systems(id)
) ENGINE=InnoDB;

CREATE TABLE system_labels (
  system_id   CHAR(36)     NOT NULL,
  label_key   VARCHAR(63)  NOT NULL,
  label_value VARCHAR(200) NOT NULL,
  set_at      DATETIME(6)  NOT NULL,
  PRIMARY KEY (system_id, label_key),
  CONSTRAINT fk_label_system FOREIGN KEY (system_id) REFERENCES systems(id)
) ENGINE=InnoDB;

ALTER TABLE enrolment_tokens ADD COLUMN purpose ENUM('manual','build') NOT NULL DEFAULT 'manual';
