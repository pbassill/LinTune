-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Phase 4, part 3: managed disk encryption, with recovery keys in escrow.

-- A disk encryption policy: how volumes unlock at boot, which filesystems
-- must be encrypted, and when a machine out of contact stops unlocking itself.
CREATE TABLE disk_policies (
  id           CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id    CHAR(36)     NOT NULL,
  name         VARCHAR(80)  NOT NULL,
  description  VARCHAR(300) NOT NULL DEFAULT '',
  unlock_method ENUM('tpm2','keep') NOT NULL,
  pcrs         VARCHAR(40)  NOT NULL DEFAULT '',
  require_enc  ENUM('all','root','none') NOT NULL DEFAULT 'all',
  offline_days INT          NOT NULL DEFAULT 0,
  created_by   CHAR(36)     NOT NULL,
  created_at   DATETIME(6)  NOT NULL,
  updated_at   DATETIME(6)  NOT NULL,
  UNIQUE KEY uq_disk_policy (tenant_id, name),
  CONSTRAINT fk_disk_policy_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id)
) ENGINE=InnoDB;

-- One policy per target; system before group before tenant.
CREATE TABLE disk_assignments (
  id          CHAR(36)    NOT NULL PRIMARY KEY,
  tenant_id   CHAR(36)    NOT NULL,
  policy_id   CHAR(36)    NOT NULL,
  target_type ENUM('tenant','group','system') NOT NULL,
  target_id   CHAR(36)    NULL,
  exclusions  JSON        NOT NULL,
  created_by  CHAR(36)    NOT NULL,
  created_at  DATETIME(6) NOT NULL,
  KEY ix_disk_assign_tenant (tenant_id),
  CONSTRAINT fk_disk_assign_policy FOREIGN KEY (policy_id) REFERENCES disk_policies(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- Each LUKS volume as its agent last reported it.
CREATE TABLE system_volumes (
  system_id          CHAR(36)     NOT NULL,
  uuid               VARCHAR(64)  NOT NULL,
  device             VARCHAR(255) NOT NULL,
  mounts             JSON         NOT NULL,
  root               TINYINT(1)   NOT NULL DEFAULT 0,
  luks               TINYINT      NOT NULL,
  cipher             VARCHAR(64)  NOT NULL DEFAULT '',
  state              ENUM('managed','awaiting_handover','unmanaged','luks1','failed') NOT NULL,
  slots              JSON         NOT NULL,
  detail             VARCHAR(500) NOT NULL DEFAULT '',
  recovery_slot      INT          NOT NULL DEFAULT 0,
  recovery_in_escrow TINYINT(1)   NOT NULL DEFAULT 0,
  recovery_proved    DATETIME(6)  NULL,
  recovery_rotation  BIGINT       NOT NULL DEFAULT 0,
  tpm                ENUM('enrolled','at_next_start','not_at_boot','unavailable','withdrawn','not_wanted') NOT NULL,
  tpm_detail         VARCHAR(300) NOT NULL DEFAULT '',
  updated_at         DATETIME(6)  NOT NULL,
  PRIMARY KEY (system_id, uuid),
  CONSTRAINT fk_volume_system FOREIGN KEY (system_id) REFERENCES systems(id)
) ENGINE=InnoDB;

-- Mounted filesystems and swap not on encrypted storage.
CREATE TABLE system_unencrypted (
  system_id CHAR(36)     NOT NULL,
  mount     VARCHAR(255) NOT NULL,
  device    VARCHAR(255) NOT NULL,
  fstype    VARCHAR(32)  NOT NULL DEFAULT '',
  PRIMARY KEY (system_id, mount),
  CONSTRAINT fk_unencrypted_system FOREIGN KEY (system_id) REFERENCES systems(id)
) ENGINE=InnoDB;

-- What each agent did or found.
CREATE TABLE disk_events (
  system_id   CHAR(36)     NOT NULL,
  seq         BIGINT       NOT NULL,
  at          DATETIME(6)  NOT NULL,
  kind        ENUM('handover','recovery_enrolled','recovery_rotated','recovery_broken','tpm_enrolled','tpm_withdrawn','failed') NOT NULL,
  uuid        VARCHAR(64)  NOT NULL DEFAULT '',
  detail      VARCHAR(500) NOT NULL DEFAULT '',
  received_at DATETIME(6)  NOT NULL,
  PRIMARY KEY (system_id, seq, at),
  KEY ix_disk_event_at (at),
  CONSTRAINT fk_disk_event_system FOREIGN KEY (system_id) REFERENCES systems(id)
) ENGINE=InnoDB;

-- Recovery keys, sealed on each system to the tenant's escrow key.
CREATE TABLE disk_escrow (
  id           BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
  system_id    CHAR(36)     NOT NULL,
  uuid         VARCHAR(64)  NOT NULL,
  rotation     BIGINT       NOT NULL,
  slot         INT          NOT NULL,
  sealed       TEXT         NOT NULL,
  made_at      DATETIME(6)  NOT NULL,
  deposited_at DATETIME(6)  NOT NULL,
  UNIQUE KEY uq_disk_escrow (system_id, uuid, made_at),
  CONSTRAINT fk_disk_escrow_system FOREIGN KEY (system_id) REFERENCES systems(id)
) ENGINE=InnoDB;

-- Each retrieval of a recovery key: asked for, approved by a second
-- administrator, opened by the signer for a one-time key, shown once, and
-- followed by a new key on the system.
CREATE TABLE disk_retrievals (
  id               CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id        CHAR(36)     NOT NULL,
  system_id        CHAR(36)     NOT NULL,
  uuid             VARCHAR(64)  NOT NULL,
  escrow_id        BIGINT       NOT NULL,
  reason           VARCHAR(300) NOT NULL,
  state            ENUM('pending','approved','ready','collected','failed','rejected') NOT NULL,
  requested_by     CHAR(36)     NOT NULL,
  recipient_public CHAR(44)     NOT NULL,
  recipient_secret_enc VARBINARY(255) NULL,
  sealed_result    TEXT         NULL,
  detail           VARCHAR(300) NOT NULL DEFAULT '',
  requested_at     DATETIME(6)  NOT NULL,
  approved_at      DATETIME(6)  NULL,
  collected_at     DATETIME(6)  NULL,
  rotate_at        DATETIME(6)  NULL,
  rotated_at       DATETIME(6)  NULL,
  KEY ix_disk_retrieval_state (state),
  CONSTRAINT fk_disk_retrieval_system FOREIGN KEY (system_id) REFERENCES systems(id),
  CONSTRAINT fk_disk_retrieval_escrow FOREIGN KEY (escrow_id) REFERENCES disk_escrow(id)
) ENGINE=InnoDB;

ALTER TABLE systems
  ADD COLUMN disk_rotation      BIGINT      NOT NULL DEFAULT 1,
  ADD COLUMN disks_reported_at  DATETIME(6) NULL,
  ADD COLUMN disk_tpm           TINYINT(1)  NULL,
  ADD COLUMN disk_initrd        VARCHAR(20) NULL;
