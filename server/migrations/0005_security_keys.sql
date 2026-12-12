-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Phase 2, part 2: security keys, WebAuthn, pam_u2f credentials, sign-in
-- bypasses, the break-glass escrow, account leases and end dates.

ALTER TABLE tenants
  ADD COLUMN security_keys_required TINYINT(1) NOT NULL DEFAULT 0,
  ADD COLUMN min_key_firmware VARCHAR(16) NOT NULL DEFAULT '5.7.0',
  ADD COLUMN breakglass_rotate_hours INT NOT NULL DEFAULT 4;

ALTER TABLE system_groups ADD COLUMN lease_days INT NULL;
ALTER TABLE systems
  ADD COLUMN breakglass_rotation BIGINT NOT NULL DEFAULT 1,
  ADD COLUMN breakglass_last_login DATETIME(6) NULL;
ALTER TABLE users ADD COLUMN expires_on DATE NULL;

-- The register of security keys: what each is, who holds it, and its state.
CREATE TABLE security_keys (
  id                CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id         CHAR(36)     NOT NULL,
  serial            VARCHAR(20)  NOT NULL,
  model             VARCHAR(80)  NOT NULL,
  firmware          VARCHAR(16)  NOT NULL,
  user_id           CHAR(36)     NULL,
  status            ENUM('stock','issued','lost','returned','destroyed') NOT NULL,
  status_reason     VARCHAR(200) NOT NULL DEFAULT '',
  attested          TINYINT(1)   NOT NULL DEFAULT 0,
  attestation_subject VARCHAR(255) NOT NULL DEFAULT '',
  aaguid            CHAR(36)     NULL,
  otp_public_id     CHAR(12)     NULL,
  otp_sealed        VARBINARY(512) NULL,
  otp_counter       INT          NOT NULL DEFAULT -1,
  issued_at         DATETIME(6)  NULL,
  issued_by         CHAR(36)     NULL,
  status_changed_at DATETIME(6)  NOT NULL,
  created_at        DATETIME(6)  NOT NULL,
  UNIQUE KEY uq_key_serial (tenant_id, serial),
  UNIQUE KEY uq_key_otp (otp_public_id),
  KEY ix_key_user (user_id),
  CONSTRAINT fk_key_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id),
  CONSTRAINT fk_key_user FOREIGN KEY (user_id) REFERENCES users(id)
) ENGINE=InnoDB;

-- WebAuthn credentials of console administrators and of people in the portal.
CREATE TABLE webauthn_credentials (
  id              CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id       CHAR(36)     NOT NULL,
  owner_type      ENUM('admin','user') NOT NULL,
  owner_id        CHAR(36)     NOT NULL,
  rp_id           VARCHAR(253) NOT NULL,
  credential_id   VARCHAR(1400) NOT NULL,
  credential_hash CHAR(64)     NOT NULL,
  public_key      TEXT         NOT NULL,
  alg             INT          NOT NULL,
  sign_count      BIGINT       NOT NULL DEFAULT 0,
  aaguid          CHAR(36)     NULL,
  attested        TINYINT(1)   NOT NULL DEFAULT 0,
  security_key_id CHAR(36)     NULL,
  label           VARCHAR(100) NOT NULL DEFAULT '',
  created_at      DATETIME(6)  NOT NULL,
  last_used_at    DATETIME(6)  NULL,
  revoked_at      DATETIME(6)  NULL,
  UNIQUE KEY uq_webauthn_cred (credential_hash),
  KEY ix_webauthn_owner (owner_type, owner_id),
  CONSTRAINT fk_webauthn_key FOREIGN KEY (security_key_id) REFERENCES security_keys(id)
) ENGINE=InnoDB;

-- One challenge per ceremony, used once.
CREATE TABLE webauthn_challenges (
  challenge_hash CHAR(64)    NOT NULL PRIMARY KEY,
  purpose        VARCHAR(32) NOT NULL,
  owner_type     ENUM('admin','user') NOT NULL,
  owner_id       CHAR(36)    NOT NULL,
  expires_at     DATETIME(6) NOT NULL,
  KEY ix_challenge_owner (owner_type, owner_id)
) ENGINE=InnoDB;

-- pam_u2f credentials: the public parts only, as pamu2fcfg writes them.
CREATE TABLE u2f_credentials (
  id              CHAR(36)     NOT NULL PRIMARY KEY,
  user_id         CHAR(36)     NOT NULL,
  security_key_id CHAR(36)     NULL,
  credential      VARCHAR(2100) NOT NULL,
  credential_hash CHAR(64)     NOT NULL,
  label           VARCHAR(100) NOT NULL DEFAULT '',
  created_at      DATETIME(6)  NOT NULL,
  revoked_at      DATETIME(6)  NULL,
  UNIQUE KEY uq_u2f_cred (credential_hash),
  KEY ix_u2f_user (user_id),
  CONSTRAINT fk_u2f_user FOREIGN KEY (user_id) REFERENCES users(id),
  CONSTRAINT fk_u2f_key FOREIGN KEY (security_key_id) REFERENCES security_keys(id)
) ENGINE=InnoDB;

ALTER TABLE user_ssh_keys ADD COLUMN security_key_id CHAR(36) NULL,
  ADD CONSTRAINT fk_sshkey_seckey FOREIGN KEY (security_key_id) REFERENCES security_keys(id);

-- Permission to sign in without a security key on one system, for a day at
-- most, given with a second administrator's approval.
CREATE TABLE login_bypasses (
  id          CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id   CHAR(36)     NOT NULL,
  user_id     CHAR(36)     NOT NULL,
  system_id   CHAR(36)     NOT NULL,
  reason      VARCHAR(200) NOT NULL,
  starts_at   DATETIME(6)  NOT NULL,
  expires_at  DATETIME(6)  NOT NULL,
  ended_at    DATETIME(6)  NULL,
  created_by  CHAR(36)     NOT NULL,
  KEY ix_bypass_system (system_id, expires_at),
  CONSTRAINT fk_bypass_user FOREIGN KEY (user_id) REFERENCES users(id),
  CONSTRAINT fk_bypass_system FOREIGN KEY (system_id) REFERENCES systems(id)
) ENGINE=InnoDB;

-- Break-glass passwords, sealed on each system to the tenant's escrow key.
CREATE TABLE breakglass_escrow (
  id           BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
  system_id    CHAR(36)     NOT NULL,
  rotation     BIGINT       NOT NULL,
  sealed       TEXT         NOT NULL,
  made_at      DATETIME(6)  NOT NULL,
  deposited_at DATETIME(6)  NOT NULL,
  KEY ix_escrow_system (system_id, id),
  CONSTRAINT fk_escrow_system FOREIGN KEY (system_id) REFERENCES systems(id)
) ENGINE=InnoDB;

-- Each retrieval: asked for, approved by a second administrator, opened by
-- the signer for a one-time key, shown once, and followed by a rotation.
CREATE TABLE breakglass_retrievals (
  id               CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id        CHAR(36)     NOT NULL,
  system_id        CHAR(36)     NOT NULL,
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
  KEY ix_retrieval_state (state),
  CONSTRAINT fk_retrieval_system FOREIGN KEY (system_id) REFERENCES systems(id),
  CONSTRAINT fk_retrieval_escrow FOREIGN KEY (escrow_id) REFERENCES breakglass_escrow(id)
) ENGINE=InnoDB;
