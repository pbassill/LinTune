-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Phase 5, part 2: remote support at the command line, through the relay.

-- Each support session: who opened it, on which system, for whom, why, and
-- for how long; its grant, as the signing service signed it; and what
-- happened. The client's token is held only as its SHA-256; the agent's is
-- held until the agent takes it, and then forgotten.
CREATE TABLE support_sessions (
  id                  CHAR(36)      NOT NULL PRIMARY KEY,
  tenant_id           CHAR(36)      NOT NULL,
  system_id           CHAR(36)      NOT NULL,
  kind                ENUM('ssh')   NOT NULL DEFAULT 'ssh',
  reason              VARCHAR(500)  NOT NULL,
  person              VARCHAR(200)  NOT NULL DEFAULT '',
  opened_by           CHAR(36)      NULL,
  opened_by_name      VARCHAR(64)   NOT NULL,
  minutes             INT           NOT NULL,
  relay               VARCHAR(260)  NOT NULL,
  state               ENUM('requested','granted','connected','ended','expired','failed') NOT NULL DEFAULT 'requested',
  agent_token         CHAR(64)      NULL,
  agent_token_sha256  CHAR(64)      NOT NULL,
  client_token_sha256 CHAR(64)      NOT NULL,
  grant_json          MEDIUMTEXT    NULL,
  requested_at        DATETIME(6)   NOT NULL,
  granted_at          DATETIME(6)   NULL,
  accepted_at         DATETIME(6)   NULL,
  connected_at        DATETIME(6)   NULL,
  ended_at            DATETIME(6)   NULL,
  not_after           DATETIME(6)   NULL,
  ended_by            VARCHAR(64)   NULL,
  bytes_to_system     BIGINT        NULL,
  bytes_from_system   BIGINT        NULL,
  detail              VARCHAR(500)  NOT NULL DEFAULT '',
  KEY ix_support_system (system_id, state),
  KEY ix_support_state (state),
  CONSTRAINT fk_support_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id),
  CONSTRAINT fk_support_system FOREIGN KEY (system_id) REFERENCES systems(id)
) ENGINE=InnoDB;
