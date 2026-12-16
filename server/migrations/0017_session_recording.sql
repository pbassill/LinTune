-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Phase 5, part 9: recording of sessions on chosen groups of systems.

-- The system groups whose systems send what is done through sudo to the
-- recorder, and how: with keystrokes as well as output, and whether sudo
-- refuses privilege while the recorder cannot be reached. A system in more
-- than one such group takes the stricter of each.
CREATE TABLE recording_groups (
  tenant_id        CHAR(36)    NOT NULL,
  system_group_id  CHAR(36)    NOT NULL,
  record_input     TINYINT(1)  NOT NULL DEFAULT 0,
  strict           TINYINT(1)  NOT NULL DEFAULT 1,
  created_by       CHAR(36)    NULL,
  created_by_name  VARCHAR(64) NOT NULL,
  created_at       DATETIME(6) NOT NULL,
  PRIMARY KEY (tenant_id, system_group_id)
) ENGINE=InnoDB;

-- Each session the recorder received, once complete, taken in by the worker:
-- who ran what, on which system, as whom, when and for how long, and the
-- recording itself, the recorder's files for the session without the
-- environment of the person or the command, as a gzipped tar that sudoreplay
-- reads. The recorder's own files are removed once taken in.
CREATE TABLE session_recordings (
  id           CHAR(36)      NOT NULL PRIMARY KEY,
  tenant_id    CHAR(36)      NOT NULL,
  system_id    CHAR(36)      NOT NULL,
  hostname     VARCHAR(255)  NOT NULL,
  submit_user  VARCHAR(64)   NOT NULL,
  run_user     VARCHAR(64)   NOT NULL,
  command      VARCHAR(2000) NOT NULL,
  cwd          VARCHAR(500)  NOT NULL DEFAULT '',
  tty          VARCHAR(100)  NOT NULL DEFAULT '',
  started_at   DATETIME(6)   NOT NULL,
  duration_ms  BIGINT        NULL,
  exit_value   INT           NULL,
  lines        INT           NOT NULL DEFAULT 24,
  cols         INT           NOT NULL DEFAULT 80,
  has_input    TINYINT(1)    NOT NULL DEFAULT 0,
  complete     TINYINT(1)    NOT NULL DEFAULT 1,
  size_bytes   BIGINT        NOT NULL DEFAULT 0,
  data         LONGBLOB      NOT NULL,
  source       VARCHAR(500)  NOT NULL,
  imported_at  DATETIME(6)   NOT NULL,
  UNIQUE KEY session_recordings_source (source),
  KEY session_recordings_system (system_id, started_at),
  KEY session_recordings_tenant (tenant_id, started_at),
  CONSTRAINT session_recordings_system FOREIGN KEY (system_id) REFERENCES systems (id)
) ENGINE=InnoDB;
