-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Phase 5, part 8: attended support at a person's desktop.

-- A desktop session is for one person's screen on one workstation, named by
-- their account. Nothing is shared until they allow it in the desktop
-- companion, which records their answer here: asking while the ask waits,
-- view once they allow viewing, control once they also let the sysadmin
-- take control, and refused if they decline. The companion makes a
-- certificate and credentials for the remote desktop service for this
-- session alone; the agent reports the port, the certificate's fingerprint
-- and the user name, and the password sealed to a public key the console
-- stored on the session when it opened it, so that only the console can
-- read it. The password is forgotten when the session ends.
ALTER TABLE support_sessions
  MODIFY kind ENUM('ssh','desktop') NOT NULL DEFAULT 'ssh',
  ADD COLUMN account             VARCHAR(32)   NULL AFTER person,
  ADD COLUMN consent             ENUM('asking','view','control','refused') NULL AFTER state,
  ADD COLUMN consent_at          DATETIME(6)   NULL AFTER consent,
  ADD COLUMN control_at          DATETIME(6)   NULL AFTER consent_at,
  ADD COLUMN rdp_port            INT           NULL,
  ADD COLUMN rdp_fingerprint     CHAR(95)      NULL,
  ADD COLUMN rdp_username        VARCHAR(32)   NULL,
  ADD COLUMN rdp_password_sealed VARBINARY(255) NULL,
  ADD COLUMN rdp_box_public      BINARY(32)    NULL;
