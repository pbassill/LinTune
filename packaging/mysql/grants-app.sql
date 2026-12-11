-- SPDX-License-Identifier: AGPL-3.0-or-later
--
-- Table privileges for the application accounts. Run after the schema has
-- been created by lintune-migrate, and again after each migration that adds
-- tables.

-- Console: reads everything it shows and changes what administrators change.
GRANT SELECT ON lintune.tenants TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE ON lintune.admins TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.admin_sessions TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.system_groups TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE ON lintune.enrolment_tokens TO 'lintune_console'@'localhost';
GRANT SELECT, UPDATE ON lintune.systems TO 'lintune_console'@'localhost';
GRANT SELECT, UPDATE ON lintune.system_certificates TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, DELETE ON lintune.group_members TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.system_facts TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.system_packages TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.manifests TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.reports TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT ON lintune.audit_log TO 'lintune_console'@'localhost';
GRANT SELECT, UPDATE ON lintune.audit_head TO 'lintune_console'@'localhost';

-- Agent API: enrolment, presence, inventory and results.
GRANT SELECT ON lintune.tenants TO 'lintune_agent'@'localhost';
GRANT SELECT, UPDATE ON lintune.enrolment_tokens TO 'lintune_agent'@'localhost';
GRANT SELECT, INSERT, UPDATE ON lintune.systems TO 'lintune_agent'@'localhost';
GRANT SELECT, INSERT ON lintune.system_certificates TO 'lintune_agent'@'localhost';
GRANT INSERT ON lintune.group_members TO 'lintune_agent'@'localhost';
GRANT SELECT, INSERT, UPDATE ON lintune.system_facts TO 'lintune_agent'@'localhost';
GRANT SELECT, INSERT, DELETE ON lintune.system_packages TO 'lintune_agent'@'localhost';
GRANT SELECT ON lintune.manifests TO 'lintune_agent'@'localhost';
GRANT INSERT ON lintune.reports TO 'lintune_agent'@'localhost';
GRANT SELECT, INSERT ON lintune.audit_log TO 'lintune_agent'@'localhost';
GRANT SELECT, UPDATE ON lintune.audit_head TO 'lintune_agent'@'localhost';

-- Worker: manifest compilation and housekeeping.
GRANT SELECT ON lintune.tenants TO 'lintune_worker'@'localhost';
GRANT SELECT, UPDATE ON lintune.systems TO 'lintune_worker'@'localhost';
GRANT SELECT, INSERT, DELETE ON lintune.manifests TO 'lintune_worker'@'localhost';
GRANT SELECT, DELETE ON lintune.admin_sessions TO 'lintune_worker'@'localhost';

FLUSH PRIVILEGES;

-- Added by migration 0002: asset records and labels.
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.assets TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.system_labels TO 'lintune_console'@'localhost';
GRANT SELECT, UPDATE ON lintune.assets TO 'lintune_agent'@'localhost';
FLUSH PRIVILEGES;
