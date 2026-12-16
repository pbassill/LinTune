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

-- Added by migration 0003: observe mode, events, notifications, backups and drills.
GRANT SELECT, UPDATE ON lintune.events TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.notification_rules TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT ON lintune.notification_deliveries TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.backups TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.restore_drills TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE ON lintune.events TO 'lintune_worker'@'localhost';
GRANT SELECT, UPDATE ON lintune.notification_rules TO 'lintune_worker'@'localhost';
GRANT SELECT, INSERT ON lintune.event_notifications TO 'lintune_worker'@'localhost';
GRANT SELECT, INSERT, UPDATE ON lintune.notification_deliveries TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.backups TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.restore_drills TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.reports TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.audit_log TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.audit_head TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.admins TO 'lintune_worker'@'localhost';
FLUSH PRIVILEGES;

-- Added by migration 0004: identity.
GRANT SELECT, UPDATE ON lintune.tenants TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT ON lintune.id_allocations TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE ON lintune.users TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.user_groups TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, DELETE ON lintune.user_group_members TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.sudo_roles TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, DELETE ON lintune.grants TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE ON lintune.approvals TO 'lintune_console'@'localhost';
GRANT SELECT, UPDATE ON lintune.user_ssh_keys TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.ssh_certificates TO 'lintune_console'@'localhost';
GRANT SELECT, DELETE ON lintune.portal_sessions TO 'lintune_console'@'localhost';
GRANT DELETE ON lintune.user_recovery_codes TO 'lintune_console'@'localhost';
GRANT INSERT ON lintune.mail_outbox TO 'lintune_console'@'localhost';

GRANT SELECT ON lintune.users TO 'lintune_worker'@'localhost';
GRANT UPDATE (status, status_reason, deleted_at, removed_at, last_login_at) ON lintune.users TO 'lintune_worker'@'localhost';
GRANT SELECT, DELETE ON lintune.portal_sessions TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.user_groups TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.user_group_members TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.sudo_roles TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.grants TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.group_members TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.system_groups TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.system_facts TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.user_ssh_keys TO 'lintune_worker'@'localhost';
GRANT SELECT, UPDATE ON lintune.ssh_certificates TO 'lintune_worker'@'localhost';
GRANT SELECT, UPDATE ON lintune.mail_outbox TO 'lintune_worker'@'localhost';
GRANT INSERT ON lintune.audit_log TO 'lintune_worker'@'localhost';
GRANT UPDATE ON lintune.audit_head TO 'lintune_worker'@'localhost';

-- The self-service portal: one person's own record, and nothing else.
GRANT SELECT ON lintune.tenants TO 'lintune_portal'@'localhost';
-- So that people can see which user groups they are in.
GRANT SELECT ON lintune.user_groups TO 'lintune_portal'@'localhost';
GRANT SELECT ON lintune.user_group_members TO 'lintune_portal'@'localhost';
GRANT SELECT ON lintune.users TO 'lintune_portal'@'localhost';
GRANT UPDATE (password_hash, password_changed_at, totp_secret_enc, totp_last_counter, enrolment_code_hash, enrolment_expires_at,
              failed_attempts, locked_until, status, last_portal_at) ON lintune.users TO 'lintune_portal'@'localhost';
-- A password change must reach the systems: the portal may ask for new
-- manifests, and nothing else about systems.
GRANT SELECT (id, tenant_id, status, mode, desired_generation), UPDATE (desired_generation) ON lintune.systems TO 'lintune_portal'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.portal_sessions TO 'lintune_portal'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.user_recovery_codes TO 'lintune_portal'@'localhost';
GRANT SELECT, INSERT ON lintune.user_ssh_keys TO 'lintune_portal'@'localhost';
GRANT UPDATE (revoked_at) ON lintune.user_ssh_keys TO 'lintune_portal'@'localhost';
GRANT SELECT, INSERT ON lintune.ssh_certificates TO 'lintune_portal'@'localhost';
GRANT INSERT ON lintune.mail_outbox TO 'lintune_portal'@'localhost';
GRANT SELECT, INSERT ON lintune.audit_log TO 'lintune_portal'@'localhost';
GRANT SELECT, UPDATE ON lintune.audit_head TO 'lintune_portal'@'localhost';
FLUSH PRIVILEGES;

-- Added by migration 0005: security keys, WebAuthn and break-glass escrow.
GRANT SELECT, INSERT, UPDATE ON lintune.security_keys TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE ON lintune.webauthn_credentials TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, DELETE ON lintune.webauthn_challenges TO 'lintune_console'@'localhost';
GRANT SELECT, UPDATE ON lintune.u2f_credentials TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE ON lintune.login_bypasses TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.breakglass_escrow TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE ON lintune.breakglass_retrievals TO 'lintune_console'@'localhost';
GRANT UPDATE (lease_days) ON lintune.system_groups TO 'lintune_console'@'localhost';

GRANT SELECT, INSERT ON lintune.breakglass_escrow TO 'lintune_agent'@'localhost';

GRANT SELECT, UPDATE ON lintune.security_keys TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.u2f_credentials TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.webauthn_credentials TO 'lintune_worker'@'localhost';
GRANT SELECT, UPDATE ON lintune.login_bypasses TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.breakglass_escrow TO 'lintune_worker'@'localhost';
GRANT SELECT, UPDATE ON lintune.breakglass_retrievals TO 'lintune_worker'@'localhost';
GRANT DELETE ON lintune.webauthn_challenges TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.webauthn_challenges TO 'lintune_worker'@'localhost';

-- The portal: a person's own keys and credentials.
GRANT SELECT ON lintune.security_keys TO 'lintune_portal'@'localhost';
GRANT UPDATE (status, status_reason, status_changed_at, otp_counter) ON lintune.security_keys TO 'lintune_portal'@'localhost';
GRANT SELECT, INSERT, UPDATE ON lintune.webauthn_credentials TO 'lintune_portal'@'localhost';
GRANT SELECT, INSERT, DELETE ON lintune.webauthn_challenges TO 'lintune_portal'@'localhost';
GRANT SELECT, INSERT, UPDATE ON lintune.u2f_credentials TO 'lintune_portal'@'localhost';
FLUSH PRIVILEGES;

-- Added by migration 0006: repositories, the application catalogue and assignments.
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.repositories TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.applications TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.app_assignments TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.app_self_installs TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.self_service TO 'lintune_console'@'localhost';

GRANT SELECT ON lintune.repositories TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.applications TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.app_assignments TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.app_self_installs TO 'lintune_worker'@'localhost';
GRANT SELECT, INSERT, DELETE ON lintune.self_service TO 'lintune_worker'@'localhost';

-- The portal: what a person may install for themselves, and their choices.
GRANT SELECT (id, tenant_id, name, publisher, description, kind) ON lintune.applications TO 'lintune_portal'@'localhost';
GRANT SELECT ON lintune.self_service TO 'lintune_portal'@'localhost';
GRANT SELECT, INSERT, UPDATE ON lintune.app_self_installs TO 'lintune_portal'@'localhost';
FLUSH PRIVILEGES;

-- Added by migration 0007: daily patching.
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.patch_policies TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.patch_assignments TO 'lintune_console'@'localhost';
GRANT SELECT, UPDATE ON lintune.patch_snapshots TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.patch_runs TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE ON lintune.expedited_updates TO 'lintune_console'@'localhost';

GRANT SELECT, INSERT ON lintune.patch_runs TO 'lintune_agent'@'localhost';

GRANT SELECT ON lintune.patch_policies TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.patch_assignments TO 'lintune_worker'@'localhost';
GRANT SELECT, INSERT, UPDATE ON lintune.patch_snapshots TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.patch_runs TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.expedited_updates TO 'lintune_worker'@'localhost';

-- Added by migration 0008: advisory data, vulnerabilities, end of support and staged rollout.
-- The worker imports advisory data and keeps each system's vulnerabilities.
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.advisories TO 'lintune_worker'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.advisory_packages TO 'lintune_worker'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.advisory_notices TO 'lintune_worker'@'localhost';
GRANT SELECT, INSERT, UPDATE ON lintune.advisory_feeds TO 'lintune_worker'@'localhost';
GRANT SELECT, INSERT, UPDATE ON lintune.system_vulnerabilities TO 'lintune_worker'@'localhost';
GRANT SELECT, INSERT, UPDATE ON lintune.lifecycle TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.system_packages TO 'lintune_worker'@'localhost';
GRANT UPDATE (advisories_notified_at) ON lintune.tenants TO 'lintune_worker'@'localhost';
GRANT UPDATE (rollout_state, rollout_since, rollout_detail) ON lintune.app_assignments TO 'lintune_worker'@'localhost';

GRANT SELECT ON lintune.advisories TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.advisory_packages TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.advisory_notices TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.advisory_feeds TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.system_vulnerabilities TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.lifecycle TO 'lintune_console'@'localhost';

-- Added by migration 0009: operating system configuration.
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.config_profiles TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT ON lintune.config_revisions TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.config_assignments TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.system_settings TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.config_events TO 'lintune_console'@'localhost';
-- The agent API records what each agent reports.
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.system_settings TO 'lintune_agent'@'localhost';
GRANT SELECT, INSERT ON lintune.config_events TO 'lintune_agent'@'localhost';
-- The worker compiles manifests from the profiles and raises the alerts.
GRANT SELECT ON lintune.config_profiles TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.config_revisions TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.config_assignments TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.system_settings TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.config_events TO 'lintune_worker'@'localhost';
-- Added by migration 0010: the standard configurations and exceptions.
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.standard_assignments TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE ON lintune.config_exceptions TO 'lintune_console'@'localhost';
-- The worker compiles manifests from them, and ends exceptions that expire.
GRANT SELECT ON lintune.standard_assignments TO 'lintune_worker'@'localhost';
GRANT SELECT, UPDATE ON lintune.config_exceptions TO 'lintune_worker'@'localhost';
-- It tells each owner by mail before an exception they own ends.
GRANT INSERT ON lintune.mail_outbox TO 'lintune_worker'@'localhost';
-- Added by migration 0011: managed disk encryption.
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.disk_policies TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.disk_assignments TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.system_volumes TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.system_unencrypted TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.disk_events TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.disk_escrow TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE ON lintune.disk_retrievals TO 'lintune_console'@'localhost';
-- The agent API records what agents report, and the recovery keys they deposit.
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.system_volumes TO 'lintune_agent'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.system_unencrypted TO 'lintune_agent'@'localhost';
GRANT SELECT, INSERT ON lintune.disk_events TO 'lintune_agent'@'localhost';
GRANT SELECT, INSERT ON lintune.disk_escrow TO 'lintune_agent'@'localhost';
-- The worker compiles manifests, opens approved retrievals and raises alerts.
GRANT SELECT ON lintune.disk_policies TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.disk_assignments TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.system_volumes TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.system_unencrypted TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.disk_events TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.disk_escrow TO 'lintune_worker'@'localhost';
GRANT SELECT, UPDATE ON lintune.disk_retrievals TO 'lintune_worker'@'localhost';

-- Added by migration 0012: application configuration.
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.appcfg_profiles TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT ON lintune.appcfg_revisions TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.appcfg_assignments TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.appcfg_variables TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.system_appcfg TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.appcfg_events TO 'lintune_console'@'localhost';
-- The agent API records what agents report, and each system's key.
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.system_appcfg TO 'lintune_agent'@'localhost';
GRANT SELECT, INSERT ON lintune.appcfg_events TO 'lintune_agent'@'localhost';
-- The worker compiles manifests, sealing secrets again for each system, and
-- raises alerts.
GRANT SELECT ON lintune.appcfg_profiles TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.appcfg_revisions TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.appcfg_assignments TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.appcfg_variables TO 'lintune_worker'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.appcfg_secret_copies TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.system_appcfg TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.appcfg_events TO 'lintune_worker'@'localhost';

-- Added by migration 0013: remote support.
GRANT SELECT, INSERT, UPDATE ON lintune.support_sessions TO 'lintune_console'@'localhost';
-- The agent API gives the agent its grant and token, and records what happened.
GRANT SELECT, UPDATE ON lintune.support_sessions TO 'lintune_agent'@'localhost';
-- The worker has the signing service sign each grant, and ends expired sessions.
GRANT SELECT, UPDATE ON lintune.support_sessions TO 'lintune_worker'@'localhost';
FLUSH PRIVILEGES;

-- Added by migration 0014: print queues.
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.printers TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.printer_assignments TO 'lintune_console'@'localhost';
-- The worker compiles the queues into each system's manifest.
GRANT SELECT ON lintune.printers TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.printer_assignments TO 'lintune_worker'@'localhost';
FLUSH PRIVILEGES;

-- Version 0.17.0, no migration: the desktop companion. The agent API answers
-- people's requests to install or remove what they are offered, through
-- their system, and returns what each person on the system is offered.
GRANT SELECT (id, tenant_id, username, status, deleted_at) ON lintune.users TO 'lintune_agent'@'localhost';
GRANT SELECT ON lintune.self_service TO 'lintune_agent'@'localhost';
GRANT SELECT (id, tenant_id, name, publisher, description, kind) ON lintune.applications TO 'lintune_agent'@'localhost';
GRANT SELECT, INSERT, UPDATE ON lintune.app_self_installs TO 'lintune_agent'@'localhost';
FLUSH PRIVILEGES;

-- Added by migration 0015 (0.18.0): requests for help from the desktop
-- companion, and security keys enrolled from it. The agent API records them
-- for a person with an account on the system; the console answers requests
-- for help; the portal confirms or sets aside keys; the worker raises alerts
-- and expires enrolments not confirmed in time.
GRANT SELECT (id, tenant_id, username, status, deleted_at, kind, display_name) ON lintune.users TO 'lintune_agent'@'localhost';
GRANT SELECT (id, tenant_id, kind) ON lintune.system_groups TO 'lintune_agent'@'localhost';
GRANT SELECT ON lintune.group_members TO 'lintune_agent'@'localhost';
GRANT SELECT (tenant_id, user_group_id, system_group_id) ON lintune.grants TO 'lintune_agent'@'localhost';
GRANT SELECT ON lintune.user_group_members TO 'lintune_agent'@'localhost';
GRANT SELECT (credential_hash) ON lintune.u2f_credentials TO 'lintune_agent'@'localhost';
GRANT SELECT, INSERT ON lintune.help_requests TO 'lintune_agent'@'localhost';
GRANT SELECT, INSERT ON lintune.u2f_enrolments TO 'lintune_agent'@'localhost';
GRANT SELECT, UPDATE ON lintune.help_requests TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.u2f_enrolments TO 'lintune_console'@'localhost';
GRANT SELECT, UPDATE ON lintune.u2f_enrolments TO 'lintune_portal'@'localhost';
GRANT SELECT ON lintune.help_requests TO 'lintune_worker'@'localhost';
GRANT SELECT, UPDATE ON lintune.u2f_enrolments TO 'lintune_worker'@'localhost';
FLUSH PRIVILEGES;

-- Added by migration 0017 (0.20.0): recording of sessions. The console
-- chooses the groups recorded and plays recordings back; the worker compiles
-- the policy, takes in what the recorder received, and removes recordings
-- past their time. Nothing changes a recording once taken in.
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.recording_groups TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.session_recordings TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.recording_groups TO 'lintune_worker'@'localhost';
GRANT SELECT, INSERT, DELETE ON lintune.session_recordings TO 'lintune_worker'@'localhost';
FLUSH PRIVILEGES;

-- Added by migration 0018 (0.21.0): session profiles, login and logout
-- scripts and what the session helper reports. The console keeps profiles
-- and scripts and approves revisions; the worker compiles them for
-- workstations; the agent API records what each person's helper reports.
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.session_profiles TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune.session_profile_assignments TO 'lintune_console'@'localhost';
GRANT SELECT, INSERT, UPDATE ON lintune.session_scripts TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.session_runs TO 'lintune_console'@'localhost';
GRANT SELECT ON lintune.session_profiles TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.session_profile_assignments TO 'lintune_worker'@'localhost';
GRANT SELECT ON lintune.session_scripts TO 'lintune_worker'@'localhost';
GRANT SELECT, DELETE ON lintune.session_runs TO 'lintune_worker'@'localhost';
GRANT INSERT ON lintune.session_runs TO 'lintune_agent'@'localhost';
FLUSH PRIVILEGES;
