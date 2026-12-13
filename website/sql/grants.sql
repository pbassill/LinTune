-- SPDX-License-Identifier: AGPL-3.0-or-later
-- The site's own account: the list's two tables and nothing else. Replace
-- the password before running, and put the same one in the configuration.
--   sudo mysql < sql/grants.sql
CREATE USER IF NOT EXISTS 'lintune_site'@'localhost' IDENTIFIED BY 'CHANGE-ME';
GRANT SELECT, INSERT, UPDATE, DELETE ON lintune_site.subscribers TO 'lintune_site'@'localhost';
GRANT SELECT, INSERT, DELETE ON lintune_site.rate_events TO 'lintune_site'@'localhost';
FLUSH PRIVILEGES;
