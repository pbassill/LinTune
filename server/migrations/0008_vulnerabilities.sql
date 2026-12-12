-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Phase 3, part 3: advisory data, vulnerabilities, end of support, firmware
-- and the staged rollout of applications.

-- The source package each installed package was built from: advisories name
-- source packages.
ALTER TABLE system_packages
  ADD COLUMN source         VARCHAR(255) NULL,
  ADD COLUMN source_version VARCHAR(255) NULL,
  ADD KEY ix_pkg_source (source);

-- One row per CVE, from Ubuntu's OSV data, with CISA's catalogue of known
-- exploited vulnerabilities and the EPSS estimate joined in.
CREATE TABLE advisories (
  id               VARCHAR(32)   NOT NULL PRIMARY KEY,
  summary          VARCHAR(500)  NOT NULL DEFAULT '',
  priority         ENUM('critical','high','medium','low','negligible','unknown') NOT NULL DEFAULT 'unknown',
  cvss             DECIMAL(3,1)  NULL,
  cvss_vector      VARCHAR(200)  NULL,
  published        DATETIME(6)   NULL,
  modified         DATETIME(6)   NULL,
  kev              TINYINT(1)    NOT NULL DEFAULT 0,
  kev_added        DATE          NULL,
  kev_ransomware   TINYINT(1)    NOT NULL DEFAULT 0,
  kev_flagged_at   DATETIME(6)   NULL,
  epss             DECIMAL(6,5)  NULL,
  epss_percentile  DECIMAL(6,5)  NULL,
  first_imported_at DATETIME(6)  NOT NULL,
  imported_at      DATETIME(6)   NOT NULL,
  KEY ix_adv_kev (kev),
  KEY ix_adv_first (first_imported_at)
) ENGINE=InnoDB;

-- Which source packages a CVE affects in each release, and the first fixed
-- version: free, or only under subscription (Ubuntu Pro). No fixed version
-- means no fix has been published.
CREATE TABLE advisory_packages (
  release_id   VARCHAR(8)    NOT NULL,
  source       VARCHAR(255)  NOT NULL,
  advisory_id  VARCHAR(32)   NOT NULL,
  introduced   VARCHAR(255)  NOT NULL DEFAULT '0',
  fixed        VARCHAR(255)  NULL,
  pro_fixed    VARCHAR(255)  NULL,
  fixed_at     DATETIME(6)   NULL,
  notices      VARCHAR(255)  NULL,
  PRIMARY KEY (release_id, source, advisory_id),
  KEY ix_advpkg_adv (advisory_id)
) ENGINE=InnoDB;

-- The security notices (USNs) that published each fix, and when.
CREATE TABLE advisory_notices (
  notice_id    VARCHAR(20)   NOT NULL,
  advisory_id  VARCHAR(32)   NOT NULL,
  release_id   VARCHAR(8)    NOT NULL,
  source       VARCHAR(255)  NOT NULL,
  published    DATETIME(6)   NOT NULL,
  PRIMARY KEY (notice_id, advisory_id, release_id, source),
  KEY ix_notice_adv (advisory_id, release_id, source)
) ENGINE=InnoDB;

-- The state of each data feed.
CREATE TABLE advisory_feeds (
  name          VARCHAR(32)   NOT NULL PRIMARY KEY,
  location      VARCHAR(500)  NOT NULL,
  fetched_at    DATETIME(6)   NULL,
  last_modified VARCHAR(64)   NULL,
  watermark     BIGINT        NOT NULL DEFAULT 0,
  releases      VARCHAR(200)  NULL,
  imported_at   DATETIME(6)   NULL,
  records       INT           NOT NULL DEFAULT 0,
  status        ENUM('ok','failed','never') NOT NULL DEFAULT 'never',
  detail        VARCHAR(500)  NULL
) ENGINE=InnoDB;

-- What each system is exposed to, kept by the worker. A row stays when the
-- flaw is gone, with the time it was resolved, so that the time from an
-- available fix to a running one can be measured.
CREATE TABLE system_vulnerabilities (
  system_id    CHAR(36)      NOT NULL,
  advisory_id  VARCHAR(32)   NOT NULL,
  source       VARCHAR(255)  NOT NULL,
  installed    VARCHAR(255)  NOT NULL,
  fixed        VARCHAR(255)  NULL,
  fix          ENUM('available','subscription','none') NOT NULL,
  exposed      TINYINT(1)    NOT NULL DEFAULT 0,
  first_seen   DATETIME(6)   NOT NULL,
  fix_since    DATETIME(6)   NULL,
  last_seen    DATETIME(6)   NOT NULL,
  resolved_at  DATETIME(6)   NULL,
  PRIMARY KEY (system_id, advisory_id, source),
  KEY ix_sv_adv (advisory_id),
  KEY ix_sv_open (system_id, resolved_at),
  CONSTRAINT fk_sv_system FOREIGN KEY (system_id) REFERENCES systems(id)
) ENGINE=InnoDB;

-- restart_urgent: a restart is pending and the running kernel has a critical
-- flaw, or one known to be exploited, that the installed kernel fixes.
ALTER TABLE systems
  ADD COLUMN vulns_matched_at DATETIME(6) NULL,
  ADD COLUMN restart_urgent TINYINT(1) NOT NULL DEFAULT 0;

-- The time allowed to apply an available fix, by severity, and the moment up
-- to which new advisories have been notified.
ALTER TABLE tenants
  ADD COLUMN vuln_days_critical SMALLINT NOT NULL DEFAULT 14,
  ADD COLUMN vuln_days_high     SMALLINT NOT NULL DEFAULT 14,
  ADD COLUMN vuln_days_medium   SMALLINT NOT NULL DEFAULT 30,
  ADD COLUMN vuln_days_low      SMALLINT NOT NULL DEFAULT 90,
  ADD COLUMN advisories_notified_at DATETIME(6) NULL;

-- Published end-of-support dates, for Ubuntu releases and widely used
-- software outside the archive.
CREATE TABLE lifecycle (
  product     VARCHAR(32)  NOT NULL,
  cycle       VARCHAR(16)  NOT NULL,
  eol         DATE         NULL,
  latest      VARCHAR(32)  NOT NULL DEFAULT '',
  updated_at  DATETIME(6)  NOT NULL,
  PRIMARY KEY (product, cycle)
) ENGINE=InnoDB;

-- Firmware updates are applied in the patching window unless a policy says not.
ALTER TABLE patch_policies
  ADD COLUMN firmware TINYINT(1) NOT NULL DEFAULT 1;

-- Staged rollout of an application: the pilot ring first, then the rest once
-- the pilots have installed it, in each system's maintenance window.
ALTER TABLE app_assignments
  ADD COLUMN rollout        ENUM('immediate','staged') NOT NULL DEFAULT 'immediate',
  ADD COLUMN rollout_state  ENUM('pilot','released','halted') NULL,
  ADD COLUMN rollout_since  DATETIME(6) NULL,
  ADD COLUMN rollout_detail VARCHAR(500) NULL;

ALTER TABLE patch_runs
  ADD COLUMN firmware SMALLINT NOT NULL DEFAULT 0;
