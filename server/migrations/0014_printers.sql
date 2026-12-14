-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Phase 5, part 5: print queues.

-- A print queue as the tenant defines it once: the name CUPS gives it, what
-- people see of it, the printer's address, and its driver ("everywhere" for
-- a driverless printer, or a model name from a driver on the system).
CREATE TABLE printers (
  id           CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id    CHAR(36)     NOT NULL,
  name         VARCHAR(40)  NOT NULL,
  description  VARCHAR(127) NOT NULL DEFAULT '',
  location     VARCHAR(127) NOT NULL DEFAULT '',
  uri          VARCHAR(500) NOT NULL,
  driver       VARCHAR(200) NOT NULL DEFAULT 'everywhere',
  created_by   CHAR(36)     NULL,
  created_at   DATETIME(6)  NOT NULL,
  updated_at   DATETIME(6)  NOT NULL,
  UNIQUE KEY printers_name (tenant_id, name)
) ENGINE=InnoDB;

-- Where a queue is offered: every system of the tenant, a group or one
-- system; and whether it is the default printer there. The nearest default
-- wins: a system's own, then a group's, then the tenant's.
CREATE TABLE printer_assignments (
  id           CHAR(36)     NOT NULL PRIMARY KEY,
  tenant_id    CHAR(36)     NOT NULL,
  printer_id   CHAR(36)     NOT NULL,
  target_type  ENUM('tenant','group','system') NOT NULL,
  target_id    CHAR(36)     NULL,
  is_default   TINYINT(1)   NOT NULL DEFAULT 0,
  created_by   CHAR(36)     NULL,
  created_at   DATETIME(6)  NOT NULL,
  UNIQUE KEY printer_assignment (printer_id, target_type, target_id),
  KEY printer_assignments_tenant (tenant_id),
  CONSTRAINT printer_assignments_printer FOREIGN KEY (printer_id) REFERENCES printers (id) ON DELETE CASCADE
) ENGINE=InnoDB;
