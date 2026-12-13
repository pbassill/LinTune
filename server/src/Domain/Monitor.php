<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\Signer;
use LinTune\Core\Util;
use LinTune\Core\Valkey;
use PDO;

/**
 * The worker's watch over the estate and over LinTune itself. Each check
 * raises the events whose conditions hold and clears those that no longer do.
 * It also measures what the metrics endpoint publishes.
 */
final class Monitor
{
    public const KEYCERT_WARN_DAYS = 21;
    public const KEYCERT_CRITICAL_DAYS = 7;
    public const BACKUP_MAX_HOURS = 36;
    public const DRILL_MAX_DAYS = 35;

    private Events $events;

    public function __construct(private PDO $db, private Signer $signer)
    {
        $this->events = new Events($db);
    }

    /** Runs every check; returns the measurements for the worker heartbeat. */
    public function run(): array
    {
        $tenants = $this->db->query('SELECT id, slug FROM tenants')->fetchAll(PDO::FETCH_KEY_PAIR);
        $m = ['signer' => false, 'keycerts' => []];
        $cas = [];
        $escrow = [];

        // The signing service: reachable, how quickly, and its key certificates.
        $t0 = microtime(true);
        try {
            $head = $this->signer->logHead();
            $m['signer'] = true;
            $m['signing_log_entries'] = (int) ($head['count'] ?? 0);
            $m['signer_latency_seconds'] = round(microtime(true) - $t0, 4);
            $trust = $this->signer->trust();
            $cas = (array) ($trust['ssh_user_cas'] ?? []);
            $escrow = (array) ($trust['escrow_keys'] ?? []);
            // The console seals secrets to the secrets keys as they are
            // entered, and cannot ask the signing service for them itself.
            \LinTune\Core\Valkey::instance()->setex('signer:secrets_keys', 86400, json_encode((object) (array) ($trust['secrets_keys'] ?? [])));
            // The console cannot reach the signing service; it reads its
            // allow-lists from what the worker last saw.
            \LinTune\Core\Valkey::instance()->setex('signer:allow', 3600, json_encode([
                'repository_keys' => (array) ($trust['repository_keys'] ?? []), 'classic_snaps' => (array) ($trust['classic_snaps'] ?? [])]));
            foreach ((array) ($trust['keycerts'] ?? []) as $slug => $env) {
                $kc = json_decode((string) base64_decode((string) ($env['payload'] ?? ''), true), true);
                if (is_array($kc) && isset($kc['not_after'])) {
                    $m['keycerts'][$slug] = (new \DateTimeImmutable($kc['not_after']))->getTimestamp();
                }
            }
        } catch (\Throwable) {
        }

        $audit = $this->auditCheck();
        $m['audit_ok'] = $audit;
        $backupAt = $this->db->query('SELECT MAX(at) FROM backups')->fetchColumn();
        $drill = $this->db->query('SELECT at, ok FROM restore_drills ORDER BY id DESC LIMIT 1')->fetch();
        $lastGoodDrill = $this->db->query('SELECT MAX(at) FROM restore_drills WHERE ok = 1')->fetchColumn();
        $m['backup_at'] = $backupAt ? Util::fromSql($backupAt)->getTimestamp() : null;
        $m['drill_at'] = $drill ? Util::fromSql($drill['at'])->getTimestamp() : null;
        $m['drill_ok'] = $drill ? (int) $drill['ok'] === 1 : null;
        $now = time();
        // Inventory against advisory data: a few systems a minute, those
        // whose inventory or the data changed.
        try {
            $m['vulnerabilities_matched'] = Vulnerabilities::match($this->db);
        } catch (\Throwable $t) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            error_log('lintune vulnerability matching failed: ' . $t->getMessage());
        }

        foreach ($tenants as $tid => $slug) {
            $this->silentSystems($tid);
            $this->pendingSystems($tid);
            $this->refusals($tid);
            $this->keycert($tid, $slug, $m['keycerts'][$slug] ?? null, $now, $m['signer']);
            try {
                $m['identity'][$slug] = (new IdentityMonitor($this->db))->run($tid, isset($cas[$slug]) ? (string) $cas[$slug] : null,
                    isset($escrow[$slug]) ? (string) $escrow[$slug] : null);
            } catch (\Throwable $t) {
                if ($this->db->inTransaction()) {
                    $this->db->rollBack();
                }
                error_log('lintune identity checks for ' . $slug . ' failed: ' . $t->getMessage());
            }
            try {
                $p = Patching::cycle($this->db, $tid);
                Patching::watch($this->db, $tid);
                if ($p['taken'] !== null || $p['decided'] !== null) {
                    $m['patching'][$slug] = $p;
                }
            } catch (\Throwable $t) {
                if ($this->db->inTransaction()) {
                    $this->db->rollBack();
                }
                error_log('lintune patching for ' . $slug . ' failed: ' . $t->getMessage());
            }
            try {
                // Staged rollouts: decide, and recompile the systems whose
                // window has just opened with something released for them.
                $due = Applications::rollout($this->db, $tid, Patching::load($this->db, $tid));
                foreach (array_chunk($due, 500) as $chunk) {
                    $this->db->prepare('UPDATE systems SET desired_generation = desired_generation + 1 WHERE id IN (' . implode(',', array_fill(0, count($chunk), '?')) . ')')
                        ->execute($chunk);
                }
            } catch (\Throwable $t) {
                if ($this->db->inTransaction()) {
                    $this->db->rollBack();
                }
                error_log('lintune staged rollouts for ' . $slug . ' failed: ' . $t->getMessage());
            }
            try {
                Configuration::watch($this->db, $tid);
            } catch (\Throwable $t) {
                error_log('lintune configuration checks for ' . $slug . ' failed: ' . $t->getMessage());
            }
            try {
                Disks::watch($this->db, $tid);
            } catch (\Throwable $t) {
                error_log('lintune disk encryption checks for ' . $slug . ' failed: ' . $t->getMessage());
            }
            try {
                AppConfig::watch($this->db, $tid);
            } catch (\Throwable $t) {
                error_log('lintune application configuration checks for ' . $slug . ' failed: ' . $t->getMessage());
            }
            try {
                Standards::watch($this->db, $tid);
            } catch (\Throwable $t) {
                error_log('lintune exception expiry for ' . $slug . ' failed: ' . $t->getMessage());
            }
            try {
                Vulnerabilities::watch($this->db, $tid);
            } catch (\Throwable $t) {
                if ($this->db->inTransaction()) {
                    $this->db->rollBack();
                }
                error_log('lintune vulnerability checks for ' . $slug . ' failed: ' . $t->getMessage());
            }
            // Conditions of the installation are reported to every tenant.
            $this->condition($tid, 'audit.chain_broken', $audit === false, 'critical', 'The audit record no longer verifies: an entry has been changed or removed outside LinTune.');
            $this->condition($tid, 'backup.stale', $m['backup_at'] === null || $now - $m['backup_at'] > self::BACKUP_MAX_HOURS * 3600, 'warning',
                $m['backup_at'] === null ? 'No backup of LinTune has been recorded.' : 'The last backup of LinTune is more than ' . self::BACKUP_MAX_HOURS . ' hours old.');
            $this->condition($tid, 'drill.failed', $m['drill_ok'] === false, 'critical', 'The latest restore drill failed. A backup may not be restorable.');
            $this->condition($tid, 'drill.stale', $lastGoodDrill === null || $lastGoodDrill === false
                || $now - Util::fromSql($lastGoodDrill)->getTimestamp() > self::DRILL_MAX_DAYS * 86400, 'warning',
                'No successful restore drill in the last ' . self::DRILL_MAX_DAYS . ' days.');
        }
        return $m;
    }

    private function condition(string $tenant, string $type, bool $holds, string $severity, string $summary): void
    {
        if ($holds) {
            $this->events->raise($tenant, $type, $severity, 'lintune', 'lintune', $summary);
            $this->events->clearExcept($tenant, $type, ['lintune']);
        } else {
            $this->events->clearExcept($tenant, $type, []);
        }
    }

    private function silentSystems(string $tenant): void
    {
        $st = $this->db->prepare("SELECT id, hostname, class, status, last_seen_at FROM systems WHERE tenant_id = ? AND status = 'active'");
        $st->execute([$tenant]);
        $silent = [];
        foreach ($st as $s) {
            if (Estate::presence($s) === 'silent') {
                $silent[] = $s['id'];
                $this->events->raise($tenant, 'system.silent', 'warning', 'system', $s['id'],
                    ($s['hostname'] ?: $s['id']) . ' has not checked in since ' . substr((string) $s['last_seen_at'], 0, 16) . ' UTC',
                    ['hostname' => $s['hostname'], 'class' => $s['class']]);
            }
        }
        $this->events->clearExcept($tenant, 'system.silent', $silent);
    }

    private function pendingSystems(string $tenant): void
    {
        $st = $this->db->prepare("SELECT id, hostname FROM systems WHERE tenant_id = ? AND status = 'pending'");
        $st->execute([$tenant]);
        $ids = [];
        foreach ($st as $s) {
            $ids[] = $s['id'];
            $this->events->raise($tenant, 'system.pending', 'info', 'system', $s['id'], ($s['hostname'] ?: $s['id']) . ' is waiting for approval', ['hostname' => $s['hostname']]);
        }
        $this->events->clearExcept($tenant, 'system.pending', $ids);
    }

    /** An agent that refused or failed its latest manifest. */
    private function refusals(string $tenant): void
    {
        $st = $this->db->prepare("SELECT s.id, s.hostname, r.status, r.generation FROM systems s
                                  JOIN reports r ON r.id = (SELECT MAX(id) FROM reports WHERE system_id = s.id)
                                  WHERE s.tenant_id = ? AND s.status = 'active' AND r.status IN ('refused','failed')");
        $st->execute([$tenant]);
        $ids = [];
        foreach ($st as $s) {
            $ids[] = $s['id'];
            $this->events->raise($tenant, 'system.refused', 'warning', 'system', $s['id'],
                ($s['hostname'] ?: $s['id']) . ' ' . $s['status'] . ' generation ' . $s['generation'], ['generation' => (int) $s['generation']]);
        }
        $this->events->clearExcept($tenant, 'system.refused', $ids);
    }

    private function keycert(string $tenant, string $slug, ?int $notAfter, int $now, bool $signerUp): void
    {
        if (!$signerUp) {
            return; // nothing known; the health check reports the signer itself
        }
        if ($notAfter === null) {
            $this->events->raise($tenant, 'keycert.expiring', 'critical', 'tenant', $slug, 'The signing service holds no key certificate for tenant ' . $slug . '. No change can be signed.');
            return;
        }
        $days = intdiv($notAfter - $now, 86400);
        if ($days < self::KEYCERT_WARN_DAYS) {
            $this->events->raise($tenant, 'keycert.expiring', $days < self::KEYCERT_CRITICAL_DAYS ? 'critical' : 'warning', 'tenant', $slug,
                'The signing key certificate for tenant ' . $slug . ' expires in ' . max(0, $days) . ' days (' . gmdate('Y-m-d H:i', $notAfter)
                . ' UTC). Hold a key ceremony to endorse it again before then, or no change can be signed.', ['not_after' => gmdate('c', $notAfter)]);
        } else {
            $this->events->clearExcept($tenant, 'keycert.expiring', []);
        }
    }

    /** Verifies the audit chain at most hourly; returns the latest result, or null if never checked. */
    private function auditCheck(): ?bool
    {
        $v = Valkey::instance();
        $cached = $v->get('audit:verified');
        if ($cached !== null) {
            return $cached === '1';
        }
        [$ok] = Audit::verify($this->db);
        $v->setex('audit:verified', 3600, $ok ? '1' : '0');
        return $ok;
    }
}
