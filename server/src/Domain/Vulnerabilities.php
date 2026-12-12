<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\Debver;
use LinTune\Core\HttpError;
use LinTune\Core\Util;
use PDO;

/**
 * Vulnerability management: every system's inventory matched against the
 * advisory data on the server, continuously and without scanning anything.
 * A flaw is matched against the source package of what is installed and,
 * for the kernel, of what is running, so that a fix counts only once the
 * fixed code runs. The match keeps resolved flaws, with when they were
 * resolved, to measure the time from an available fix to a running one.
 */
final class Vulnerabilities
{
    public const RANK = ['critical' => 0, 'high' => 1, 'medium' => 2, 'low' => 3, 'negligible' => 4, 'unknown' => 5];
    public const FIX = ['available' => 'Fix available', 'subscription' => 'Fix only under subscription', 'none' => 'No fix published'];
    /** A new advisory older than this is not announced: it was simply new to LinTune. */
    private const NOTIFY_DAYS = 30;
    private const KERNEL_PKG = '/^linux-(image|image-unsigned|modules|modules-extra|headers|tools|cloud-tools|buildinfo)-(\d+\.\d+\.\d+-\d+)/';

    public function __construct(private PDO $db, private string $tenantId)
    {
    }

    // --------------------------------------------------------------- match

    /** Matches the systems whose inventory or the advisory data changed. */
    public static function match(PDO $db, int $limit = 25): int
    {
        $osv = $db->query("SELECT imported_at FROM advisory_feeds WHERE name = 'osv' AND imported_at IS NOT NULL")->fetchColumn();
        if ($osv === false) {
            return 0;
        }
        $st = $db->prepare("SELECT id, tenant_id, os_version, kernel FROM systems
                            WHERE status = 'active' AND last_inventory_at IS NOT NULL
                              AND (vulns_matched_at IS NULL OR vulns_matched_at < last_inventory_at OR vulns_matched_at < ?)
                            ORDER BY vulns_matched_at IS NULL DESC, vulns_matched_at LIMIT " . max(1, $limit));
        $st->execute([$osv]);
        $n = 0;
        foreach ($st->fetchAll() as $s) {
            self::matchSystem($db, $s);
            $n++;
        }
        return $n;
    }

    /** The open flaws of one system, keyed advisory|source. */
    public static function evaluate(PDO $db, array $s, array $packages, array $facts): array
    {
        $release = (string) $s['os_version'];
        $abi = preg_match('/^(\d+\.\d+\.\d+-\d+)/', (string) ($s['kernel'] ?? ''), $m) ? $m[1] : null;
        $sources = [];
        $binarySource = [];
        foreach ($packages as $p) {
            if ($abi !== null && preg_match(self::KERNEL_PKG, (string) $p['name'], $km) && $km[2] !== $abi) {
                continue; // a kernel installed but not running is not exposed, and the running one decides
            }
            $src = (string) ($p['source'] ?: $p['name']);
            $ver = (string) ($p['source_version'] ?: $p['version']);
            $binarySource[(string) $p['name']] = $src;
            if (!isset($sources[$src]) || Debver::compare($ver, $sources[$src]) < 0) {
                $sources[$src] = $ver; // the oldest copy decides
            }
        }
        $exposedSources = [];
        foreach ((array) ($facts['privileged']['listening'] ?? []) as $l) {
            if (is_array($l) && ($l['scope'] ?? 'local') !== 'local' && isset($binarySource[(string) ($l['package'] ?? '')])) {
                $exposedSources[$binarySource[(string) $l['package']]] = true;
            }
        }
        $open = [];
        foreach (array_chunk(array_keys($sources), 500) as $chunk) {
            $q = $db->prepare('SELECT source, advisory_id, introduced, fixed, pro_fixed, fixed_at FROM advisory_packages
                               WHERE release_id = ? AND source IN (' . implode(',', array_fill(0, count($chunk), '?')) . ')');
            $q->execute([$release, ...$chunk]);
            foreach ($q as $r) {
                $v = $sources[$r['source']];
                if ($r['introduced'] !== '0' && $r['introduced'] !== '' && Debver::compare($v, $r['introduced']) < 0) {
                    continue;
                }
                if ($r['fixed'] !== null) {
                    if (Debver::compare($v, $r['fixed']) >= 0) {
                        continue;
                    }
                    [$fix, $fixed] = ['available', $r['fixed']];
                } elseif ($r['pro_fixed'] !== null) {
                    if (Debver::compare($v, $r['pro_fixed']) >= 0) {
                        continue; // fixed already, by a subscription
                    }
                    [$fix, $fixed] = ['subscription', $r['pro_fixed']];
                } else {
                    [$fix, $fixed] = ['none', null];
                }
                $open[$r['advisory_id'] . '|' . $r['source']] = ['advisory_id' => $r['advisory_id'], 'source' => $r['source'], 'installed' => $v,
                    'fixed' => $fixed, 'fix' => $fix, 'exposed' => isset($exposedSources[$r['source']]) ? 1 : 0, 'fixed_at' => $r['fixed_at']];
            }
        }
        return $open;
    }

    private static function matchSystem(PDO $db, array $s): void
    {
        $now = Util::sql();
        $pk = $db->prepare('SELECT name, version, source, source_version FROM system_packages WHERE system_id = ?');
        $pk->execute([$s['id']]);
        $fs = $db->prepare('SELECT facts FROM system_facts WHERE system_id = ?');
        $fs->execute([$s['id']]);
        $facts = json_decode((string) ($fs->fetchColumn() ?: '{}'), true) ?: [];
        $open = self::evaluate($db, $s, $pk->fetchAll(), $facts);

        $ex = $db->prepare('SELECT advisory_id, source, first_seen, fix, fix_since, resolved_at FROM system_vulnerabilities WHERE system_id = ?');
        $ex->execute([$s['id']]);
        $known = [];
        foreach ($ex as $r) {
            $known[$r['advisory_id'] . '|' . $r['source']] = $r;
        }
        $db->beginTransaction();
        $rows = [];
        foreach ($open as $k => $v) {
            $prev = $known[$k] ?? null;
            $reopened = $prev === null || $prev['resolved_at'] !== null;
            $first = $reopened ? $now : $prev['first_seen'];
            // When the fix became available: the notice that published it,
            // or failing that the moment LinTune first saw it.
            $since = null;
            if ($v['fix'] === 'available') {
                $since = (!$reopened && $prev['fix'] === 'available' && $prev['fix_since'] !== null) ? $prev['fix_since'] : ($v['fixed_at'] ?? $now);
            }
            $rows[] = [$s['id'], $v['advisory_id'], $v['source'], mb_substr($v['installed'], 0, 255), $v['fixed'], $v['fix'], $v['exposed'], $first, $since, $now];
            if (count($rows) >= 500) {
                self::upsert($db, $rows);
            }
        }
        self::upsert($db, $rows);
        $db->prepare('UPDATE system_vulnerabilities SET resolved_at = ? WHERE system_id = ? AND resolved_at IS NULL AND last_seen < ?')
            ->execute([$now, $s['id'], $now]);
        // A restart brought forward changes the manifest: compile it again.
        $urgent = self::urgentRestart($db, $s['id']) ? 1 : 0;
        $db->prepare('UPDATE systems SET vulns_matched_at = ?, desired_generation = desired_generation + IF(restart_urgent <> ?, 1, 0), restart_urgent = ? WHERE id = ?')
            ->execute([$now, $urgent, $urgent, $s['id']]);
        $db->commit();
    }

    private static function upsert(PDO $db, array &$rows): void
    {
        if ($rows === []) {
            return;
        }
        $db->prepare('INSERT INTO system_vulnerabilities (system_id, advisory_id, source, installed, fixed, fix, exposed, first_seen, fix_since, last_seen) VALUES '
                     . implode(',', array_fill(0, count($rows), '(?,?,?,?,?,?,?,?,?,?)'))
                     . ' ON DUPLICATE KEY UPDATE installed = VALUES(installed), fixed = VALUES(fixed), fix = VALUES(fix), exposed = VALUES(exposed),
                         first_seen = VALUES(first_seen), fix_since = VALUES(fix_since), last_seen = VALUES(last_seen), resolved_at = NULL')
            ->execute(array_merge(...$rows));
        $rows = [];
    }

    /**
     * Whether a pending restart should be brought forward: the running kernel
     * has a critical flaw, or one known to be exploited, with a fix available.
     */
    public static function urgentRestart(PDO $db, string $systemId): bool
    {
        $st = $db->prepare("SELECT 1 FROM system_vulnerabilities v JOIN advisories a ON a.id = v.advisory_id JOIN systems s ON s.id = v.system_id
                            WHERE v.system_id = ? AND v.resolved_at IS NULL AND v.fix = 'available' AND v.source REGEXP '^linux(-|$)'
                              AND s.reboot_required = 1 AND (a.priority = 'critical' OR a.kev = 1) LIMIT 1");
        $st->execute([$systemId]);
        return $st->fetchColumn() !== false;
    }

    // -------------------------------------------------------------- policy

    public function policy(): array
    {
        $st = $this->db->prepare('SELECT vuln_days_critical AS critical, vuln_days_high AS high, vuln_days_medium AS medium, vuln_days_low AS low FROM tenants WHERE id = ?');
        $st->execute([$this->tenantId]);
        return array_map('intval', $st->fetch() ?: ['critical' => 14, 'high' => 14, 'medium' => 30, 'low' => 90]);
    }

    public function setPolicy(array $actor, array $in, string $ip): void
    {
        $days = [];
        foreach (['critical', 'high', 'medium', 'low'] as $p) {
            $d = filter_var($in[$p] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 365]]);
            if ($d === false) {
                throw new HttpError(400, 'Each time allowed is a whole number of days from 1 to 365.');
            }
            $days[$p] = $d;
        }
        if ($days['critical'] > 14 || $days['high'] > 14) {
            throw new HttpError(400, 'Critical and high fixes must be applied within 14 days, the limit Cyber Essentials sets.');
        }
        if ($days['critical'] > $days['high'] || $days['high'] > $days['medium'] || $days['medium'] > $days['low']) {
            throw new HttpError(400, 'A more severe flaw cannot be allowed longer than a less severe one.');
        }
        $this->db->prepare('UPDATE tenants SET vuln_days_critical = ?, vuln_days_high = ?, vuln_days_medium = ?, vuln_days_low = ? WHERE id = ?')
            ->execute([$days['critical'], $days['high'], $days['medium'], $days['low'], $this->tenantId]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'vulnerability.policy_changed', 'tenant', $this->tenantId, $days, $ip);
    }

    /** SQL for "fix outstanding beyond the time allowed", with the policy's days bound in. */
    private function overdueSql(string $v = 'v', string $a = 'a'): array
    {
        $p = $this->policy();
        return ["({$v}.fix = 'available' AND {$v}.resolved_at IS NULL AND {$v}.fix_since < CASE {$a}.priority
                   WHEN 'critical' THEN ? WHEN 'high' THEN ? WHEN 'medium' THEN ? WHEN 'low' THEN ? ELSE '1000-01-01' END)",
                [self::ago($p['critical']), self::ago($p['high']), self::ago($p['medium']), self::ago($p['low'])]];
    }

    private static function ago(int $days): string
    {
        return gmdate('Y-m-d H:i:s', time() - $days * 86400);
    }

    // ------------------------------------------------------------- console

    public function feeds(): array
    {
        $out = [];
        foreach ($this->db->query('SELECT * FROM advisory_feeds') as $r) {
            $out[$r['name']] = $r;
        }
        return $out;
    }

    public function summary(): array
    {
        [$od, $oa] = $this->overdueSql();
        $st = $this->db->prepare("SELECT COUNT(DISTINCT v.advisory_id) AS advisories, COUNT(DISTINCT v.system_id) AS systems,
                   COUNT(DISTINCT CASE WHEN a.kev = 1 THEN v.advisory_id END) AS kev,
                   COUNT(DISTINCT CASE WHEN a.priority = 'critical' THEN v.advisory_id END) AS critical,
                   COUNT(DISTINCT CASE WHEN a.priority = 'high' THEN v.advisory_id END) AS high,
                   COUNT(DISTINCT CASE WHEN a.priority = 'medium' THEN v.advisory_id END) AS medium,
                   COUNT(DISTINCT CASE WHEN a.priority IN ('low','negligible','unknown') THEN v.advisory_id END) AS low,
                   COUNT(DISTINCT CASE WHEN v.exposed = 1 AND a.priority IN ('critical','high') THEN v.advisory_id END) AS exposed,
                   COUNT(DISTINCT CASE WHEN v.fix = 'subscription' THEN v.advisory_id END) AS subscription,
                   COUNT(DISTINCT CASE WHEN {$od} THEN v.system_id END) AS overdue_systems
              FROM system_vulnerabilities v JOIN systems s ON s.id = v.system_id AND s.tenant_id = ? AND s.status = 'active'
              JOIN advisories a ON a.id = v.advisory_id
             WHERE v.resolved_at IS NULL");
        $st->execute([...$oa, $this->tenantId]);
        return array_map('intval', $st->fetch() ?: []);
    }

    /** Advisories affecting the estate, in order of attention. */
    public function estate(array $f = []): array
    {
        [$od, $oa] = $this->overdueSql();
        $where = ['v.resolved_at IS NULL'];
        $args = [...$oa, $this->tenantId];
        if (in_array($f['priority'] ?? '', array_keys(self::RANK), true)) {
            $where[] = 'a.priority = ?';
            $args[] = $f['priority'];
        }
        if (in_array($f['fix'] ?? '', array_keys(self::FIX), true)) {
            $where[] = 'v.fix = ?';
            $args[] = $f['fix'];
        }
        if (!empty($f['kev'])) {
            $where[] = 'a.kev = 1';
        }
        if (!empty($f['exposed'])) {
            $where[] = 'v.exposed = 1';
        }
        if (($f['q'] ?? '') !== '') {
            $where[] = '(v.advisory_id LIKE ? OR v.source LIKE ?)';
            array_push($args, '%' . $f['q'] . '%', '%' . $f['q'] . '%');
        }
        $having = !empty($f['overdue']) ? 'HAVING overdue > 0' : '';
        $st = $this->db->prepare("SELECT a.id, a.summary, a.priority, a.cvss, a.kev, a.epss, a.epss_percentile, a.published,
                   GROUP_CONCAT(DISTINCT v.source ORDER BY v.source SEPARATOR ', ') AS sources,
                   COUNT(DISTINCT v.system_id) AS systems, COUNT(DISTINCT CASE WHEN v.exposed = 1 THEN v.system_id END) AS exposed,
                   MIN(v.fix_since) AS fix_since, MIN(v.first_seen) AS first_seen,
                   MAX(v.fix = 'available') AS fix_available, MAX(v.fix = 'subscription') AS fix_subscription,
                   COUNT(DISTINCT CASE WHEN {$od} THEN v.system_id END) AS overdue
              FROM system_vulnerabilities v JOIN systems s ON s.id = v.system_id AND s.tenant_id = ? AND s.status = 'active'
              JOIN advisories a ON a.id = v.advisory_id
             WHERE " . implode(' AND ', $where) . "
             GROUP BY a.id {$having}
             ORDER BY a.kev DESC, (exposed > 0 AND a.priority IN ('critical','high')) DESC,
                      FIELD(a.priority, 'critical','high','medium','low','negligible','unknown'), a.cvss DESC, a.epss DESC, a.id
             LIMIT 500");
        $st->execute($args);
        return $st->fetchAll();
    }

    /** One advisory, and the systems of this tenant it affects or affected. */
    public function advisory(string $id): array
    {
        $st = $this->db->prepare('SELECT * FROM advisories WHERE id = ?');
        $st->execute([$id]);
        $a = $st->fetch() ?: null;
        $pk = $this->db->prepare('SELECT * FROM advisory_packages WHERE advisory_id = ? ORDER BY release_id DESC, source');
        $pk->execute([$id]);
        [$od, $oa] = $this->overdueSql();
        $sys = $this->db->prepare("SELECT s.id, s.hostname, s.os_version, v.source, v.installed, v.fixed, v.fix, v.exposed, v.first_seen, v.fix_since, v.resolved_at,
                                          ({$od}) AS overdue
                                     FROM system_vulnerabilities v JOIN systems s ON s.id = v.system_id AND s.tenant_id = ? AND s.status = 'active'
                                     LEFT JOIN advisories a ON a.id = v.advisory_id
                                    WHERE v.advisory_id = ? AND (v.resolved_at IS NULL OR v.resolved_at > ?)
                                    ORDER BY v.resolved_at IS NOT NULL, s.hostname");
        $sys->execute([...$oa, $this->tenantId, $id, gmdate('Y-m-d H:i:s', time() - 90 * 86400)]);
        return ['advisory' => $a, 'packages' => $pk->fetchAll(), 'systems' => $sys->fetchAll()];
    }

    /** One system's flaws: open ones in order of attention, and those resolved lately. */
    public function forSystem(string $systemId): array
    {
        [$od, $oa] = $this->overdueSql();
        $st = $this->db->prepare("SELECT v.*, a.summary, a.priority, a.cvss, a.kev, a.epss, a.published, ({$od}) AS overdue
                                    FROM system_vulnerabilities v JOIN advisories a ON a.id = v.advisory_id
                                    JOIN systems s ON s.id = v.system_id AND s.tenant_id = ?
                                   WHERE v.system_id = ? AND (v.resolved_at IS NULL OR v.resolved_at > ?)
                                   ORDER BY v.resolved_at IS NOT NULL, a.kev DESC, (v.exposed = 1 AND a.priority IN ('critical','high')) DESC,
                                            FIELD(a.priority, 'critical','high','medium','low','negligible','unknown'), a.cvss DESC, v.advisory_id
                                   LIMIT 2000");
        $st->execute([...$oa, $this->tenantId, $systemId, gmdate('Y-m-d H:i:s', time() - 30 * 86400)]);
        return $st->fetchAll();
    }

    /** The time from an available fix to a running one, for flaws resolved in the last 90 days. */
    public function timeToFix(?string $systemId = null): array
    {
        $sql = "SELECT a.priority, COUNT(*) AS n, AVG(TIMESTAMPDIFF(HOUR, v.fix_since, v.resolved_at)) / 24 AS mean_days,
                       MAX(TIMESTAMPDIFF(HOUR, v.fix_since, v.resolved_at)) / 24 AS max_days
                  FROM system_vulnerabilities v JOIN advisories a ON a.id = v.advisory_id JOIN systems s ON s.id = v.system_id AND s.tenant_id = ?
                 WHERE v.resolved_at > ? AND v.fix_since IS NOT NULL AND v.resolved_at >= v.fix_since" . ($systemId !== null ? ' AND v.system_id = ?' : '') . '
                 GROUP BY a.priority';
        $st = $this->db->prepare($sql);
        $st->execute(array_filter([$this->tenantId, gmdate('Y-m-d H:i:s', time() - 90 * 86400), $systemId], fn($x) => $x !== null));
        $out = [];
        foreach ($st as $r) {
            $out[$r['priority']] = ['n' => (int) $r['n'], 'mean' => round((float) $r['mean_days'], 1), 'max' => round((float) $r['max_days'], 1)];
        }
        return $out;
    }

    // -------------------------------------------------------------- alerts

    /** Raises and clears this tenant's vulnerability and end-of-support alerts. */
    public static function watch(PDO $db, string $tenantId): void
    {
        $v = new self($db, $tenantId);
        $events = new Events($db);
        // Systems with a fix outstanding beyond the time allowed.
        [$od, $oa] = $v->overdueSql();
        $st = $db->prepare("SELECT s.id, s.hostname, COUNT(*) AS n, MAX(a.kev = 1 OR a.priority = 'critical') AS grave
                              FROM system_vulnerabilities v JOIN systems s ON s.id = v.system_id AND s.tenant_id = ? AND s.status = 'active'
                              JOIN advisories a ON a.id = v.advisory_id
                             WHERE {$od} GROUP BY s.id, s.hostname");
        $st->execute([$tenantId, ...$oa]);
        $open = [];
        foreach ($st as $r) {
            $events->raise($tenantId, 'vulnerability.overdue', (int) $r['grave'] === 1 ? 'critical' : 'warning', 'system', $r['id'],
                "{$r['hostname']} has {$r['n']} " . ($r['n'] == 1 ? 'fix' : 'fixes') . ' outstanding beyond the time allowed.', ['count' => (int) $r['n']]);
            $open[] = $r['id'];
        }
        $events->clearExcept($tenantId, 'vulnerability.overdue', $open);

        // New advisories of high severity, or newly known to be exploited,
        // with the number of systems they affect. The first time, the moment
        // is only recorded, so that importing the history announces nothing.
        $t = $db->prepare('SELECT advisories_notified_at FROM tenants WHERE id = ?');
        $t->execute([$tenantId]);
        $since = $t->fetchColumn();
        $now = Util::sql();
        if ($since !== null && $since !== false) {
            $st = $db->prepare("SELECT a.id, a.priority, a.kev, a.summary, COUNT(DISTINCT v.system_id) AS n
                                  FROM advisories a JOIN system_vulnerabilities v ON v.advisory_id = a.id AND v.resolved_at IS NULL
                                  JOIN systems s ON s.id = v.system_id AND s.tenant_id = ? AND s.status = 'active'
                                 WHERE ((a.first_imported_at > ? AND a.priority IN ('critical','high') AND a.published > ?) OR a.kev_flagged_at > ?)
                                 GROUP BY a.id, a.priority, a.kev, a.summary");
            $st->execute([$tenantId, $since, gmdate('Y-m-d H:i:s', time() - self::NOTIFY_DAYS * 86400), $since]);
            foreach ($st as $r) {
                $what = $r['priority'] . ((int) $r['kev'] === 1 ? ', known to be exploited' : '');
                $events->raise($tenantId, 'vulnerability.advisory', ((int) $r['kev'] === 1 || $r['priority'] === 'critical') ? 'critical' : 'warning', 'advisory', $r['id'],
                    "{$r['id']} ({$what}) affects {$r['n']} " . ($r['n'] == 1 ? 'system' : 'systems') . '.', ['count' => (int) $r['n']]);
            }
        }
        if ($db->query("SELECT 1 FROM advisory_feeds WHERE name = 'osv' AND imported_at IS NOT NULL")->fetchColumn() !== false) {
            $db->prepare('UPDATE tenants SET advisories_notified_at = ? WHERE id = ?')->execute([$now, $tenantId]);
        }
        // An announced advisory stays open until no system has the flaw.
        $st = $db->prepare("SELECT DISTINCT v.advisory_id FROM system_vulnerabilities v JOIN systems s ON s.id = v.system_id AND s.tenant_id = ? AND s.status = 'active'
                             WHERE v.resolved_at IS NULL AND v.advisory_id IN (SELECT subject_id FROM events WHERE tenant_id = ? AND type = 'vulnerability.advisory' AND state = 'open')");
        $st->execute([$tenantId, $tenantId]);
        $events->clearExcept($tenantId, 'vulnerability.advisory', $st->fetchAll(PDO::FETCH_COLUMN));

        // End of support.
        $ending = [];
        $ended = [];
        foreach ((new Lifecycle($db))->estate($tenantId) as $sys) {
            $worst = $sys['worst'];
            if ($worst === null) {
                continue;
            }
            $items = implode(', ', array_map(fn($i) => $i['what'] . ($i['eol'] ? ' (' . $i['eol'] . ')' : ''), $sys['items']));
            if ($worst === 'ended') {
                $events->raise($tenantId, 'support.ended', 'critical', 'system', $sys['id'], "{$sys['hostname']} runs software no longer supported: {$items}.");
                $ended[] = $sys['id'];
            } else {
                $events->raise($tenantId, 'support.ending', 'warning', 'system', $sys['id'], "{$sys['hostname']} runs software whose support ends within 90 days: {$items}.");
                $ending[] = $sys['id'];
            }
        }
        $events->clearExcept($tenantId, 'support.ended', $ended);
        $events->clearExcept($tenantId, 'support.ending', $ending);
    }
}
