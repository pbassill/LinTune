<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\HttpError;
use LinTune\Core\Util;
use PDO;

/**
 * Daily patching. Each tenant takes a snapshot of the Ubuntu archive every
 * day (an ID for Ubuntu's own snapshot service, which needs no
 * subscription). Systems under a pilot policy install from the newest
 * snapshot in their window; the health gate then decides whether it is
 * promoted, and systems under a broad policy install only promoted
 * snapshots. The snapshot reaches each system in its signed manifest, so an
 * agent installs only from the snapshot the signing service has signed.
 * An expedited update names packages and a scope, takes a second
 * administrator's approval, bypasses the rings and the window, and is
 * applied at each system's next check-in.
 */
final class Patching
{
    public const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
    public const STAGES = ['pilot' => 'Pilot', 'broad' => 'Broad'];
    /** How long the gate waits for pilots, and how long a snapshot waits when there are none. */
    public const GATE_HOURS = 24;
    public const EXPEDITE_DAYS = 7;
    private const RANK = ['system' => 3, 'group' => 2, 'tenant' => 1];
    /** The first agent release that patches. */
    public const AGENT_MIN = '0.7.0';
    /** Firmware updates and urgent restarts. */
    public const FIRMWARE_MIN = '0.8.0';

    public function __construct(private PDO $db, private string $tenantId)
    {
    }

    private function audit(array $actor, string $action, string $type, string $id, array $detail, string $ip): void
    {
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], $action, $type, $id, $detail, $ip);
    }

    public static function agentSupports(?string $version): bool
    {
        $v = preg_replace('/[^0-9.].*$/', '', (string) $version);
        return $v !== '' && version_compare($v, self::AGENT_MIN, '>=');
    }

    public static function snapshotId(\DateTimeImmutable $t): string
    {
        return $t->setTimezone(new \DateTimeZone('UTC'))->format('Ymd\THis\Z');
    }

    // --- policies ---

    public function policies(): array
    {
        $st = $this->db->prepare('SELECT p.*, (SELECT COUNT(*) FROM patch_assignments a WHERE a.policy_id = p.id) AS assignments
                                  FROM patch_policies p WHERE p.tenant_id = ? ORDER BY p.stage DESC, p.name');
        $st->execute([$this->tenantId]);
        return $st->fetchAll();
    }

    public function policy(string $id): array
    {
        if (!Util::isUuid($id)) {
            throw new HttpError(404, 'No such policy.');
        }
        $st = $this->db->prepare('SELECT * FROM patch_policies WHERE id = ? AND tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        return $st->fetch() ?: throw new HttpError(404, 'No such policy.');
    }

    private function policyFields(array $in): array
    {
        $name = trim((string) ($in['name'] ?? ''));
        if ($name === '' || mb_strlen($name) > 100) {
            throw new HttpError(400, 'Give the policy a name of up to 100 characters.');
        }
        $days = array_values(array_unique(array_map('intval', array_filter((array) ($in['days'] ?? []), fn($d) => is_numeric($d) && (int) $d >= 0 && (int) $d <= 6))));
        sort($days);
        if ($days === []) {
            throw new HttpError(400, 'Choose at least one day for the window.');
        }
        $start = (string) ($in['window_start'] ?? '');
        $hours = (int) ($in['window_hours'] ?? 0);
        if (!preg_match('/^([01][0-9]|2[0-3]):[0-5][0-9]$/', $start) || $hours < 1 || $hours > 24) {
            throw new HttpError(400, 'A window starts at a time such as 02:00 (UTC) and lasts 1 to 24 hours.');
        }
        $ws = (int) ($in['reboot_days_workstation'] ?? 3);
        $sv = (int) ($in['reboot_days_server'] ?? 7);
        if ($ws < 1 || $ws > 30 || $sv < 1 || $sv > 30) {
            throw new HttpError(400, 'A restart may be put off for 1 to 30 days.');
        }
        $other = ($in['other_updates'] ?? 'weekly') === 'daily' ? 'daily' : 'weekly';
        $weekday = (int) ($in['other_weekday'] ?? 0);
        if ($weekday < 0 || $weekday > 6) {
            throw new HttpError(400, 'Choose a day of the week.');
        }
        return ['name' => $name, 'description' => mb_substr(trim((string) ($in['description'] ?? '')), 0, 300),
                'stage' => ($in['stage'] ?? 'broad') === 'pilot' ? 'pilot' : 'broad', 'window_days' => implode(',', $days),
                'window_start' => $start, 'window_hours' => $hours, 'other_updates' => $other, 'other_weekday' => $weekday,
                'restart_services' => !empty($in['restart_services']) ? 1 : 0, 'reboot_days_workstation' => $ws, 'reboot_days_server' => $sv,
                'firmware' => !empty($in['firmware']) ? 1 : 0];
    }

    public function addPolicy(array $actor, array $in, string $ip): string
    {
        $f = $this->policyFields($in);
        $id = Util::uuid();
        try {
            $this->db->prepare('INSERT INTO patch_policies (id, tenant_id, name, description, stage, window_days, window_start, window_hours, other_updates, other_weekday,
                                restart_services, reboot_days_workstation, reboot_days_server, firmware, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
                ->execute([$id, $this->tenantId, ...array_values($f), $actor['id'], Util::sql()]);
        } catch (\PDOException) {
            throw new HttpError(409, 'There is already a policy with that name.');
        }
        $this->audit($actor, 'patch_policy.created', 'patch_policy', $id, $f, $ip);
        return $id;
    }

    public function updatePolicy(array $actor, string $id, array $in, string $ip): void
    {
        $this->policy($id);
        $f = $this->policyFields($in);
        $sets = implode(', ', array_map(fn($k) => "$k = ?", array_keys($f)));
        $this->db->prepare("UPDATE patch_policies SET $sets WHERE id = ?")->execute([...array_values($f), $id]);
        $this->audit($actor, 'patch_policy.changed', 'patch_policy', $id, $f, $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    public function deletePolicy(array $actor, string $id, string $ip): void
    {
        $p = $this->policy($id);
        $this->db->beginTransaction();
        $this->db->prepare('DELETE FROM patch_assignments WHERE policy_id = ?')->execute([$id]);
        $this->db->prepare('DELETE FROM patch_policies WHERE id = ?')->execute([$id]);
        $this->audit($actor, 'patch_policy.deleted', 'patch_policy', $id, ['name' => $p['name']], $ip);
        $this->db->commit();
        Identity::touch($this->db, $this->tenantId);
    }

    public function assignments(string $policyId): array
    {
        $st = $this->db->prepare("SELECT a.*, CASE a.target_type WHEN 'system' THEN (SELECT COALESCE(NULLIF(s.hostname, ''), s.id) FROM systems s WHERE s.id = a.target_id)
                                  WHEN 'group' THEN (SELECT g.name FROM system_groups g WHERE g.id = a.target_id) ELSE 'Every system' END AS target_name
                                  FROM patch_assignments a WHERE a.policy_id = ? AND a.tenant_id = ? ORDER BY FIELD(a.target_type, 'tenant', 'group', 'system')");
        $st->execute([$policyId, $this->tenantId]);
        return $st->fetchAll();
    }

    public function assign(array $actor, string $policyId, array $in, string $ip): void
    {
        $this->policy($policyId);
        $type = (string) ($in['target_type'] ?? '');
        if (!isset(self::RANK[$type])) {
            throw new HttpError(400, 'Choose a target.');
        }
        $target = null;
        $groups = $this->db->prepare('SELECT id FROM system_groups WHERE tenant_id = ?');
        $groups->execute([$this->tenantId]);
        $groupIds = array_flip($groups->fetchAll(PDO::FETCH_COLUMN));
        if ($type === 'system') {
            $target = (new Estate($this->db, $this->tenantId))->system((string) ($in['system_id'] ?? ''))['id'];
        } elseif ($type === 'group') {
            $target = (string) ($in['group_id'] ?? '');
            if (!isset($groupIds[$target])) {
                throw new HttpError(400, 'Choose a system group.');
            }
        }
        $excl = array_values(array_unique(array_filter((array) ($in['exclusions'] ?? []), fn($g) => is_string($g) && isset($groupIds[$g]) && $g !== $target)));
        // One policy per target: a system patches under one rule.
        $dup = $this->db->prepare('SELECT COUNT(*) FROM patch_assignments WHERE tenant_id = ? AND target_type = ? AND target_id <=> ?');
        $dup->execute([$this->tenantId, $type, $target]);
        if ((int) $dup->fetchColumn() > 0) {
            throw new HttpError(409, 'That target already has a patching policy. Remove that assignment first.');
        }
        $this->db->prepare('INSERT INTO patch_assignments (id, tenant_id, policy_id, target_type, target_id, exclusions, created_by, created_at) VALUES (?,?,?,?,?,?,?,?)')
            ->execute([Util::uuid(), $this->tenantId, $policyId, $type, $target, json_encode($excl), $actor['id'], Util::sql()]);
        $this->audit($actor, 'patch_policy.assigned', 'patch_policy', $policyId, ['target' => $type . ($target ? ':' . $target : ''), 'exclusions' => $excl], $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    public function unassign(array $actor, string $id, string $ip): string
    {
        $st = $this->db->prepare('SELECT * FROM patch_assignments WHERE id = ? AND tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        $a = $st->fetch() ?: throw new HttpError(404, 'No such assignment.');
        $this->db->prepare('DELETE FROM patch_assignments WHERE id = ?')->execute([$id]);
        $this->audit($actor, 'patch_policy.unassigned', 'patch_policy', $a['policy_id'], ['target' => $a['target_type'] . ($a['target_id'] ? ':' . $a['target_id'] : '')], $ip);
        Identity::touch($this->db, $this->tenantId);
        return $a['policy_id'];
    }

    // --- resolution and manifests ---

    public static function load(PDO $db, string $tenantId): array
    {
        $q = function (string $sql) use ($db, $tenantId) {
            $st = $db->prepare($sql);
            $st->execute([$tenantId]);
            return $st->fetchAll();
        };
        $policies = [];
        foreach ($q('SELECT * FROM patch_policies WHERE tenant_id = ?') as $p) {
            $policies[$p['id']] = $p;
        }
        $assign = [];
        foreach ($q('SELECT * FROM patch_assignments WHERE tenant_id = ?') as $a) {
            $a['exclusion_ids'] = json_decode((string) ($a['exclusions'] ?? '[]'), true) ?: [];
            $assign[] = $a;
        }
        $snaps = $q("SELECT snapshot, state FROM patch_snapshots WHERE tenant_id = ? ORDER BY snapshot DESC LIMIT 60");
        $latest = $snaps[0]['snapshot'] ?? null;
        $promoted = null;
        foreach ($snaps as $s) {
            if ($s['state'] === 'promoted') {
                $promoted = $s['snapshot'];
                break;
            }
        }
        $expedite = [];
        foreach ($q("SELECT * FROM expedited_updates WHERE tenant_id = ? AND state = 'approved' AND expires_at > UTC_TIMESTAMP(6) ORDER BY approved_at") as $e) {
            $expedite[] = $e;
        }
        return ['policies' => $policies, 'assignments' => $assign, 'latest' => $latest, 'promoted' => $promoted, 'expedite' => $expedite,
                'priority' => array_map('intval', array_column($q('SELECT id, priority FROM system_groups WHERE tenant_id = ?'), 'priority', 'id'))];
    }

    private static function applies(array $x, string $systemId, array $in): bool
    {
        if (array_intersect_key(array_flip($x['exclusion_ids'] ?? []), $in) !== []) {
            return false;
        }
        return match ($x['target_type']) {
            'system' => $x['target_id'] === $systemId,
            'group' => isset($in[$x['target_id']]),
            default => true,
        };
    }

    /** The policy assignment that governs a system, with those it outranked. */
    /** Whether a policy's window (UTC, possibly past midnight) is open at a moment. */
    public static function windowOpen(array $policy, int $at): bool
    {
        [$h, $m] = array_map('intval', explode(':', (string) $policy['window_start']));
        $days = array_map('intval', explode(',', (string) $policy['window_days']));
        foreach ([0, 1] as $back) {
            $day = $at - $back * 86400;
            $start = gmmktime($h, $m, 0, (int) gmdate('n', $day), (int) gmdate('j', $day), (int) gmdate('Y', $day));
            if (in_array((int) gmdate('w', $start), $days, true) && $at >= $start && $at < $start + (int) $policy['window_hours'] * 3600) {
                return true;
            }
        }
        return false;
    }

    public static function resolve(array $t, string $systemId, array $groupIds): ?array
    {
        $in = array_flip($groupIds);
        $cands = [];
        foreach ($t['assignments'] as $x) {
            if (isset($t['policies'][$x['policy_id']]) && self::applies($x, $systemId, $in)) {
                $x['_rank'] = self::RANK[$x['target_type']];
                $x['_priority'] = $x['target_type'] === 'group' ? ($t['priority'][$x['target_id']] ?? 0) : 0;
                $cands[] = $x;
            }
        }
        if ($cands === []) {
            return null;
        }
        // Between equals, the pilot policy wins: a system meant to test first should.
        usort($cands, fn($a, $b) => [$b['_rank'], $b['_priority'], $t['policies'][$b['policy_id']]['stage'] === 'pilot']
                                     <=> [$a['_rank'], $a['_priority'], $t['policies'][$a['policy_id']]['stage'] === 'pilot']);
        return ['winner' => $cands[0], 'policy' => $t['policies'][$cands[0]['policy_id']], 'overridden' => array_slice($cands, 1)];
    }

    /** The patch policy resource for one system's manifest, or none. */
    public static function build(array $t, array $system, array $groupIds): array
    {
        $r = self::resolve($t, $system['id'], $groupIds);
        if ($r === null) {
            return [];
        }
        $p = $r['policy'];
        $snapshot = $p['stage'] === 'pilot' ? $t['latest'] : $t['promoted'];
        if ($snapshot === null) {
            return []; // nothing promoted yet: a broad system waits for its first
        }
        $in = array_flip($groupIds);
        $expedite = [];
        foreach ($t['expedite'] as $e) {
            if (self::applies($e + ['exclusion_ids' => []], $system['id'], $in)) {
                $expedite[] = ['id' => $e['id'], 'packages' => explode(' ', $e['packages']), 'snapshot' => $e['snapshot']];
            }
        }
        $class = $system['class'] === 'workstation' ? 'workstation' : 'server';
        $spec = ['snapshot' => $snapshot,
                 'window' => ['days' => array_map('intval', explode(',', $p['window_days'])), 'start' => $p['window_start'], 'hours' => (int) $p['window_hours']],
                 'other_updates' => $p['other_updates']];
        if ($p['other_updates'] === 'weekly') {
            $spec['other_weekday'] = (int) $p['other_weekday'];
        }
        $spec += ['restart_services' => (bool) $p['restart_services'],
                  'reboot_days' => (int) ($class === 'workstation' ? $p['reboot_days_workstation'] : $p['reboot_days_server']), 'class' => $class];
        if ($expedite !== []) {
            $spec['expedite'] = array_slice($expedite, -20);
        }
        // Agents decode strictly: a 0.7 agent would refuse these fields, and
        // with them the whole manifest.
        if (version_compare((string) ($system['agent_version'] ?? ''), self::FIRMWARE_MIN, '>=')) {
            if ((int) ($p['firmware'] ?? 1) === 1) {
                $spec['firmware'] = true;
            }
            if ((int) ($system['restart_urgent'] ?? 0) === 1) {
                $spec['reboot_urgent'] = true;
            }
        }
        return [['kind' => 'patch_policy', 'id' => 'daily', 'spec' => $spec]];
    }

    // --- snapshots and the health gate (the worker) ---

    /**
     * Takes today's snapshot if it has not been taken, and decides the gate
     * for the newest snapshot still in pilot. Returns what changed.
     */
    public static function cycle(PDO $db, string $tenantId, ?\DateTimeImmutable $now = null): array
    {
        $now ??= Util::now();
        $out = ['taken' => null, 'decided' => null];
        $today = self::snapshotId($now->setTime(0, 0));
        $st = $db->prepare('SELECT COUNT(*) FROM patch_policies WHERE tenant_id = ?');
        $st->execute([$tenantId]);
        if ((int) $st->fetchColumn() === 0) {
            return $out; // no policy, no patching
        }
        // One snapshot a day.
        $have = $db->prepare('SELECT COUNT(*) FROM patch_snapshots WHERE tenant_id = ? AND created_at >= ?');
        $have->execute([$tenantId, Util::sql($now->setTime(0, 0))]);
        $ins = $db->prepare('INSERT IGNORE INTO patch_snapshots (tenant_id, snapshot, state, created_at) VALUES (?,?,?,?)');
        if ((int) $have->fetchColumn() === 0 && $ins->execute([$tenantId, $today, 'pilot', Util::sql($now)]) && $ins->rowCount() === 1) {
            $out['taken'] = $today;
            Identity::touch($db, $tenantId);
        }
        $st = $db->prepare("SELECT * FROM patch_snapshots WHERE tenant_id = ? AND state = 'pilot' ORDER BY snapshot DESC LIMIT 1");
        $st->execute([$tenantId]);
        $snap = $st->fetch();
        if (!$snap) {
            return $out;
        }
        $decision = self::gate($db, $tenantId, $snap, $now);
        if ($decision === null) {
            return $out;
        }
        [$state, $detail] = $decision;
        $db->prepare("UPDATE patch_snapshots SET state = ?, decided_at = ?, gate_detail = ? WHERE id = ? AND state = 'pilot'")
            ->execute([$state, Util::sql($now), mb_substr($detail, 0, 500), $snap['id']]);
        $events = new Events($db);
        if ($state === 'promoted') {
            // Older snapshots still in pilot are passed over.
            $db->prepare("UPDATE patch_snapshots SET state = 'halted', gate_detail = 'superseded by a newer promotion', decided_at = ? WHERE tenant_id = ? AND state = 'pilot' AND snapshot < ?")
                ->execute([Util::sql($now), $tenantId, $snap['snapshot']]);
            $events->clearExcept($tenantId, 'patching.halted', []);
            Identity::touch($db, $tenantId);
        } else {
            $events->raise($tenantId, 'patching.halted', 'warning', 'snapshot', $snap['snapshot'],
                'The snapshot ' . $snap['snapshot'] . ' was not promoted: ' . $detail . '. Broad systems keep the last promoted snapshot until a person decides.');
        }
        $out['decided'] = [$snap['snapshot'], $state, $detail];
        return $out;
    }

    /** The pilot systems: active, enforcing, and governed by a pilot policy. */
    public static function pilots(PDO $db, string $tenantId): array
    {
        $t = self::load($db, $tenantId);
        $st = $db->prepare("SELECT id, hostname, class FROM systems WHERE tenant_id = ? AND status = 'active' AND mode = 'enforce'");
        $st->execute([$tenantId]);
        $out = [];
        foreach ($st->fetchAll() as $s) {
            $r = self::resolve($t, $s['id'], Identity::systemGroupsOf($db, $tenantId, $s['id'], $s['class']));
            if ($r !== null && $r['policy']['stage'] === 'pilot') {
                $out[$s['id']] = $s;
            }
        }
        return $out;
    }

    /**
     * The health gate. The pilots must have run the snapshot, succeeded and
     * left no unit failed; a share of failures above the tenant's threshold
     * halts the snapshot for a person to decide. The gate decides once every
     * pilot has run it, or once a day has passed. With no pilots, a snapshot
     * is promoted after a day.
     */
    public static function gate(PDO $db, string $tenantId, array $snap, \DateTimeImmutable $now): ?array
    {
        $age = $now->getTimestamp() - Util::fromSql($snap['created_at'])->getTimestamp();
        $pilots = self::pilots($db, $tenantId);
        if ($pilots === []) {
            return $age >= self::GATE_HOURS * 3600 ? ['promoted', 'no pilot systems; promoted after a day'] : null;
        }
        $in = implode(',', array_fill(0, count($pilots), '?'));
        $st = $db->prepare("SELECT system_id, status, failed_units FROM patch_runs WHERE kind = 'daily' AND snapshot = ? AND system_id IN ($in) ORDER BY id");
        $st->execute([$snap['snapshot'], ...array_keys($pilots)]);
        $runs = [];
        foreach ($st->fetchAll() as $r) {
            $runs[$r['system_id']] = $r; // the latest run of each
        }
        if (count($runs) < count($pilots) && $age < self::GATE_HOURS * 3600) {
            return null;
        }
        $bad = [];
        foreach ($pilots as $id => $s) {
            $r = $runs[$id] ?? null;
            $name = $s['hostname'] ?: $id;
            if ($r === null) {
                $bad[] = $name . ' did not report';
            } elseif ($r['status'] !== 'succeeded') {
                $bad[] = $name . ' failed';
            } elseif ((int) $r['failed_units'] > 0) {
                $bad[] = $name . ' has failed services';
            }
        }
        $tp = $db->prepare('SELECT gate_failure_percent FROM tenants WHERE id = ?');
        $tp->execute([$tenantId]);
        $limit = (int) $tp->fetchColumn();
        $share = 100 * count($bad) / count($pilots);
        $summary = count($pilots) - count($bad) . ' of ' . count($pilots) . ' pilot system' . (count($pilots) === 1 ? '' : 's') . ' healthy';
        if ($bad !== [] && $share > $limit) {
            return ['halted', $summary . ' (' . implode('; ', array_slice($bad, 0, 5)) . ')'];
        }
        return ['promoted', $summary];
    }

    public function snapshots(int $limit = 14): array
    {
        $st = $this->db->prepare('SELECT s.*, a.username AS decided_by_name, (SELECT COUNT(*) FROM patch_runs r JOIN systems y ON y.id = r.system_id
                                  WHERE r.snapshot = s.snapshot AND y.tenant_id = s.tenant_id AND r.kind = \'daily\') AS runs
                                  FROM patch_snapshots s LEFT JOIN admins a ON a.id = s.decided_by WHERE s.tenant_id = ? ORDER BY s.snapshot DESC LIMIT ' . max(1, min($limit, 60)));
        $st->execute([$this->tenantId]);
        return $st->fetchAll();
    }

    /** A person overrules the gate: promotes a halted or waiting snapshot, or halts one. */
    public function decide(array $actor, int $snapshotId, bool $promote, string $ip): void
    {
        $st = $this->db->prepare('SELECT * FROM patch_snapshots WHERE id = ? AND tenant_id = ?');
        $st->execute([$snapshotId, $this->tenantId]);
        $s = $st->fetch() ?: throw new HttpError(404, 'No such snapshot.');
        if ($promote && $s['state'] === 'promoted' || !$promote && $s['state'] === 'halted') {
            throw new HttpError(409, 'The snapshot is already ' . $s['state'] . '.');
        }
        $this->db->prepare('UPDATE patch_snapshots SET state = ?, decided_at = ?, decided_by = ?, gate_detail = ? WHERE id = ?')
            ->execute([$promote ? 'promoted' : 'halted', Util::sql(), $actor['id'], $promote ? 'promoted by ' . $actor['username'] : 'halted by ' . $actor['username'], $snapshotId]);
        $this->audit($actor, $promote ? 'patching.promoted' : 'patching.halted', 'snapshot', $s['snapshot'], ['was' => $s['state']], $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    // --- the estate ---

    public function estate(): array
    {
        $t = self::load($this->db, $this->tenantId);
        $st = $this->db->prepare("SELECT s.id, s.hostname, s.class, s.agent_version, s.mode, s.patch_failures, s.last_patch_at, s.reboot_required, s.reboot_due,
                                         (SELECT CONCAT(r.status, '|', r.snapshot, '|', r.upgraded, '|', r.security, '|', r.pending) FROM patch_runs r WHERE r.system_id = s.id ORDER BY r.id DESC LIMIT 1) AS last_run
                                  FROM systems s WHERE s.tenant_id = ? AND s.status = 'active' ORDER BY s.hostname");
        $st->execute([$this->tenantId]);
        $out = [];
        foreach ($st->fetchAll() as $s) {
            $r = self::resolve($t, $s['id'], Identity::systemGroupsOf($this->db, $this->tenantId, $s['id'], $s['class']));
            $s['policy'] = $r['policy'] ?? null;
            $s['snapshot'] = $r === null ? null : ($r['policy']['stage'] === 'pilot' ? $t['latest'] : $t['promoted']);
            [$s['run_status'], $s['run_snapshot'], $s['run_upgraded'], $s['run_security'], $s['run_pending']] = $s['last_run'] === null || $s['last_run'] === ''
                ? [null, null, null, null, null]
                : array_pad(explode('|', (string) $s['last_run']), 5, null);
            $out[] = $s;
        }
        return $out;
    }

    public function runs(string $systemId, int $limit = 20): array
    {
        $st = $this->db->prepare('SELECT * FROM patch_runs WHERE system_id = ? ORDER BY id DESC LIMIT ' . max(1, min($limit, 200)));
        $st->execute([$systemId]);
        return array_map(function ($r) {
            $r['report'] = json_decode((string) $r['report'], true) ?: [];
            return $r;
        }, $st->fetchAll());
    }

    // --- the expedited lane ---

    public function expedites(): array
    {
        $st = $this->db->prepare("SELECT e.*, a.username AS requested_by_name,
                                         CASE e.target_type WHEN 'system' THEN (SELECT COALESCE(NULLIF(s.hostname, ''), s.id) FROM systems s WHERE s.id = e.target_id)
                                                            WHEN 'group' THEN (SELECT g.name FROM system_groups g WHERE g.id = e.target_id) ELSE 'Every system' END AS target_name,
                                         (SELECT COUNT(DISTINCT r.system_id) FROM patch_runs r WHERE r.expedite_id = e.id AND r.status = 'succeeded') AS applied
                                  FROM expedited_updates e JOIN admins a ON a.id = e.requested_by WHERE e.tenant_id = ? ORDER BY e.requested_at DESC LIMIT 30");
        $st->execute([$this->tenantId]);
        return $st->fetchAll();
    }

    public function requestExpedite(array $actor, array $in, string $ip): string
    {
        $pkgs = array_values(array_unique(array_filter(preg_split('/[\s,]+/', strtolower(trim((string) ($in['packages'] ?? '')))) ?: [], fn($x) => $x !== '')));
        if ($pkgs === [] || count($pkgs) > 50) {
            throw new HttpError(400, 'Name 1 to 50 packages to update.');
        }
        foreach ($pkgs as $p) {
            if (!preg_match(Applications::DEB_NAME, $p)) {
                throw new HttpError(400, '“' . $p . '” is not a package name.');
            }
        }
        $reason = trim((string) ($in['reason'] ?? ''));
        if (mb_strlen($reason) < 5 || mb_strlen($reason) > 300) {
            throw new HttpError(400, 'Say why the update cannot wait, such as the advisory it fixes.');
        }
        $type = (string) ($in['target_type'] ?? 'tenant');
        $target = null;
        if ($type === 'system') {
            $target = (new Estate($this->db, $this->tenantId))->system((string) ($in['system_id'] ?? ''))['id'];
        } elseif ($type === 'group') {
            $g = $this->db->prepare('SELECT id FROM system_groups WHERE id = ? AND tenant_id = ?');
            $g->execute([(string) ($in['group_id'] ?? ''), $this->tenantId]);
            $target = $g->fetchColumn() ?: throw new HttpError(400, 'Choose a system group.');
        } elseif ($type !== 'tenant') {
            throw new HttpError(400, 'Choose where the update goes.');
        }
        $id = Util::uuid();
        $this->db->beginTransaction();
        $this->db->prepare("INSERT INTO expedited_updates (id, tenant_id, packages, target_type, target_id, reason, state, requested_by, requested_at) VALUES (?,?,?,?,?,?, 'pending', ?, ?)")
            ->execute([$id, $this->tenantId, implode(' ', $pkgs), $type, $target, $reason, $actor['id'], Util::sql()]);
        (new Access($this->db, $this->tenantId))->request($actor, 'expedite', ['expedite_id' => $id],
            'Expedite ' . implode(', ', $pkgs) . ' to ' . ($type === 'tenant' ? 'every system' : $type . ' ' . $target) . ': ' . $reason, $ip);
        $this->db->commit();
        return $id;
    }

    /** Called when a second administrator approves: the snapshot is taken now. */
    public function approveExpedite(string $id): void
    {
        $now = Util::now();
        $this->db->prepare("UPDATE expedited_updates SET state = 'approved', snapshot = ?, approved_at = ?, expires_at = ? WHERE id = ? AND tenant_id = ? AND state = 'pending'")
            ->execute([self::snapshotId($now), Util::sql($now), Util::sql($now->modify('+' . self::EXPEDITE_DAYS . ' days')), $id, $this->tenantId]);
        Identity::touch($this->db, $this->tenantId);
    }

    public function rejectExpedite(string $id): void
    {
        $this->db->prepare("UPDATE expedited_updates SET state = 'rejected' WHERE id = ? AND tenant_id = ? AND state = 'pending'")->execute([$id, $this->tenantId]);
    }

    // --- reports from agents ---

    /** Records a run an agent reports. */
    public static function report(PDO $db, array $system, array $in): void
    {
        $ts = function ($v) {
            if (!is_string($v) || !preg_match('/^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d{1,9})?(Z|[+-]\d\d:\d\d)$/', $v, $m)) {
                return null;
            }
            return (new \DateTimeImmutable($m[1] . substr($m[2] ?? '', 0, 7) . $m[3]))->setTimezone(new \DateTimeZone('UTC'));
        };
        $kind = $in['kind'] ?? null;
        $snapshot = (string) ($in['snapshot'] ?? '');
        $status = $in['status'] ?? null;
        $started = $ts($in['started'] ?? null);
        $finished = $ts($in['finished'] ?? null);
        if (!in_array($kind, ['daily', 'expedite'], true) || !preg_match('/^\d{8}T\d{6}Z$/', $snapshot) || !in_array($status, ['succeeded', 'failed'], true)
            || $started === null || $finished === null || !is_array($in['upgraded'] ?? null)) {
            throw new HttpError(400, 'Malformed patching report.');
        }
        $expedite = $kind === 'expedite' && is_string($in['id'] ?? null) && Util::isUuid($in['id']) ? $in['id'] : null;
        $security = count(array_filter($in['upgraded'], fn($c) => is_array($c) && !empty($c['security'])));
        $failedUnits = is_array($in['failed_units'] ?? null) ? count($in['failed_units']) : 0;
        $reboot = !empty($in['reboot_required']);
        $due = $reboot ? $ts($in['reboot_due'] ?? null) : null;
        $db->beginTransaction();
        $firmware = is_array($in['firmware'] ?? null) ? min(1000, count($in['firmware'])) : 0;
        $db->prepare('INSERT INTO patch_runs (system_id, kind, expedite_id, snapshot, started_at, finished_at, status, detail, upgraded, security, pending, failed_units, firmware, report, received_at)
                      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
            ->execute([$system['id'], $kind, $expedite, $snapshot, Util::sql($started), Util::sql($finished), $status, mb_substr((string) ($in['detail'] ?? ''), 0, 600),
                       count($in['upgraded']), $security, max(0, (int) ($in['pending'] ?? 0)), $failedUnits, $firmware, Util::json($in), Util::sql()]);
        if ($kind === 'daily') {
            $db->prepare('UPDATE systems SET patch_failures = IF(? = \'succeeded\', 0, patch_failures + 1), last_patch_at = ?, reboot_required = ?, reboot_due = ? WHERE id = ?')
                ->execute([$status, Util::sql($finished), $reboot ? 1 : 0, $due ? Util::sql($due) : null, $system['id']]);
        } else {
            $db->prepare('UPDATE systems SET reboot_required = ?, reboot_due = COALESCE(?, reboot_due) WHERE id = ?')
                ->execute([$reboot ? 1 : 0, $due ? Util::sql($due) : null, $system['id']]);
        }
        if (count($in['upgraded']) > 0 || $firmware > 0) {
            // Something changed: a fresh inventory lets the flaws it fixed be resolved now, not in four hours.
            $db->prepare('UPDATE systems SET inventory_requested = 1 WHERE id = ?')->execute([$system['id']]);
        }
        $db->commit();
    }

    /**
     * Raises the patching alerts for a tenant: systems that failed to patch
     * on two consecutive days, and restarts overdue.
     */
    public static function watch(PDO $db, string $tenantId): void
    {
        $events = new Events($db);
        $st = $db->prepare("SELECT id, hostname, patch_failures, reboot_due FROM systems WHERE tenant_id = ? AND status = 'active'");
        $st->execute([$tenantId]);
        $failing = [];
        $overdue = [];
        foreach ($st->fetchAll() as $s) {
            $name = $s['hostname'] ?: $s['id'];
            if ((int) $s['patch_failures'] >= 2) {
                $failing[] = $s['id'];
                $events->raise($tenantId, 'patching.failing', 'warning', 'system', $s['id'], $name . ' has failed to patch on ' . $s['patch_failures'] . ' consecutive days');
            }
            if ($s['reboot_due'] !== null && Util::fromSql($s['reboot_due']) < Util::now()) {
                $overdue[] = $s['id'];
                $events->raise($tenantId, 'patching.restart_overdue', 'warning', 'system', $s['id'], $name . ' has not restarted to run its updated kernel or libraries, due since ' . substr($s['reboot_due'], 0, 16) . ' UTC');
            }
        }
        $events->clearExcept($tenantId, 'patching.failing', $failing);
        $events->clearExcept($tenantId, 'patching.restart_overdue', $overdue);
    }
}
