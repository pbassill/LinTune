<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\Config;
use LinTune\Core\HttpError;
use LinTune\Core\Util;
use PDO;

/** Systems, groups and enrolment tokens within a tenant. */
final class Estate
{
    /** Seconds without a heartbeat after which a server is reported silent. */
    public const SERVER_SILENT = 300;
    /** Workstations come and go; one is offline after 15 minutes and silent after 7 days. */
    public const WORKSTATION_OFFLINE = 900;
    public const WORKSTATION_SILENT = 604800;

    public function __construct(private PDO $db, private string $tenantId)
    {
    }

    /** Presence as shown in the console: online, offline, silent or never. */
    public static function presence(array $s): string
    {
        if ($s['status'] === 'retired') {
            return 'retired';
        }
        $seen = Util::fromSql($s['last_seen_at'] ?? null);
        if ($seen === null) {
            return 'never';
        }
        $age = Util::now()->getTimestamp() - $seen->getTimestamp();
        if ($s['class'] === 'server') {
            return $age <= self::SERVER_SILENT ? 'online' : 'silent';
        }
        return match (true) {
            $age <= self::WORKSTATION_OFFLINE => 'online',
            $age <= self::WORKSTATION_SILENT => 'offline',
            default => 'silent',
        };
    }

    public function counts(): array
    {
        $out = ['total' => 0, 'pending' => 0, 'online' => 0, 'offline' => 0, 'silent' => 0, 'never' => 0, 'workstation' => 0, 'server' => 0];
        $st = $this->db->prepare("SELECT status, class, last_seen_at FROM systems WHERE tenant_id = ? AND status <> 'retired'");
        $st->execute([$this->tenantId]);
        foreach ($st as $s) {
            $out['total']++;
            $out[$s['class']]++;
            if ($s['status'] === 'pending') {
                $out['pending']++;
            }
            $out[self::presence($s)]++;
        }
        return $out;
    }

    public function systems(string $filter = '', string $search = ''): array
    {
        $sql = 'SELECT * FROM systems WHERE tenant_id = ?';
        $args = [$this->tenantId];
        if ($filter === 'pending') {
            $sql .= " AND status = 'pending'";
        } elseif ($filter === 'retired') {
            $sql .= " AND status = 'retired'";
        } elseif (in_array($filter, ['workstation', 'server'], true)) {
            $sql .= " AND status <> 'retired' AND class = ?";
            $args[] = $filter;
        } else {
            $sql .= " AND status <> 'retired'";
        }
        if ($search !== '') {
            $sql .= ' AND (hostname LIKE ? OR id = ? OR product_serial = ?)';
            $args[] = '%' . addcslashes($search, '%_\\') . '%';
            $args[] = $search;
            $args[] = $search;
        }
        $sql .= ' ORDER BY hostname, id LIMIT 1000';
        $st = $this->db->prepare($sql);
        $st->execute($args);
        $rows = $st->fetchAll();
        if ($filter === 'silent') {
            $rows = array_values(array_filter($rows, fn($s) => self::presence($s) === 'silent'));
        }
        return $rows;
    }

    public function system(string $id): array
    {
        if (!Util::isUuid($id)) {
            throw new HttpError(404, 'No such system.');
        }
        $st = $this->db->prepare('SELECT * FROM systems WHERE id = ? AND tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        $s = $st->fetch();
        if (!$s) {
            throw new HttpError(404, 'No such system.');
        }
        return $s;
    }

    public function facts(string $systemId): array
    {
        $st = $this->db->prepare('SELECT facts FROM system_facts WHERE system_id = ?');
        $st->execute([$systemId]);
        $f = $st->fetchColumn();
        return $f ? (json_decode($f, true) ?: []) : [];
    }

    public function packages(string $systemId, string $search = ''): array
    {
        $sql = 'SELECT name, version, arch, component FROM system_packages WHERE system_id = ?';
        $args = [$systemId];
        if ($search !== '') {
            $sql .= ' AND name LIKE ?';
            $args[] = '%' . addcslashes($search, '%_\\') . '%';
        }
        $st = $this->db->prepare($sql . ' ORDER BY name LIMIT 5000');
        $st->execute($args);
        return $st->fetchAll();
    }

    public function packageCount(string $systemId): int
    {
        $st = $this->db->prepare('SELECT COUNT(*) FROM system_packages WHERE system_id = ?');
        $st->execute([$systemId]);
        return (int) $st->fetchColumn();
    }

    public function latestReport(string $systemId): ?array
    {
        $st = $this->db->prepare('SELECT * FROM reports WHERE system_id = ? ORDER BY id DESC LIMIT 1');
        $st->execute([$systemId]);
        return $st->fetch() ?: null;
    }

    public function certificates(string $systemId): array
    {
        $st = $this->db->prepare('SELECT * FROM system_certificates WHERE system_id = ? ORDER BY issued_at DESC');
        $st->execute([$systemId]);
        return $st->fetchAll();
    }

    public function approve(array $actor, string $id, string $ip): void
    {
        $s = $this->system($id);
        if ($s['status'] !== 'pending') {
            throw new HttpError(409, 'Only a pending system can be approved.');
        }
        $this->db->beginTransaction();
        $this->db->prepare("UPDATE systems SET status = 'active', approved_at = ?, approved_by = ?, desired_generation = GREATEST(desired_generation, 1) WHERE id = ?")
            ->execute([Util::sql(), $actor['id'], $id]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'system.approved', 'system', $id, ['hostname' => $s['hostname']], $ip);
        $this->db->commit();
    }

    public function retire(array $actor, string $id, string $ip): void
    {
        $s = $this->system($id);
        if ($s['status'] === 'retired') {
            return;
        }
        $now = Util::sql();
        $this->db->beginTransaction();
        $this->db->prepare("UPDATE systems SET status = 'retired', retired_at = ? WHERE id = ?")->execute([$now, $id]);
        $this->db->prepare('UPDATE system_certificates SET revoked_at = ? WHERE system_id = ? AND revoked_at IS NULL')->execute([$now, $id]);
        $this->db->prepare('DELETE FROM group_members WHERE system_id = ?')->execute([$id]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'system.retired', 'system', $id, ['hostname' => $s['hostname']], $ip);
        $this->db->commit();
    }

    public function setClass(array $actor, string $id, string $class, string $ip): void
    {
        if (!in_array($class, ['workstation', 'server'], true)) {
            throw new HttpError(400, 'Unknown class.');
        }
        $s = $this->system($id);
        $this->db->prepare('UPDATE systems SET class = ?, desired_generation = desired_generation + 1 WHERE id = ?')->execute([$class, $id]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'system.class_set', 'system', $id, ['from' => $s['class'], 'to' => $class], $ip);
    }

    /**
     * Moves a system between observe mode, in which its agent changes
     * nothing, and enforce mode. A new generation is signed at once.
     */
    public function setMode(array $actor, string $id, string $mode, string $ip): void
    {
        if (!in_array($mode, ['enforce', 'observe'], true)) {
            throw new HttpError(400, 'Unknown mode.');
        }
        $s = $this->system($id);
        if ($s['mode'] === $mode) {
            return;
        }
        $this->db->beginTransaction();
        $this->db->prepare('UPDATE systems SET mode = ?, desired_generation = desired_generation + 1 WHERE id = ?')->execute([$mode, $id]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'system.mode_set', 'system', $id,
            ['from' => $s['mode'], 'to' => $mode, 'hostname' => $s['hostname']], $ip);
        $this->db->commit();
    }

    public function requestInventory(array $actor, string $id, string $ip): void
    {
        $this->system($id);
        $this->db->prepare('UPDATE systems SET inventory_requested = 1 WHERE id = ?')->execute([$id]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'system.inventory_requested', 'system', $id, [], $ip);
    }

    // --- groups ---

    public function groups(): array
    {
        $st = $this->db->prepare("SELECT g.*, (SELECT COUNT(*) FROM group_members m JOIN systems s ON s.id = m.system_id AND s.status <> 'retired' WHERE m.group_id = g.id) AS members
                                  FROM system_groups g WHERE g.tenant_id = ? ORDER BY g.kind <> 'static', g.name");
        $st->execute([$this->tenantId]);
        $rows = $st->fetchAll();
        $c = $this->counts();
        foreach ($rows as &$g) {
            $g['members'] = match ($g['kind']) {
                'builtin_all' => $c['total'],
                'builtin_workstations' => $c['workstation'],
                'builtin_servers' => $c['server'],
                default => (int) $g['members'],
            };
        }
        return $rows;
    }

    public function group(string $id): array
    {
        if (!Util::isUuid($id)) {
            throw new HttpError(404, 'No such group.');
        }
        $st = $this->db->prepare('SELECT * FROM system_groups WHERE id = ? AND tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        $g = $st->fetch();
        if (!$g) {
            throw new HttpError(404, 'No such group.');
        }
        return $g;
    }

    public function groupMembers(array $g): array
    {
        if ($g['kind'] === 'static') {
            $st = $this->db->prepare("SELECT s.* FROM group_members m JOIN systems s ON s.id = m.system_id WHERE m.group_id = ? AND s.status <> 'retired' ORDER BY s.hostname");
            $st->execute([$g['id']]);
            return $st->fetchAll();
        }
        $filter = ['builtin_workstations' => 'workstation', 'builtin_servers' => 'server'][$g['kind']] ?? '';
        return $this->systems($filter);
    }

    public function groupsOf(string $systemId): array
    {
        $st = $this->db->prepare('SELECT g.* FROM group_members m JOIN system_groups g ON g.id = m.group_id WHERE m.system_id = ? ORDER BY g.name');
        $st->execute([$systemId]);
        return $st->fetchAll();
    }

    public function createGroup(array $actor, string $name, string $description, string $ip): string
    {
        $name = trim($name);
        if ($name === '' || mb_strlen($name) > 120) {
            throw new HttpError(400, 'A group needs a name of up to 120 characters.');
        }
        $id = Util::uuid();
        try {
            $this->db->prepare("INSERT INTO system_groups (id, tenant_id, name, description, kind, created_at) VALUES (?,?,?,?, 'static', ?)")
                ->execute([$id, $this->tenantId, $name, mb_substr($description, 0, 500), Util::sql()]);
        } catch (\PDOException) {
            throw new HttpError(409, 'A group with that name already exists.');
        }
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'group.created', 'group', $id, ['name' => $name], $ip);
        return $id;
    }

    public function deleteGroup(array $actor, string $id, string $ip): void
    {
        $g = $this->group($id);
        if ($g['kind'] !== 'static') {
            throw new HttpError(409, 'Built-in groups cannot be deleted.');
        }
        $this->db->prepare('DELETE FROM system_groups WHERE id = ?')->execute([$id]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'group.deleted', 'group', $id, ['name' => $g['name']], $ip);
    }

    public function setMembership(array $actor, string $groupId, string $systemId, bool $member, string $ip): void
    {
        $g = $this->group($groupId);
        if ($g['kind'] !== 'static') {
            throw new HttpError(409, 'Membership of built-in groups follows the systems themselves.');
        }
        $s = $this->system($systemId);
        if ($member) {
            $this->db->prepare('INSERT IGNORE INTO group_members (group_id, system_id, added_at) VALUES (?,?,?)')->execute([$groupId, $systemId, Util::sql()]);
        } else {
            $this->db->prepare('DELETE FROM group_members WHERE group_id = ? AND system_id = ?')->execute([$groupId, $systemId]);
        }
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], $member ? 'group.member_added' : 'group.member_removed',
            'group', $groupId, ['system_id' => $systemId, 'hostname' => $s['hostname']], $ip);
    }

    // --- enrolment tokens ---

    public function tokens(): array
    {
        $st = $this->db->prepare('SELECT t.*, g.name AS group_name, a.username AS creator FROM enrolment_tokens t
                                  LEFT JOIN system_groups g ON g.id = t.group_id LEFT JOIN admins a ON a.id = t.created_by
                                  WHERE t.tenant_id = ? ORDER BY t.created_at DESC LIMIT 200');
        $st->execute([$this->tenantId]);
        return $st->fetchAll();
    }

    /** Creates a token and returns the full token string, which is shown once and never stored. */
    public function createToken(array $actor, string $name, ?string $groupId, int $maxUses, int $hours, bool $preApproved, string $ip, string $purpose = 'manual', string $mode = 'enforce'): string
    {
        $name = trim($name);
        if ($name === '' || mb_strlen($name) > 120) {
            throw new HttpError(400, 'A token needs a name of up to 120 characters.');
        }
        if ($maxUses < 1 || $maxUses > 10000 || $hours < 1 || $hours > 24 * 90) {
            throw new HttpError(400, 'Uses must be between 1 and 10,000 and validity between 1 hour and 90 days.');
        }
        if ($groupId !== null && $groupId !== '') {
            $g = $this->group($groupId);
            if ($g['kind'] !== 'static') {
                throw new HttpError(400, 'Tokens can place systems only in static groups.');
            }
        } else {
            $groupId = null;
        }
        $fingerprint = (string) Config::get('root_fingerprint', '');
        $agentUrl = (string) Config::get('agent_url', '');
        if (strlen($fingerprint) !== 64 || !str_starts_with($agentUrl, 'https://')) {
            throw new HttpError(500, 'The server is not configured with an agent address and root fingerprint.');
        }
        $secret = Util::token(32);
        $id = Util::uuid();
        $expires = Util::now()->modify("+{$hours} hours");
        $this->db->beginTransaction();
        $this->db->prepare('INSERT INTO enrolment_tokens (id, tenant_id, name, secret_hash, group_id, max_uses, pre_approved, purpose, mode, expires_at, created_by, created_at)
                            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)')
            ->execute([$id, $this->tenantId, mb_substr($name, 0, 120), hash('sha256', $secret), $groupId, $maxUses, $preApproved ? 1 : 0,
                       $purpose === 'build' ? 'build' : 'manual', $mode === 'observe' ? 'observe' : 'enforce', Util::sql($expires), $actor['id'], Util::sql()]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'token.created', 'token', $id,
            ['name' => $name, 'max_uses' => $maxUses, 'pre_approved' => $preApproved, 'purpose' => $purpose, 'mode' => $mode, 'expires_at' => Util::sql($expires)], $ip);
        $this->db->commit();
        return 'lt1.' . Util::base64url(Util::json(['u' => $agentUrl, 'f' => $fingerprint, 's' => $secret]));
    }

    public function revokeToken(array $actor, string $id, string $ip): void
    {
        if (!Util::isUuid($id)) {
            throw new HttpError(404, 'No such token.');
        }
        $st = $this->db->prepare('UPDATE enrolment_tokens SET revoked_at = ? WHERE id = ? AND tenant_id = ? AND revoked_at IS NULL');
        $st->execute([Util::sql(), $id, $this->tenantId]);
        if ($st->rowCount() > 0) {
            Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'token.revoked', 'token', $id, [], $ip);
        }
    }

    // --- administrators ---

    public function admins(): array
    {
        $st = $this->db->prepare('SELECT id, username, display_name, email, role, status, last_login_at, totp_secret_enc IS NOT NULL AS has_mfa, locked_until, created_at
                                  FROM admins WHERE tenant_id = ? ORDER BY username');
        $st->execute([$this->tenantId]);
        return $st->fetchAll();
    }
}
