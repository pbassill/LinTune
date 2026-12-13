<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\HttpError;
use LinTune\Core\Util;
use PDO;

/**
 * Who may log in where, and who may become root.
 *
 * A grant lets the members of a user group log in to the systems of a system
 * group. A grant to sysadmin may also carry a sudo role, the commands its
 * members may run as root there; sudo always asks for the administrative
 * account's password and logs what is done. Two changes give root and so
 * need a second administrator: giving a person an administrative account,
 * and a grant that carries a sudo role. The request is recorded, and the
 * change is made only when a different global administrator approves it.
 */
final class Access
{
    public const APPROVAL_KINDS = [
        'admin_account' => 'Give a person an administrative account in sysadmin',
        'sudo_grant' => 'Let sysadmin use a sudo role on a system group',
        'login_bypass' => 'Let a person sign in without their security key on one system, for a day at most',
        'expedite' => 'Install named updates at once, outside the rings and the window',
        'breakglass_retrieval' => 'Release a system’s break-glass password',
        'enrolment_reset' => 'Give an enrolled person a new enrolment code, ending their sign-in',
        'admin_password_reset' => 'Clear an administrative account’s forgotten password',
        'config_exception' => 'Disapply one setting of a standard configuration, for a stated time',
        'disk_recovery_retrieval' => 'Release a disk volume’s recovery key',
    ];
    public const APPROVAL_DAYS = 7;

    public function __construct(private PDO $db, private string $tenantId)
    {
    }

    // --- sudo roles ---

    public function roles(): array
    {
        $st = $this->db->prepare('SELECT r.*, (SELECT COUNT(*) FROM grants g WHERE g.sudo_role_id = r.id) AS grant_count FROM sudo_roles r WHERE r.tenant_id = ? ORDER BY r.name');
        $st->execute([$this->tenantId]);
        return array_map(fn($r) => $r + ['command_list' => self::commandList($r['commands'])], $st->fetchAll());
    }

    public function role(string $id): array
    {
        if (!Util::isUuid($id)) {
            throw new HttpError(404, 'No such sudo role.');
        }
        $st = $this->db->prepare('SELECT * FROM sudo_roles WHERE id = ? AND tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        $r = $st->fetch() ?: throw new HttpError(404, 'No such sudo role.');
        return $r + ['command_list' => self::commandList($r['commands'])];
    }

    public static function commandList(string $commands): array
    {
        return array_values(array_filter(array_map('trim', explode("\n", $commands)), fn($c) => $c !== ''));
    }

    /** Returns a reason the commands are unacceptable, or null. The agent and signer check the same rules. */
    public static function checkCommands(array $cmds): ?string
    {
        if ($cmds === [] || count($cmds) > 100) {
            return 'A role has between 1 and 100 commands.';
        }
        foreach ($cmds as $c) {
            if ($c === 'ALL') {
                continue;
            }
            if (!str_starts_with($c, '/') || strlen($c) > 512 || preg_match('/[\x00-\x1f,:=\\\\]|NOPASSWD|SETENV|NOEXEC/i', $c)) {
                return 'Each command is ALL or a full path such as /usr/bin/systemctl restart apache2, without commas, colons, equals signs, backslashes or tags.';
            }
        }
        return null;
    }

    public function createRole(array $actor, string $name, string $description, string $commands, string $ip): string
    {
        $name = strtolower(trim($name));
        if (!preg_match('/^[a-z][a-z0-9_-]{0,39}$/', $name)) {
            throw new HttpError(400, 'A role name is 1 to 40 characters: lower-case letters, digits, hyphens and underscores, starting with a letter.');
        }
        $cmds = self::commandList(str_replace("\r", '', $commands));
        if (($p = self::checkCommands($cmds)) !== null) {
            throw new HttpError(400, $p);
        }
        $id = Util::uuid();
        try {
            $this->db->prepare('INSERT INTO sudo_roles (id, tenant_id, name, description, commands, created_at) VALUES (?,?,?,?,?,?)')
                ->execute([$id, $this->tenantId, $name, mb_substr(trim($description), 0, 500), implode("\n", $cmds), Util::sql()]);
        } catch (\PDOException) {
            throw new HttpError(409, 'A role with that name already exists.');
        }
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'sudo_role.created', 'sudo_role', $id, ['name' => $name, 'commands' => $cmds], $ip);
        return $id;
    }

    public function deleteRole(array $actor, string $id, string $ip): void
    {
        $r = $this->role($id);
        $this->db->beginTransaction();
        $this->db->prepare('DELETE FROM sudo_roles WHERE id = ?')->execute([$id]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'sudo_role.deleted', 'sudo_role', $id, ['name' => $r['name']], $ip);
        Identity::touch($this->db, $this->tenantId);
        $this->db->commit();
    }

    // --- grants ---

    public function grants(?string $userGroupId = null): array
    {
        $sql = 'SELECT x.*, ug.name AS user_group, ug.kind AS user_group_kind, sg.name AS system_group, sg.kind AS system_group_kind, r.name AS role
                FROM grants x JOIN user_groups ug ON ug.id = x.user_group_id JOIN system_groups sg ON sg.id = x.system_group_id
                LEFT JOIN sudo_roles r ON r.id = x.sudo_role_id WHERE x.tenant_id = ?';
        $args = [$this->tenantId];
        if ($userGroupId !== null) {
            $sql .= ' AND x.user_group_id = ?';
            $args[] = $userGroupId;
        }
        $st = $this->db->prepare($sql . ' ORDER BY ug.name, sg.name');
        $st->execute($args);
        return $st->fetchAll();
    }

    private function systemGroup(string $id): array
    {
        if (!Util::isUuid($id)) {
            throw new HttpError(404, 'No such system group.');
        }
        $st = $this->db->prepare('SELECT * FROM system_groups WHERE id = ? AND tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        return $st->fetch() ?: throw new HttpError(404, 'No such system group.');
    }

    /**
     * Makes a grant. One without a sudo role is made at once; one with a sudo
     * role becomes a request for approval, and its ID is returned as the
     * second element.
     */
    public function grant(array $actor, string $userGroupId, string $systemGroupId, ?string $roleId, string $ip): array
    {
        $dir = new Directory($this->db, $this->tenantId);
        $ug = $dir->group($userGroupId);
        $sg = $this->systemGroup($systemGroupId);
        $role = $roleId !== null && $roleId !== '' ? $this->role($roleId) : null;
        if ($role !== null && $ug['kind'] !== 'sysadmin') {
            throw new HttpError(400, 'Only the sysadmin group may hold a sudo role.');
        }
        $dup = $this->db->prepare('SELECT COUNT(*) FROM grants WHERE user_group_id = ? AND system_group_id = ? AND sudo_role_id <=> ?');
        $dup->execute([$ug['id'], $sg['id'], $role['id'] ?? null]);
        if ((int) $dup->fetchColumn() > 0) {
            throw new HttpError(409, 'That grant already exists.');
        }
        $payload = ['user_group_id' => $ug['id'], 'system_group_id' => $sg['id'], 'sudo_role_id' => $role['id'] ?? null];
        if ($role !== null) {
            return [null, $this->request($actor, 'sudo_grant', $payload,
                'Let sysadmin use the sudo role “' . $role['name'] . '” on ' . $sg['name'], $ip)];
        }
        return [$this->makeGrant($actor, $payload, $ip), null];
    }

    private function makeGrant(array $actor, array $p, string $ip): string
    {
        $id = Util::uuid();
        $own = !$this->db->inTransaction();
        if ($own) {
            $this->db->beginTransaction();
        }
        $this->db->prepare('INSERT INTO grants (id, tenant_id, user_group_id, system_group_id, sudo_role_id, created_by, created_at) VALUES (?,?,?,?,?,?,?)')
            ->execute([$id, $this->tenantId, $p['user_group_id'], $p['system_group_id'], $p['sudo_role_id'], $actor['id'], Util::sql()]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'grant.created', 'grant', $id, $p, $ip);
        Identity::touch($this->db, $this->tenantId);
        if ($own) {
            $this->db->commit();
        }
        return $id;
    }

    /** Withdrawing access needs no approval and takes effect at each system's next check-in. */
    public function revoke(array $actor, string $id, string $ip): void
    {
        if (!Util::isUuid($id)) {
            throw new HttpError(404, 'No such grant.');
        }
        $st = $this->db->prepare('SELECT * FROM grants WHERE id = ? AND tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        $g = $st->fetch() ?: throw new HttpError(404, 'No such grant.');
        $this->db->beginTransaction();
        $this->db->prepare('DELETE FROM grants WHERE id = ?')->execute([$id]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'grant.revoked', 'grant', $id,
            ['user_group_id' => $g['user_group_id'], 'system_group_id' => $g['system_group_id'], 'sudo_role_id' => $g['sudo_role_id']], $ip);
        Identity::touch($this->db, $this->tenantId);
        $this->db->commit();
    }

    // --- approvals ---

    public function request(array $actor, string $kind, array $payload, string $summary, string $ip): string
    {
        if (!isset(self::APPROVAL_KINDS[$kind])) {
            throw new HttpError(400, 'Unknown kind of request.');
        }
        $dup = $this->db->prepare("SELECT COUNT(*) FROM approvals WHERE tenant_id = ? AND kind = ? AND state = 'pending' AND payload = CAST(? AS JSON)");
        $dup->execute([$this->tenantId, $kind, Util::json($payload)]);
        if ((int) $dup->fetchColumn() > 0) {
            throw new HttpError(409, 'The same request is already waiting for approval.');
        }
        $id = Util::uuid();
        $own = !$this->db->inTransaction();
        if ($own) {
            $this->db->beginTransaction();
        }
        $this->db->prepare("INSERT INTO approvals (id, tenant_id, kind, payload, summary, state, requested_by, requested_at) VALUES (?,?,?,?,?, 'pending', ?, ?)")
            ->execute([$id, $this->tenantId, $kind, Util::json($payload), mb_substr($summary, 0, 300), $actor['id'], Util::sql()]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'approval.requested', 'approval', $id, ['kind' => $kind, 'summary' => $summary], $ip);
        if ($own) {
            $this->db->commit();
        }
        return $id;
    }

    public function approvals(string $state = 'pending', int $limit = 100): array
    {
        $st = $this->db->prepare('SELECT p.*, a.username AS requested_by_name, d.username AS decided_by_name FROM approvals p
                                  JOIN admins a ON a.id = p.requested_by LEFT JOIN admins d ON d.id = p.decided_by
                                  WHERE p.tenant_id = ? AND p.state = ? ORDER BY p.requested_at DESC LIMIT ' . max(1, min($limit, 500)));
        $st->execute([$this->tenantId, $state]);
        return $st->fetchAll();
    }

    public function pendingCount(): int
    {
        $st = $this->db->prepare("SELECT COUNT(*) FROM approvals WHERE tenant_id = ? AND state = 'pending'");
        $st->execute([$this->tenantId]);
        return (int) $st->fetchColumn();
    }

    /**
     * Approves or rejects a request. The approver must be a different
     * administrator from the one who asked, and the request must be recent.
     */
    public function decide(array $actor, string $id, bool $approve, string $ip): ?array
    {
        $result = null;
        if (!Util::isUuid($id)) {
            throw new HttpError(404, 'No such request.');
        }
        $this->db->beginTransaction();
        try {
            $st = $this->db->prepare("SELECT * FROM approvals WHERE id = ? AND tenant_id = ? AND state = 'pending' FOR UPDATE");
            $st->execute([$id, $this->tenantId]);
            $p = $st->fetch() ?: throw new HttpError(404, 'No such request is waiting.');
            if ($p['requested_by'] === $actor['id'] && $approve) {
                throw new HttpError(403, 'A second administrator must approve this; you made the request.');
            }
            if ($approve && Util::fromSql($p['requested_at']) < Util::now()->modify('-' . self::APPROVAL_DAYS . ' days')) {
                throw new HttpError(409, 'This request is more than ' . self::APPROVAL_DAYS . ' days old. Reject it and ask again.');
            }
            $payload = json_decode((string) $p['payload'], true, 8, JSON_THROW_ON_ERROR);
            $dir = new Directory($this->db, $this->tenantId);
            if ($approve) {
                match ($p['kind']) {
                    'admin_account' => $dir->grantAdminAccount($actor, (string) $payload['person_id'], $ip),
                    'sudo_grant' => $this->makeGrant($actor, $payload + ['sudo_role_id' => null], $ip),
                    'login_bypass' => $this->makeBypass($actor, $payload, $ip),
                    'breakglass_retrieval' => (new Breakglass($this->db, $this->tenantId))->approve((string) $payload['retrieval_id']),
                    'enrolment_reset' => $result = ['code' => $dir->newEnrolmentCode($actor, (string) $payload['user_id'], $ip),
                                                    'user_id' => (string) $payload['user_id']],
                    'admin_password_reset' => $dir->clearAdminPassword($actor, (string) $payload['person_id'], $ip),
                    'expedite' => (new Patching($this->db, $this->tenantId))->approveExpedite((string) $payload['expedite_id']),
                    'config_exception' => (new Standards($this->db, $this->tenantId))->approveException((string) $payload['exception_id']),
                    'disk_recovery_retrieval' => (new Disks($this->db, $this->tenantId))->approve((string) $payload['retrieval_id']),
                };
            } elseif ($p['kind'] === 'breakglass_retrieval') {
                (new Breakglass($this->db, $this->tenantId))->reject((string) $payload['retrieval_id']);
            } elseif ($p['kind'] === 'expedite') {
                (new Patching($this->db, $this->tenantId))->rejectExpedite((string) $payload['expedite_id']);
            } elseif ($p['kind'] === 'config_exception') {
                (new Standards($this->db, $this->tenantId))->rejectException((string) $payload['exception_id']);
            } elseif ($p['kind'] === 'disk_recovery_retrieval') {
                (new Disks($this->db, $this->tenantId))->reject((string) $payload['retrieval_id']);
            }
            $this->db->prepare('UPDATE approvals SET state = ?, decided_by = ?, decided_at = ? WHERE id = ?')
                ->execute([$approve ? 'approved' : 'rejected', $actor['id'], Util::sql(), $id]);
            Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], $approve ? 'approval.approved' : 'approval.rejected', 'approval', $id,
                ['kind' => $p['kind'], 'summary' => $p['summary']], $ip);
            $this->db->commit();
        } catch (\Throwable $t) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $t;
        }
        return $result;
    }

    // --- sign-in without a security key ---

    public const BYPASS_MAX_HOURS = 24;

    /**
     * Asks for a person to be let in without their security key on one
     * system, for a few hours, when their key is lost or broken.
     */
    public function requestBypass(array $actor, string $userId, string $systemId, int $hours, string $reason, string $ip): string
    {
        $u = (new Directory($this->db, $this->tenantId))->user($userId);
        $s = (new Estate($this->db, $this->tenantId))->system($systemId);
        $reason = trim($reason);
        if ($hours < 1 || $hours > self::BYPASS_MAX_HOURS || mb_strlen($reason) < 5 || mb_strlen($reason) > 200) {
            throw new HttpError(400, 'A bypass lasts 1 to 24 hours and needs a reason.');
        }
        if ($u['kind'] !== 'person' || $u['status'] !== 'active' || $s['class'] !== 'workstation') {
            throw new HttpError(409, 'A bypass is for an active person, on a workstation.');
        }
        return $this->request($actor, 'login_bypass', ['user_id' => $u['id'], 'system_id' => $s['id'], 'hours' => $hours, 'reason' => $reason],
            'Let ' . $u['display_name'] . ' sign in to ' . ($s['hostname'] ?: $s['id']) . ' without a security key for ' . $hours . ' hour' . ($hours === 1 ? '' : 's') . ': ' . $reason, $ip);
    }

    private function makeBypass(array $actor, array $p, string $ip): void
    {
        $now = Util::now();
        $hours = max(1, min(self::BYPASS_MAX_HOURS, (int) $p['hours']));
        $id = Util::uuid();
        $this->db->prepare('INSERT INTO login_bypasses (id, tenant_id, user_id, system_id, reason, starts_at, expires_at, created_by) VALUES (?,?,?,?,?,?,?,?)')
            ->execute([$id, $this->tenantId, $p['user_id'], $p['system_id'], mb_substr((string) $p['reason'], 0, 200), Util::sql($now),
                       Util::sql($now->modify('+' . $hours . ' hours')), $actor['id']]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'login_bypass.granted', 'user', (string) $p['user_id'],
            ['system' => $p['system_id'], 'hours' => $hours], $ip);
        // The worker raises the alert, which stays open while the bypass lasts.
        Identity::touch($this->db, $this->tenantId);
    }

    public function bypasses(?string $userId = null): array
    {
        $sql = 'SELECT b.*, u.username, s.hostname FROM login_bypasses b JOIN users u ON u.id = b.user_id JOIN systems s ON s.id = b.system_id
                WHERE b.tenant_id = ? AND b.expires_at > ? AND b.ended_at IS NULL';
        $args = [$this->tenantId, Util::sql()];
        if ($userId !== null) {
            $sql .= ' AND b.user_id = ?';
            $args[] = $userId;
        }
        $st = $this->db->prepare($sql . ' ORDER BY b.expires_at');
        $st->execute($args);
        return $st->fetchAll();
    }
}
