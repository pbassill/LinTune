<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use PDO;

/**
 * Turns the directory and its grants into the identity resources of each
 * system's manifest. The signing service checks every resource against the
 * same rules as the agent (see core/resources), so nothing here can grant
 * more than those rules allow, whatever the database holds.
 *
 * Root and SSH are closed on a system only once someone can still administer
 * it: an active administrative account with a sudo role granted there. Until
 * then LinTune manages the system's accounts and leaves its existing
 * administration alone, and the console says so (identity.no_admin).
 */
final class Identity
{
    /** How long a removed account is still listed, so that systems that were offline remove it too. */
    public const REMOVED_LISTED_DAYS = 90;

    /**
     * Marks every active system of a tenant as needing a new manifest. Called
     * inside the transaction of any change to the directory or its grants.
     */
    public static function touch(PDO $db, string $tenantId): void
    {
        $db->prepare("UPDATE systems SET desired_generation = desired_generation + 1 WHERE tenant_id = ? AND status = 'active' AND mode = 'enforce'")
            ->execute([$tenantId]);
    }

    /** Everything about one tenant that its systems' identity depends on. */
    public static function load(PDO $db, string $tenantId, ?string $sshCa): array
    {
        $q = function (string $sql) use ($db, $tenantId): array {
            $st = $db->prepare($sql);
            $st->execute([$tenantId]);
            return $st->fetchAll();
        };
        $users = $q("SELECT id, username, display_name, uid, kind, status, shell, password_hash FROM users WHERE tenant_id = ?
                     AND (status <> 'removed' OR removed_at > UTC_TIMESTAMP() - INTERVAL " . self::REMOVED_LISTED_DAYS . ' DAY)');
        $members = [];
        foreach ($q('SELECT m.group_id, m.user_id FROM user_group_members m JOIN user_groups g ON g.id = m.group_id WHERE g.tenant_id = ?') as $m) {
            $members[$m['group_id']][] = $m['user_id'];
        }
        $tenant = $q('SELECT home_policy FROM tenants WHERE id = ?')[0] ?? ['home_policy' => 'retain'];
        return [
            'users' => array_column($users, null, 'id'),
            'groups' => array_column($q('SELECT id, name, gid, kind FROM user_groups WHERE tenant_id = ?'), null, 'id'),
            'members' => $members,
            'grants' => $q('SELECT user_group_id, system_group_id, sudo_role_id FROM grants WHERE tenant_id = ?'),
            'roles' => array_column($q('SELECT id, name, commands FROM sudo_roles WHERE tenant_id = ?'), null, 'id'),
            'home_policy' => $tenant['home_policy'],
            'ssh_ca' => $sshCa,
        ];
    }

    /** The system groups a system is in, built-in ones included. */
    public static function systemGroupsOf(PDO $db, string $tenantId, string $systemId, string $class): array
    {
        $st = $db->prepare("SELECT g.id FROM system_groups g WHERE g.tenant_id = ? AND (g.kind = 'builtin_all' OR g.kind = ?
                            OR g.id IN (SELECT m.group_id FROM group_members m WHERE m.system_id = ?))");
        $st->execute([$tenantId, $class === 'workstation' ? 'builtin_workstations' : 'builtin_servers', $systemId]);
        return $st->fetchAll(PDO::FETCH_COLUMN);
    }

    /**
     * The identity resources for a system in the given system groups. Pure:
     * it reads only its arguments, so that it can be tested without a
     * database. Returns [resources, whether privilege is closed].
     */
    public static function build(array $t, array $systemGroupIds): array
    {
        $in = array_flip($systemGroupIds);
        $granted = [];
        $roleIds = [];
        foreach ($t['grants'] as $g) {
            if (!isset($in[$g['system_group_id']], $t['groups'][$g['user_group_id']])) {
                continue;
            }
            $granted[$g['user_group_id']] = true;
            if ($g['sudo_role_id'] !== null && $t['groups'][$g['user_group_id']]['kind'] === 'sysadmin' && isset($t['roles'][$g['sudo_role_id']])) {
                $roleIds[$g['sudo_role_id']] = true;
            }
        }

        $res = [['kind' => 'group', 'id' => Directory::SYSADMIN, 'spec' => ['gid' => Directory::SYSADMIN_GID]]];
        $groupsOfUser = [];
        foreach (array_keys($granted) as $gid) {
            $g = $t['groups'][$gid];
            if ($g['kind'] !== 'sysadmin') {
                $res[] = ['kind' => 'group', 'id' => $g['name'], 'spec' => ['gid' => (int) $g['gid']]];
            }
            foreach ($t['members'][$gid] ?? [] as $uid) {
                $groupsOfUser[$uid][] = $g['name'];
            }
        }

        $accounts = [];
        $activeAdmins = 0;
        foreach ($t['users'] as $id => $u) {
            $name = $u['username'];
            if ($u['status'] === 'removed') {
                $accounts[$name] = ['kind' => 'account', 'id' => $name, 'spec' => [
                    'uid' => (int) $u['uid'], 'full_name' => '', 'shell' => $u['shell'], 'home' => '/home/' . $name,
                    'state' => 'absent', 'groups' => [], 'home_policy' => $t['home_policy']]];
                continue;
            }
            if (!isset($groupsOfUser[$id])) {
                continue; // not granted here: the agent disables it if it exists
            }
            $groups = array_values(array_unique($groupsOfUser[$id]));
            sort($groups);
            if ($u['kind'] !== 'admin') {
                $groups = array_values(array_diff($groups, [Directory::SYSADMIN]));
            }
            $active = in_array($u['status'], ['staged', 'active'], true);
            $spec = ['uid' => (int) $u['uid'], 'full_name' => $u['display_name'], 'shell' => $u['shell'], 'home' => '/home/' . $name,
                     'state' => $active ? 'active' : 'disabled', 'groups' => $groups];
            if ($u['password_hash'] !== null && preg_match('/^\$6\$/', (string) $u['password_hash'])) {
                $spec['password_hash'] = $u['password_hash'];
            }
            if ($u['kind'] === 'admin' && $active && $u['status'] === 'active' && in_array(Directory::SYSADMIN, $groups, true)) {
                $activeAdmins++;
            }
            $accounts[$name] = ['kind' => 'account', 'id' => $name, 'spec' => $spec];
        }
        ksort($accounts);
        array_push($res, ...array_values($accounts));

        $closed = $activeAdmins > 0 && $roleIds !== [];
        if ($closed) {
            $roles = [];
            foreach (array_keys($roleIds) as $rid) {
                $r = $t['roles'][$rid];
                $roles[$r['name']] = ['kind' => 'sudo_role', 'id' => $r['name'],
                                      'spec' => ['group' => Directory::SYSADMIN, 'commands' => Access::commandList($r['commands'])]];
            }
            ksort($roles);
            array_push($res, ...array_values($roles));
            $res[] = ['kind' => 'root_policy', 'id' => 'root', 'spec' => ['allowed' => new \stdClass()]];
            if ($t['ssh_ca'] !== null && $t['ssh_ca'] !== '') {
                $res[] = ['kind' => 'ssh_policy', 'id' => 'sshd', 'spec' => ['trusted_user_ca_keys' => [$t['ssh_ca']]]];
            }
        }
        return [$res, $closed];
    }
}
