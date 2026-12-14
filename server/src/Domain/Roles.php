<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\HttpError;
use PDO;

/**
 * Roles: the kinds of machine LinTune supplies as examples (the office,
 * penetration testing and SOC workstations, the key issuing station and the
 * cracking server), each with its standard tooling, its configuration, its
 * standards and who may log in.
 *
 * A tenant adopts a role into a system group of its own. Adoption adds what
 * is missing and nothing else, so it can be repeated once a repository has
 * been added, and it never changes what an administrator has already made:
 * an application already in the catalogue, a profile of the same name, an
 * assignment already in place. After adoption the group, its applications
 * and its profile are the tenant's own, changed in the console like
 * anything else. Tools that LinTune's toolkit pipeline is to build, licensed
 * products installed by their own installers, and services used in the
 * browser are listed, so that the role is complete on paper, and deployed by
 * nothing.
 */
final class Roles
{
    /** Sources that become applications in the catalogue. */
    public const DEPLOYED = ['main', 'universe', 'restricted', 'snap'];
    public const SOURCES = [
        'main' => 'Ubuntu main', 'universe' => 'Ubuntu universe, watched', 'restricted' => 'Ubuntu restricted', 'snap' => 'Snap Store',
        'repository' => "The publisher's repository", 'toolkit' => 'LinTune toolkit', 'publisher' => 'The publisher, by licence',
        'web' => 'In the browser', 'planned' => 'A later part of LinTune',
    ];

    private static ?array $data = null;

    public function __construct(private PDO $db, private string $tenantId)
    {
    }

    // ---------------------------------------------------------------- data

    public static function data(): array
    {
        if (self::$data !== null) {
            return self::$data;
        }
        $doc = null;
        foreach ([dirname(__DIR__, 2) . '/data/roles.json', dirname(__DIR__, 3) . '/core/catalogue/roles.json'] as $path) {
            if (is_readable($path)) {
                $doc = json_decode((string) file_get_contents($path), true);
                break;
            }
        }
        if (!is_array($doc['roles'] ?? null) || !is_array($doc['repositories'] ?? null)) {
            throw new \RuntimeException('the role catalogue is missing');
        }
        $roles = [];
        foreach ($doc['roles'] as $r) {
            $roles[$r['id']] = $r;
        }
        uasort($roles, fn($a, $b) => $a['order'] <=> $b['order']);
        $repos = [];
        foreach ($doc['repositories'] as $r) {
            $repos[$r['id']] = $r;
        }
        return self::$data = ['roles' => $roles, 'repositories' => $repos];
    }

    /** For tests: use this catalogue in place of the installed one. */
    public static function useData(?array $data): void
    {
        self::$data = $data;
    }

    public static function all(): array
    {
        return self::data()['roles'];
    }

    public static function role(string $id): array
    {
        return self::all()[$id] ?? throw new HttpError(404, 'No such role.');
    }

    /** The role and those it extends, the most basic first. */
    public static function chain(string $id): array
    {
        $chain = [];
        for ($r = self::role($id); ; $r = self::role($r['extends'])) {
            if (isset($chain[$r['id']])) {
                break;
            }
            $chain = [$r['id'] => $r] + $chain;
            if (empty($r['extends'])) {
                break;
            }
        }
        return array_values($chain);
    }

    /** Where an item comes from: its kind of source, and the repository it names. */
    public static function source(array $item): array
    {
        $s = (string) $item['source'];
        return str_starts_with($s, 'repository:') ? ['repository', substr($s, 11)] : [$s, null];
    }

    public static function deployed(array $item): bool
    {
        [$kind] = self::source($item);
        return $kind === 'repository' || in_array($kind, self::DEPLOYED, true);
    }

    // ---------------------------------------------------------------- plan

    /**
     * What adopting the role would do here, item by item, against what the
     * tenant already has. Nothing is changed.
     */
    public function plan(string $id): array
    {
        $role = self::role($id);
        $chain = self::chain($id);
        $group = $this->groupNamed($role['group']);
        $apps = [];
        foreach ($this->db->query('SELECT id, name, kind, package, repository_id FROM applications WHERE tenant_id = ' . $this->db->quote($this->tenantId)) as $a) {
            $apps[$a['kind'] . ':' . $a['package']] = $a;
        }
        $assigned = [];
        if ($group !== null) {
            $st = $this->db->prepare("SELECT application_id, intent FROM app_assignments WHERE tenant_id = ? AND target_type = 'group' AND target_id = ?");
            $st->execute([$this->tenantId, $group['id']]);
            foreach ($st as $r) {
                $assigned[$r['application_id']] = $r['intent'];
            }
        }
        $tenantRepos = [];
        foreach ($this->db->query('SELECT id, name, uri FROM repositories WHERE tenant_id = ' . $this->db->quote($this->tenantId)) as $r) {
            $tenantRepos[rtrim($r['uri'], '/')] = $r;
        }
        $policy = (new Applications($this->db, $this->tenantId))->componentPolicy();

        $items = [];
        $seen = [];
        $repos = [];
        $universe = [];
        foreach ($chain as $r) {
            foreach ($r['items'] as $it) {
                [$kind, $repoId] = self::source($it);
                $row = ['item' => $it, 'role' => $r['name'], 'kind' => $kind, 'action' => 'listed', 'app' => null, 'repository' => null];
                if (self::deployed($it)) {
                    $key = $it['kind'] . ':' . $it['package'];
                    if (isset($seen[$key])) {
                        continue; // one application, however many needs it serves
                    }
                    $seen[$key] = true;
                    $row['app'] = $apps[$key] ?? null;
                    if ($repoId !== null) {
                        $def = self::data()['repositories'][$repoId];
                        $row['repository'] = $tenantRepos[rtrim($def['uri'], '/')] ?? null;
                        $repos[$repoId] = ['def' => $def, 'here' => $row['repository']];
                    }
                    if ($kind === 'universe' && !in_array($it['package'], $policy['exceptions'], true)) {
                        $universe[$it['package']] = true;
                    }
                    $row['action'] = match (true) {
                        $row['app'] !== null && ($assigned[$row['app']['id']] ?? null) === 'required' => 'present',
                        $row['app'] !== null && isset($assigned[$row['app']['id']]) => 'conflict',
                        $row['app'] !== null => 'assign',
                        $repoId !== null && $row['repository'] === null => 'blocked',
                        default => 'add',
                    };
                }
                $items[] = $row;
            }
        }

        $profiles = [];
        foreach ($chain as $r) {
            if (!empty($r['profile'])) {
                $st = $this->db->prepare('SELECT id FROM config_profiles WHERE tenant_id = ? AND name = ?');
                $st->execute([$this->tenantId, $r['profile']['name']]);
                $pid = $st->fetchColumn() ?: null;
                $isAssigned = false;
                if ($pid !== null && $group !== null) {
                    $st = $this->db->prepare("SELECT 1 FROM config_assignments WHERE profile_id = ? AND target_type = 'group' AND target_id = ?");
                    $st->execute([$pid, $group['id']]);
                    $isAssigned = $st->fetchColumn() !== false;
                }
                $profiles[] = ['def' => $r['profile'], 'id' => $pid, 'assigned' => $isAssigned];
            }
        }
        $standards = [];
        foreach ($chain as $r) {
            foreach ($r['standards'] as $sid) {
                $isAssigned = false;
                if ($group !== null) {
                    $st = $this->db->prepare("SELECT 1 FROM standard_assignments WHERE tenant_id = ? AND standard = ? AND target_type = 'group' AND target_id = ?");
                    $st->execute([$this->tenantId, $sid, $group['id']]);
                    $isAssigned = $st->fetchColumn() !== false;
                }
                $standards[$sid] = ['name' => Standards::get($sid)['name'], 'assigned' => $isAssigned];
            }
        }
        $login = [];
        foreach ($role['login'] as $name) {
            $ug = $this->userGroupNamed($name);
            $granted = false;
            if ($ug !== null && $group !== null) {
                $st = $this->db->prepare('SELECT 1 FROM grants WHERE user_group_id = ? AND system_group_id = ? AND sudo_role_id IS NULL');
                $st->execute([$ug['id'], $group['id']]);
                $granted = $st->fetchColumn() !== false;
            }
            $login[$name] = ['group' => $ug, 'granted' => $granted];
        }
        return ['role' => $role, 'chain' => $chain, 'group' => $group, 'items' => $items, 'repositories' => $repos, 'universe' => array_keys($universe),
                'profiles' => $profiles, 'standards' => $standards, 'login' => $login];
    }

    /** A summary of each role's state here, for the list of roles. */
    public function overview(): array
    {
        $out = [];
        foreach (self::all() as $id => $r) {
            $p = $this->plan($id);
            $count = fn(string $a) => count(array_filter($p['items'], fn($i) => $i['action'] === $a));
            $out[$id] = ['role' => $r, 'group' => $p['group'], 'deployed' => count(array_filter($p['items'], fn($i) => $i['action'] !== 'listed')),
                         'present' => $count('present'), 'missing' => $count('add') + $count('assign'), 'blocked' => $count('blocked'), 'listed' => $count('listed')];
        }
        return $out;
    }

    // --------------------------------------------------------------- adopt

    /**
     * Adopts a role: makes its system group if there is none, admits its
     * universe packages by name, adds and assigns its applications, makes and
     * assigns its profile, assigns its standards (in audit mode, as every
     * standard starts), and lets its user groups log in. Returns what was
     * done, line by line.
     */
    public function adopt(array $actor, string $id, bool $mayGrant, string $ip): array
    {
        $plan = $this->plan($id);
        $role = $plan['role'];
        $done = [];
        $estate = new Estate($this->db, $this->tenantId);
        $apps = new Applications($this->db, $this->tenantId);

        $groupId = $plan['group']['id'] ?? null;
        if ($groupId === null) {
            $groupId = $estate->createGroup($actor, $role['group'], $role['description'], $ip);
            $done[] = 'Made the system group ' . $role['group'] . '.';
        }

        if ($plan['universe'] !== []) {
            $policy = $apps->componentPolicy();
            $list = array_values(array_unique(array_merge($policy['exceptions'], $plan['universe'])));
            $apps->saveComponentPolicy($actor, $policy['mode'], implode(' ', $list), $ip);
            $done[] = 'Admitted ' . count($plan['universe']) . ' universe ' . (count($plan['universe']) === 1 ? 'package' : 'packages') . ' by name.';
        }

        $added = $assignedN = 0;
        foreach ($plan['items'] as $row) {
            if (!in_array($row['action'], ['add', 'assign'], true)) {
                continue;
            }
            $it = $row['item'];
            $appId = $row['app']['id'] ?? null;
            if ($appId === null) {
                $appId = $apps->addApp($actor, ['kind' => $it['kind'], 'name' => $it['name'], 'publisher' => $it['publisher'] ?? '',
                    'description' => mb_substr($it['need'] . (isset($it['note']) ? '. ' . $it['note'] : ''), 0, 500),
                    'package' => $it['package'], 'repository_id' => $row['repository']['id'] ?? ''], $ip);
                $added++;
            }
            $apps->assign($actor, $appId, ['target_type' => 'group', 'group_id' => $groupId, 'intent' => 'required', 'mode' => 'enforce'], $ip);
            $assignedN++;
        }
        if ($added > 0) {
            $done[] = 'Added ' . $added . ' ' . ($added === 1 ? 'application' : 'applications') . ' to the catalogue.';
        }
        if ($assignedN > 0) {
            $done[] = 'Required ' . $assignedN . ' ' . ($assignedN === 1 ? 'application' : 'applications') . ' for the group.';
        }

        $config = new Configuration($this->db, $this->tenantId);
        foreach ($plan['profiles'] as $p) {
            $pid = $p['id'];
            if ($pid === null) {
                $pid = $config->create($actor, ['name' => $p['def']['name'], 'description' => $p['def']['description']], $ip);
                $config->save($actor, $pid, ['note' => 'As the role ' . $role['name'] . ' supplies it'], $p['def']['settings'], $ip);
                $done[] = 'Made the profile ' . $p['def']['name'] . '.';
            }
            if (!$p['assigned']) {
                $config->assign($actor, $pid, ['target_type' => 'group', 'group_id' => $groupId, 'mode' => 'enforce'], $ip);
                $done[] = 'Assigned the profile ' . $p['def']['name'] . ' to the group.';
            }
        }

        $standards = new Standards($this->db, $this->tenantId);
        foreach ($plan['standards'] as $sid => $s) {
            if (!$s['assigned']) {
                $standards->assign($actor, $sid, ['target_type' => 'group', 'group_id' => $groupId], $ip);
                $done[] = 'Assigned ' . $s['name'] . ' to the group, in audit mode.';
            }
        }

        $dir = new Directory($this->db, $this->tenantId);
        $access = new Access($this->db, $this->tenantId);
        foreach ($plan['login'] as $name => $l) {
            if ($l['granted']) {
                continue;
            }
            if (!$mayGrant) {
                $done[] = 'Left the grant for ' . $name . ' to an administrator who manages access.';
                continue;
            }
            $ugId = $l['group']['id'] ?? null;
            try {
                if ($ugId === null) {
                    $ugId = $dir->createGroup($actor, $name, 'Those who log in to ' . mb_strtolower($role['group']), $ip);
                    $done[] = 'Made the user group ' . $name . '.';
                }
                $access->grant($actor, $ugId, $groupId, null, $ip);
                $done[] = 'Let ' . $name . ' log in to the group.';
            } catch (HttpError $e) {
                $done[] = 'Could not let ' . $name . ' log in: ' . $e->getMessage();
            }
        }

        $blocked = array_filter($plan['items'], fn($i) => $i['action'] === 'blocked');
        if ($blocked !== []) {
            $done[] = count($blocked) === 1
                ? "1 application waits for its publisher's repository; adopt the role again once it is added."
                : count($blocked) . " applications wait for their publishers' repositories; adopt the role again once they are added.";
        }
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'role.adopted', 'system_group', $groupId,
            ['role' => $id, 'done' => $done], $ip);
        return $done;
    }

    // ------------------------------------------------------------- helpers

    private function groupNamed(string $name): ?array
    {
        $st = $this->db->prepare('SELECT id, name, kind FROM system_groups WHERE tenant_id = ? AND name = ?');
        $st->execute([$this->tenantId, $name]);
        return $st->fetch() ?: null;
    }

    private function userGroupNamed(string $name): ?array
    {
        // The sysadmin group is found by its kind, whatever it is called.
        if ($name === 'sysadmin') {
            $st = $this->db->prepare("SELECT id, name, kind FROM user_groups WHERE tenant_id = ? AND kind = 'sysadmin'");
            $st->execute([$this->tenantId]);
        } else {
            $st = $this->db->prepare('SELECT id, name, kind FROM user_groups WHERE tenant_id = ? AND name = ?');
            $st->execute([$this->tenantId, $name]);
        }
        return $st->fetch() ?: null;
    }
}
