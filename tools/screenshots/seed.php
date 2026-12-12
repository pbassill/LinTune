<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Fills a throwaway LinTune installation, as left by tests/e2e/run.sh, with
// invented demonstration data for the screenshots in the README. Every name
// here is made up. Never run it against an installation that matters.
// Usage: sudo php tools/screenshots/seed.php

declare(strict_types=1);

require '/usr/share/lintune/server/bootstrap.php';

use LinTune\Core\Db;
use LinTune\Core\Passwords;
use LinTune\Core\Util;
use LinTune\Domain\Access;
use LinTune\Domain\Directory;

$db = Db::connect('migrate');
$tenant = (string) $db->query("SELECT id FROM tenants WHERE slug = 'acme'")->fetchColumn();
$actor = $db->query("SELECT * FROM admins WHERE username = 'peter'")->fetch();
$dana = $db->query("SELECT * FROM admins WHERE username = 'dana'")->fetch();
$now = Util::now();
$ago = fn(string $m) => Util::sql($now->modify('-' . $m));

// Systems, with the facts their pages show.
$groupId = function (string $name, string $desc) use ($db, $tenant): string {
    $st = $db->prepare('SELECT id FROM system_groups WHERE tenant_id = ? AND name = ?');
    $st->execute([$tenant, $name]);
    if ($id = $st->fetchColumn()) {
        return $id;
    }
    $id = Util::uuid();
    $db->prepare("INSERT INTO system_groups (id, tenant_id, name, description, kind, created_at) VALUES (?,?,?,?, 'static', ?)")
        ->execute([$id, $tenant, $name, $desc, Util::sql()]);
    return $id;
};
$web = $groupId('Web servers', 'Public web estate, Slough datacentre');
$soc = $groupId('SOC workstations', 'Security operations centre');
$dux = $groupId('Duxford workstations', 'End-to-end test');
$systems = [
    ['ws-dux-014', 'workstation', 'Ubuntu 26.04 LTS', '26.04', '2 minutes', $dux], ['ws-dux-015', 'workstation', 'Ubuntu 26.04 LTS', '26.04', '6 minutes', $dux],
    ['ws-dux-021', 'workstation', 'Ubuntu 26.04 LTS', '26.04', '3 hours', $dux], ['ws-soc-003', 'workstation', 'Ubuntu 26.04 LTS', '26.04', '1 minute', $soc],
    ['ws-soc-004', 'workstation', 'Ubuntu 26.04 LTS', '26.04', '4 minutes', $soc], ['web-slo-01', 'server', 'Ubuntu 24.04.3 LTS', '24.04', '40 seconds', $web],
    ['web-slo-02', 'server', 'Ubuntu 24.04.3 LTS', '24.04', '55 seconds', $web], ['web-slo-03', 'server', 'Ubuntu 26.04 LTS', '26.04', '12 minutes', $web],
    ['db-slo-01', 'server', 'Ubuntu 24.04.3 LTS', '24.04', '30 seconds', null], ['siem-slo-01', 'server', 'Ubuntu 24.04.3 LTS', '24.04', '1 minute', $soc],
];
// The end-to-end test's own systems are set aside, so that only the invented estate shows.
$keep = array_column($systems, 0);
$db->prepare("UPDATE systems SET status = 'retired', retired_at = ? WHERE tenant_id = ? AND hostname NOT IN (" . implode(',', array_fill(0, count($keep), '?')) . ')')
    ->execute([Util::sql(), $tenant, ...$keep]);
foreach ($systems as [$host, $class, $os, $ver, $seen, $g]) {
    $st = $db->prepare('SELECT id FROM systems WHERE tenant_id = ? AND hostname = ?');
    $st->execute([$tenant, $host]);
    if ($st->fetchColumn()) {
        continue;
    }
    $id = Util::uuid();
    $db->prepare("INSERT INTO systems (id, tenant_id, hostname, machine_id, status, class, os_pretty, os_version, kernel, agent_version, enrolled_at, approved_at,
                                       last_seen_at, last_inventory_at, inventory_requested, desired_generation, reported_generation)
                  VALUES (?,?,?,?, 'active', ?,?,?,?, '0.4.0', ?,?,?,?, 0, 14, 14)")
        ->execute([$id, $tenant, $host, bin2hex(random_bytes(16)), $class, $os, $ver, $ver === '26.04' ? '7.0.0-14-generic' : '6.8.0-88-generic',
                   $ago('40 days'), $ago('40 days'), $ago($seen), $ago('2 hours')]);
    if ($g) {
        $db->prepare('INSERT INTO group_members (group_id, system_id, added_at) VALUES (?,?,?)')->execute([$g, $id, Util::sql()]);
    }
    // What the agents would report; one web server has an account that LinTune did not make, with root through docker.
    $accounts = [['name' => 'root', 'uid' => 0, 'gid' => 0, 'home' => '/root', 'shell' => '/bin/bash']];
    $groups = ['sudo' => [], 'sysadmin' => []];
    if ($host === 'web-slo-02') {
        $accounts[] = ['name' => 'deploy', 'uid' => 1001, 'gid' => 1001, 'home' => '/home/deploy', 'shell' => '/bin/bash'];
        $groups['docker'] = ['deploy'];
    }
    $facts = ['class' => $class, 'local_accounts' => $accounts,
              'privileged' => ['collected_at' => gmdate('c'), 'sudo' => [], 'ssh_keys' => [], 'passwords' => [], 'privileged_groups' => $groups, 'last_logins' => new stdClass()]];
    $db->prepare('INSERT INTO system_facts (system_id, facts, updated_at) VALUES (?,?,?)')->execute([$id, Util::json($facts), Util::sql()]);
}

// People, groups, roles and grants.
$dir = new Directory($db, $tenant);
$acc = new Access($db, $tenant);
$ug = [];
foreach ([['finance', 'Finance team'], ['soc', 'Security operations analysts'], ['pentest', 'Penetration testing team'], ['web-devs', 'Web developers']] as [$n, $d]) {
    $st = $db->prepare('SELECT id FROM user_groups WHERE tenant_id = ? AND name = ?');
    $st->execute([$tenant, $n]);
    $ug[$n] = $st->fetchColumn() ?: $dir->createGroup($actor, $n, $d, '127.0.0.1');
}
$people = [
    ['priya', 'Priya Shah', ['soc'], 'active', '25 minutes'], ['tom', 'Tom Ellis', ['soc'], 'active', '2 hours'],
    ['grace', 'Grace Okafor', ['pentest'], 'active', '1 day'], ['owen', 'Owen Marsh', ['pentest'], 'active', '3 days'],
    ['hannah', 'Hannah Clarke', ['finance'], 'active', '5 hours'], ['li', 'Li Wei', ['web-devs'], 'active', '40 minutes'],
    ['sam', 'Sam Turner', ['finance'], 'staged', null], ['nadia', 'Nadia Kerr', ['web-devs'], 'disabled', '120 days'],
];
$ids = [];
foreach ($people as [$u, $name, $groups, $status, $login]) {
    $st = $db->prepare('SELECT id FROM users WHERE tenant_id = ? AND username = ?');
    $st->execute([$tenant, $u]);
    if ($id = $st->fetchColumn()) {
        $ids[$u] = $id;
        continue;
    }
    [$id] = $dir->create($actor, ['username' => $u, 'display_name' => $name, 'email' => $u . '@example.org', 'shell' => '/bin/bash',
                                  'groups' => array_map(fn($g) => $ug[$g], $groups)], '127.0.0.1');
    $ids[$u] = $id;
    if ($status !== 'staged') {
        // An authenticator secret nobody holds: the console shows only that one is enrolled.
        $db->prepare("UPDATE users SET status = 'active', password_hash = ?, password_changed_at = ?, enrolment_code_hash = NULL, totp_secret_enc = ?,
                                       last_login_at = ?, last_portal_at = ? WHERE id = ?")
            ->execute([Passwords::systemHash(bin2hex(random_bytes(12))), $ago('20 days'), random_bytes(64), $login ? $ago($login) : null, $ago('20 days'), $id]);
    }
    if ($status === 'disabled') {
        $dir->setStatus($actor, $id, 'disable', 'not used for 90 days', '127.0.0.1');
    }
}
foreach (['priya', 'grace'] as $u) {
    if ($dir->adminOf($ids[$u]) === null) {
        $aid = $dir->grantAdminAccount($dana, $ids[$u], '127.0.0.1');
        $db->prepare('UPDATE users SET password_hash = ?, password_changed_at = ?, last_login_at = ? WHERE id = ?')
            ->execute([Passwords::systemHash(bin2hex(random_bytes(12))), $ago('10 days'), $ago('3 hours'), $aid]);
    }
}
$roles = [];
foreach ($acc->roles() as $r) {
    $roles[$r['name']] = $r['id'];
}
$roles['web-operators'] ??= $acc->createRole($actor, 'web-operators', 'Restart and inspect the web services',
    "/usr/bin/systemctl restart apache2\n/usr/bin/systemctl reload apache2\n/usr/bin/journalctl -u apache2\n/usr/sbin/apache2ctl configtest", '127.0.0.1');
$sys = $dir->ensureSysadmin();
$grant = function (string $ug, string $sg, ?string $role) use ($db, $tenant, $actor, $acc) {
    $st = $db->prepare('SELECT COUNT(*) FROM grants WHERE user_group_id = ? AND system_group_id = ? AND sudo_role_id <=> ?');
    $st->execute([$ug, $sg, $role]);
    if ((int) $st->fetchColumn() === 0) {
        $db->prepare('INSERT INTO grants (id, tenant_id, user_group_id, system_group_id, sudo_role_id, created_by, created_at) VALUES (?,?,?,?,?,?,?)')
            ->execute([Util::uuid(), $tenant, $ug, $sg, $role, $actor['id'], Util::sql()]);
    }
};
$all = (string) $db->query("SELECT id FROM system_groups WHERE tenant_id = '$tenant' AND kind = 'builtin_all'")->fetchColumn();
$grant($ug['soc'], $soc, null);
$grant($ug['pentest'], $dux, null);
$grant($ug['finance'], $dux, null);
$grant($ug['web-devs'], $web, null);
$grant($sys['id'], $web, $roles['web-operators']);
// A request waiting for a second administrator.
if ($acc->pendingCount() === 0) {
    $acc->request($actor, 'admin_account', ['person_id' => $ids['tom']], 'Give Tom Ellis the administrative account tom-adm in sysadmin', '127.0.0.1');
}
echo "seeded\n";
