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
                  VALUES (?,?,?,?, 'active', ?,?,?,?, '0.5.0', ?,?,?,?, 0, 14, 14)")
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
// Security keys: a register with keys issued, in stock, lost and one with old firmware.
if ((int) $db->query("SELECT COUNT(*) FROM security_keys WHERE tenant_id = '$tenant' AND serial LIKE '2814%'")->fetchColumn() === 0) {
    $subject = 'C=SE, O=Yubico AB, OU=Authenticator Attestation, CN=Yubico Fido EE Serial 2814';
    $key = function (string $serial, string $model, string $fw, ?string $user, string $status, string $issued, string $reason = '') use ($db, $tenant, $actor, $ago, $subject): string {
        $id = Util::uuid();
        $db->prepare('INSERT INTO security_keys (id, tenant_id, serial, model, firmware, user_id, status, status_reason, attested, attestation_subject, aaguid,
                                                 otp_public_id, issued_at, issued_by, status_changed_at, created_at) VALUES (?,?,?,?,?,?,?,?,1,?,?,?,?,?,?,?)')
            ->execute([$id, $tenant, $serial, $model, $fw, $user, $status, $reason, $subject . substr($serial, -4), 'a25342c0-3cdc-4414-8e46-f4807fca511c',
                       $user ? 'cccc' . substr(str_replace(['0', '1', '2', '3', '4', '5', '6', '7', '8', '9'], ['c', 'b', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k'], $serial), 0, 8) : null,
                       $user ? $ago($issued) : null, $actor['id'], $ago($issued), $ago($issued)]);
        return $id;
    };
    $priyaKey = $key('28140117', 'YubiKey 5C NFC', '5.7.1', $ids['priya'], 'issued', '30 days');
    $key('28140118', 'YubiKey 5C NFC', '5.7.1', $ids['priya'], 'issued', '30 days');
    $key('28140231', 'YubiKey 5 NFC', '5.7.2', $ids['tom'], 'issued', '25 days');
    $key('28140342', 'YubiKey 5C NFC', '5.7.1', $ids['grace'], 'issued', '20 days');
    $key('28140343', 'YubiKey 5Ci', '5.4.3', $ids['owen'], 'issued', '400 days');
    $key('28140450', 'YubiKey Bio - FIDO Edition', '5.7.2', $ids['hannah'], 'issued', '12 days');
    $key('28140561', 'YubiKey 5C NFC', '5.7.1', $ids['li'], 'lost', '60 days', 'reported by its holder in the portal');
    $key('28140562', 'YubiKey 5C NFC', '5.7.1', $ids['li'], 'issued', '2 days');
    // Bob, whose portal the screenshots show, holds one too.
    $bob = (string) $db->query("SELECT id FROM users WHERE tenant_id = '$tenant' AND username = 'bob'")->fetchColumn();
    if ($bob !== '') {
        $bobKey = $key('28140780', 'YubiKey 5C NFC', '5.7.1', $bob, 'issued', '15 days');
        $cred = base64_encode(random_bytes(64)) . ',' . base64_encode("\x04" . random_bytes(64)) . ',es256,+presence';
        $db->prepare('INSERT INTO u2f_credentials (id, user_id, security_key_id, credential, credential_hash, label, created_at) VALUES (?,?,?,?,?,?,?)')
            ->execute([Util::uuid(), $bob, $bobKey, $cred, hash('sha256', $cred), 'YubiKey 5C NFC, serial 28140780', $ago('15 days')]);
    }
    $key('28140670', 'YubiKey 5C NFC', '5.7.1', null, 'stock', '5 days');
    $key('28140671', 'YubiKey 5C NFC', '5.7.1', null, 'stock', '5 days');
    foreach (['priya' => 2, 'tom' => 1, 'grace' => 1, 'owen' => 1, 'hannah' => 1, 'li' => 1] as $u => $n) {
        for ($i = 0; $i < $n; $i++) {
            $cred = base64_encode(random_bytes(64)) . ',' . base64_encode("\x04" . random_bytes(64)) . ',es256,+presence';
            $db->prepare('INSERT INTO u2f_credentials (id, user_id, security_key_id, credential, credential_hash, label, created_at) VALUES (?,?,?,?,?,?,?)')
                ->execute([Util::uuid(), $ids[$u], $u === 'priya' && $i === 0 ? $priyaKey : null, $cred, hash('sha256', $cred), 'YubiKey', $ago('20 days')]);
        }
    }
    // A sign-in bypass in force, and a contractor's end date.
    $ws = (string) $db->query("SELECT id FROM systems WHERE tenant_id = '$tenant' AND hostname = 'ws-soc-003'")->fetchColumn();
    $db->prepare('INSERT INTO login_bypasses (id, tenant_id, user_id, system_id, reason, starts_at, expires_at, created_by) VALUES (?,?,?,?,?,?,?,?)')
        ->execute([Util::uuid(), $tenant, $ids['priya'], $ws, 'Key left at home', $ago('1 hour'), Util::sql($now->modify('+7 hours')), $actor['id']]);
    $db->prepare('UPDATE users SET expires_on = ? WHERE id = ?')->execute([$now->modify('+75 days')->format('Y-m-d'), $ids['owen']]);
    $db->prepare("UPDATE system_groups SET lease_days = 30 WHERE id = ?")->execute([$soc]);
    // Each system's sealed break-glass password, and one retrieval, collected and since rotated.
    foreach ($db->query("SELECT id FROM systems WHERE tenant_id = '$tenant' AND status = 'active'")->fetchAll(PDO::FETCH_COLUMN) as $sid) {
        $db->prepare('INSERT INTO breakglass_escrow (system_id, rotation, sealed, made_at, deposited_at) VALUES (?,?,?,?,?)')
            ->execute([$sid, 2, base64_encode(random_bytes(72)), $ago('9 days'), $ago('9 days')]);
    }
    $web1 = (string) $db->query("SELECT id FROM systems WHERE tenant_id = '$tenant' AND hostname = 'web-slo-01'")->fetchColumn();
    $esc = (int) $db->query("SELECT MAX(id) FROM breakglass_escrow WHERE system_id = '$web1'")->fetchColumn();
    $db->prepare("INSERT INTO breakglass_retrievals (id, tenant_id, system_id, escrow_id, reason, state, requested_by, recipient_public, requested_at, approved_at, collected_at, rotate_at, rotated_at)
                  VALUES (?,?,?,?,?, 'collected', ?,?,?,?,?,?,?)")
        ->execute([Util::uuid(), $tenant, $web1, $esc, 'Agent stopped after a failed kernel update; repairing at the console', $actor['id'], base64_encode(random_bytes(32)),
                   $ago('9 days 2 hours'), $ago('9 days 1 hour'), $ago('9 days 1 hour'), $ago('9 days'), $ago('9 days')]);
    $db->prepare('UPDATE systems SET breakglass_rotation = 2 WHERE tenant_id = ?')->execute([$tenant]);
}
echo "seeded\n";
