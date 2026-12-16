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
                  VALUES (?,?,?,?, 'active', ?,?,?,?, '0.7.0', ?,?,?,?, 0, 14, 14)")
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
// The end-to-end test's own applications are set aside too.
$db->prepare("DELETE FROM app_self_installs WHERE application_id IN (SELECT id FROM applications WHERE tenant_id = ? AND (package LIKE 'e2e-%' OR package = 'cowsay'))")->execute([$tenant]);
$db->prepare("DELETE FROM app_assignments WHERE application_id IN (SELECT id FROM applications WHERE tenant_id = ? AND (package LIKE 'e2e-%' OR package = 'cowsay'))")->execute([$tenant]);
$db->prepare("DELETE FROM applications WHERE tenant_id = ? AND (package LIKE 'e2e-%' OR package = 'cowsay')")->execute([$tenant]);
$db->prepare("DELETE FROM repositories WHERE tenant_id = ? AND name = 'e2e'")->execute([$tenant]);
// Applications: a catalogue, a repository, assignments, and what one workstation reported.
// The test may already have put some of these packages in the catalogue, by adopting a role; GIMP is the seed's own.
if ((int) $db->query("SELECT COUNT(*) FROM applications WHERE tenant_id = '$tenant' AND package = 'gimp'")->fetchColumn() === 0) {
    $body = "\x04\x65\x00\x00\x00\x16";
    for ($i = 0; $i < 40; $i++) {
        $body .= chr(7 + $i);
    }
    $keyring = "\xC6" . chr(strlen($body)) . $body;
    $repo = Util::uuid();
    $db->prepare('INSERT INTO repositories (id, tenant_id, name, description, uri, suites, components, architectures, keyring, fingerprints, priority, created_by, created_at)
                  VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)')
        ->execute([$repo, $tenant, 'wazuh', 'Wazuh’s own signed repository', 'https://packages.wazuh.com/4.x/apt/', 'stable', 'main', 'amd64', $keyring,
                   implode(' ', LinTune\Domain\Applications::fingerprints($keyring)), 500, $actor['id'], $ago('20 days')]);
    $apps = [];
    foreach ([
        ['LibreOffice Writer', 'The Document Foundation', 'libreoffice-writer', null, '', 0, 'Word processing for every workstation'],
        ['Nextcloud desktop', 'Nextcloud', 'nextcloud-desktop', null, '', 0, 'File sync with the company Nextcloud'],
        ['Wazuh agent', 'Wazuh', 'wazuh-agent', $repo, '4.9*', 1, 'XDR agent, pinned to the 4.9 series'],
        ['Wireshark', 'Wireshark Foundation', 'wireshark', null, '', 0, 'Network protocol analyser'],
        ['GIMP', 'The GIMP Team', 'gimp', null, '', 0, 'Image editing'],
        ['Telnet client', '', 'telnet', null, '', 0, 'Plain-text remote login; not to be used'],
        ['Nmap', 'Nmap Project', 'nmap', null, '', 0, 'Network scanner for the penetration testing team'],
    ] as [$name, $pub, $pkg, $r, $ver, $hold, $desc]) {
        $have = $db->prepare("SELECT id FROM applications WHERE tenant_id = ? AND kind = 'deb' AND package = ?");
        $have->execute([$tenant, $pkg]);
        if (($id = $have->fetchColumn()) === false) {
            $id = Util::uuid();
            $db->prepare("INSERT INTO applications (id, tenant_id, name, publisher, description, kind, package, repository_id, version, hold, created_by, created_at)
                          VALUES (?,?,?,?,?, 'deb', ?,?,?,?,?,?)")->execute([$id, $tenant, $name, $pub, $desc, $pkg, $r, $ver, $hold, $actor['id'], $ago('20 days')]);
        }
        $apps[$pkg] = $id;
    }
    $wsAll = (string) $db->query("SELECT id FROM system_groups WHERE tenant_id = '$tenant' AND kind = 'builtin_workstations'")->fetchColumn();
    $assign = function (string $pkg, string $type, ?string $target, string $intent, array $excl = [], string $mode = 'enforce') use ($db, $tenant, $apps, $actor, $ago) {
        $db->prepare('INSERT INTO app_assignments (id, tenant_id, application_id, target_type, target_id, intent, mode, exclusions, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)')
            ->execute([Util::uuid(), $tenant, $apps[$pkg], $type, $target, $intent, $mode, json_encode($excl), $actor['id'], $ago('15 days')]);
    };
    $assign('libreoffice-writer', 'group', $wsAll, 'required');
    $assign('nextcloud-desktop', 'group', $wsAll, 'required');
    $assign('wazuh-agent', 'tenant', null, 'required');
    $assign('wireshark', 'group', $soc, 'available');
    $assign('gimp', 'group', $dux, 'available');
    $assign('telnet', 'tenant', null, 'prohibited');
    $assign('nmap', 'tenant', null, 'prohibited');
    $assign('nmap', 'group', $dux, 'required', [], 'audit');
    $db->prepare("UPDATE system_groups SET priority = 10 WHERE id = ?")->execute([$soc]);
    $db->prepare("UPDATE tenants SET component_policy = 'strict', component_exceptions = ? WHERE id = ?")->execute([json_encode(['libpam-u2f', 'nextcloud-desktop']), $tenant]);
    // What ws-dux-014 reported, and its packages' components.
    $ws = (string) $db->query("SELECT id FROM systems WHERE tenant_id = '$tenant' AND hostname = 'ws-dux-014'")->fetchColumn();
    $db->prepare("INSERT INTO reports (system_id, generation, status, result, received_at) VALUES (?, 14, 'applied', ?, ?)")
        ->execute([$ws, json_encode(['generation' => 14, 'status' => 'applied', 'resources' => [
            ['kind' => 'component_policy', 'id' => 'apt', 'outcome' => 'unchanged', 'detail' => 'mode strict'],
            ['kind' => 'apt_repository', 'id' => 'wazuh', 'outcome' => 'unchanged', 'detail' => ''],
            ['kind' => 'package', 'id' => 'libreoffice-writer', 'outcome' => 'unchanged', 'detail' => '4:24.8.4-0ubuntu1'],
            ['kind' => 'package', 'id' => 'nextcloud-desktop', 'outcome' => 'unchanged', 'detail' => '3.15.3-1'],
            ['kind' => 'package', 'id' => 'wazuh-agent', 'outcome' => 'changed', 'detail' => 'installed 4.9.2-1'],
            ['kind' => 'package', 'id' => 'telnet', 'outcome' => 'changed', 'detail' => 'removed'],
            ['kind' => 'package', 'id' => 'nmap', 'outcome' => 'would_change', 'detail' => 'audit mode: would install nmap'],
            ['kind' => 'package', 'id' => 'gimp', 'outcome' => 'changed', 'detail' => 'installed 3.0.2-1'],
        ]]), $ago('3 minutes')]);
    $choose = $db->prepare("INSERT INTO app_self_installs (id, tenant_id, user_id, system_id, application_id, state, changed_at) VALUES (?,?,?,?,?, 'installed', ?)");
    $choose->execute([Util::uuid(), $tenant, $ids['grace'], $ws, $apps['gimp'], $ago('1 hour')]);
    foreach ([['libreoffice-writer', 'main'], ['nextcloud-desktop', 'universe'], ['wazuh-agent', 'third-party'], ['gimp', 'main'], ['bash', 'main'], ['openssh-server', 'main'], ['libpam-u2f', 'universe']] as [$pkg, $comp]) {
        $db->prepare('INSERT IGNORE INTO system_packages (system_id, name, arch, version, component) VALUES (?,?,?,?,?)')->execute([$ws, $pkg, 'amd64', '1.0', $comp]);
    }
    // What Bob may install for himself, on the workstation he uses.
    $bob = (string) $db->query("SELECT id FROM users WHERE tenant_id = '$tenant' AND username = 'bob'")->fetchColumn();
    if ($bob !== '') {
        foreach (['gimp', 'wireshark'] as $pkg) {
            $db->prepare('INSERT IGNORE INTO self_service (tenant_id, user_id, system_id, hostname, application_id) VALUES (?,?,?,?,?)')->execute([$tenant, $bob, $ws, 'ws-dux-014', $apps[$pkg]]);
        }
    }
}
// Patching: policies, a week of snapshots, the runs of the last two, and an expedited update.
$db->exec("DELETE FROM patch_assignments WHERE tenant_id = '$tenant'");
$db->exec("DELETE FROM patch_policies WHERE tenant_id = '$tenant'");
$db->exec("DELETE FROM patch_snapshots WHERE tenant_id = '$tenant'");
$db->exec("DELETE FROM expedited_updates WHERE tenant_id = '$tenant'");
$pol = function (string $name, string $stage, string $days, string $start, int $hours, string $desc) use ($db, $tenant, $actor, $ago): string {
    $id = Util::uuid();
    $db->prepare("INSERT INTO patch_policies (id, tenant_id, name, description, stage, window_days, window_start, window_hours, other_updates, other_weekday, restart_services,
                  reboot_days_workstation, reboot_days_server, created_by, created_at) VALUES (?,?,?,?,?,?,?,?, 'weekly', 6, 1, 3, 7, ?, ?)")
        ->execute([$id, $tenant, $name, $desc, $stage, $days, $start, $hours, $actor['id'], $ago('30 days')]);
    return $id;
};
$pPilot = $pol('Pilot', 'pilot', '0,1,2,3,4,5,6', '12:00', 6, 'SOC workstations test each snapshot first');
$pWs = $pol('Workstations', 'broad', '0,1,2,3,4,5,6', '12:00', 8, 'Every workstation, through the working day');
$pSrv = $pol('Servers, nightly', 'broad', '1,2,3,4,5', '02:00', 3, 'Web and database servers, weeknights');
$pa = $db->prepare('INSERT INTO patch_assignments (id, tenant_id, policy_id, target_type, target_id, exclusions, created_by, created_at) VALUES (?,?,?,?,?,?,?,?)');
$pa->execute([Util::uuid(), $tenant, $pPilot, 'group', $soc, '[]', $actor['id'], $ago('30 days')]);
$pa->execute([Util::uuid(), $tenant, $pWs, 'group', $wsAll ?? (string) $db->query("SELECT id FROM system_groups WHERE tenant_id = '$tenant' AND kind = 'builtin_workstations'")->fetchColumn(), '[]', $actor['id'], $ago('30 days')]);
$pa->execute([Util::uuid(), $tenant, $pSrv, 'tenant', null, '[]', $actor['id'], $ago('30 days')]);
$db->prepare("UPDATE system_groups SET priority = 10 WHERE id = ?")->execute([$soc]);
for ($d = 6; $d >= 0; $d--) {
    $day = $now->modify("-$d days")->setTime(0, 0);
    $sid = LinTune\Domain\Patching::snapshotId($day);
    $state = $d === 0 ? 'pilot' : ($d === 3 ? 'halted' : 'promoted');
    $detail = match (true) { $d === 0 => '', $d === 3 => '1 of 2 pilot systems healthy (ws-soc-004 has failed services)', default => '2 of 2 pilot systems healthy' };
    $db->prepare('INSERT INTO patch_snapshots (tenant_id, snapshot, state, created_at, decided_at, gate_detail) VALUES (?,?,?,?,?,?)')
        ->execute([$tenant, $sid, $state, Util::sql($day), $d === 0 ? null : Util::sql($day->modify('+18 hours')), $detail]);
}
$today = LinTune\Domain\Patching::snapshotId($now->setTime(0, 0));
$yesterday = LinTune\Domain\Patching::snapshotId($now->modify('-1 day')->setTime(0, 0));
$runs = [
    'ws-soc-003' => [$today, 'succeeded', [['openssl', '3.0.13-0ubuntu3.6', '3.0.13-0ubuntu3.7', true], ['libssl3t64', '3.0.13-0ubuntu3.6', '3.0.13-0ubuntu3.7', true]], 3, ['ssh.service'], false],
    'ws-soc-004' => [$today, 'succeeded', [['openssl', '3.0.13-0ubuntu3.6', '3.0.13-0ubuntu3.7', true], ['libssl3t64', '3.0.13-0ubuntu3.6', '3.0.13-0ubuntu3.7', true]], 3, [], false],
    'ws-dux-014' => [$yesterday, 'succeeded', [['linux-image-generic', '6.8.0-88.89', '6.8.0-90.91', true], ['firefox', '146.0+build2', '146.0.1+build1', false]], 0, ['cups.service'], true],
    'ws-dux-015' => [$yesterday, 'succeeded', [['linux-image-generic', '6.8.0-88.89', '6.8.0-90.91', true]], 1, [], true],
    'web-slo-01' => [$yesterday, 'succeeded', [['apache2', '2.4.58-1ubuntu8.8', '2.4.58-1ubuntu8.9', true], ['libapache2-mod-php8.3', '8.3.6-0ubuntu0.24.04.5', '8.3.6-0ubuntu0.24.04.6', true]], 2, ['apache2.service'], false],
    'web-slo-02' => [$yesterday, 'failed', [], 0, [], false],
    'db-slo-01' => [$yesterday, 'succeeded', [['mysql-server-8.0', '8.0.44-0ubuntu0.24.04.1', '8.0.45-0ubuntu0.24.04.1', true]], 0, ['mysql.service'], false],
];
foreach ($runs as $host => [$snap, $status, $ups, $pending, $restarted, $reboot]) {
    $sysId = (string) $db->query("SELECT id FROM systems WHERE tenant_id = '$tenant' AND hostname = '$host'")->fetchColumn();
    if ($sysId === '') {
        continue;
    }
    $fin = $now->modify('-' . ($snap === $today ? 2 : 20) . ' hours');
    $rep = ['kind' => 'daily', 'snapshot' => $snap, 'status' => $status, 'started' => $fin->modify('-6 minutes')->format('c'), 'finished' => $fin->format('c'),
            'upgraded' => array_map(fn($u) => ['name' => $u[0], 'from' => $u[1], 'to' => $u[2], 'security' => $u[3]], $ups), 'pending' => $pending,
            'services_restarted' => $restarted, 'reboot_required' => $reboot, 'checks' => ['snaps refresh in the same window'],
            'detail' => $status === 'failed' ? 'the upgrade failed: dpkg: error processing package docker-ce (--configure)' : ''];
    $db->prepare("INSERT INTO patch_runs (system_id, kind, snapshot, started_at, finished_at, status, detail, upgraded, security, pending, failed_units, report, received_at)
                  VALUES (?, 'daily', ?,?,?,?,?,?,?,?, 0, ?, ?)")
        ->execute([$sysId, $snap, Util::sql($fin->modify('-6 minutes')), Util::sql($fin), $status, $rep['detail'], count($ups), count(array_filter($ups, fn($u) => $u[3])), $pending, json_encode($rep), Util::sql($fin)]);
    $db->prepare('UPDATE systems SET last_patch_at = ?, patch_failures = ?, reboot_required = ?, reboot_due = ? WHERE id = ?')
        ->execute([Util::sql($fin), $status === 'failed' ? 2 : 0, $reboot ? 1 : 0, $reboot ? Util::sql($fin->modify('+3 days')) : null, $sysId]);
}
$db->prepare("INSERT INTO expedited_updates (id, tenant_id, packages, target_type, target_id, reason, state, snapshot, requested_by, requested_at, approved_at, expires_at)
              VALUES (?,?,?, 'tenant', NULL, ?, 'approved', ?, ?, ?, ?, ?)")
    ->execute([Util::uuid(), $tenant, 'openssh-server openssh-client', 'Fix for a remotely exploitable flaw in the SSH server, exploited in the wild',
               LinTune\Domain\Patching::snapshotId($now->modify('-2 days')), $actor['id'], $ago('2 days'), $ago('2 days'), Util::sql($now->modify('+5 days'))]);
// Vulnerabilities: invented advisories (CVE-2099-…, so that none is mistaken for a real one), matched to the invented estate.
$db->exec("UPDATE systems SET agent_version = '0.8.0' WHERE tenant_id = '$tenant' AND status = 'active'");
$db->exec("DELETE v FROM system_vulnerabilities v JOIN systems s ON s.id = v.system_id WHERE s.tenant_id = '$tenant'");
$db->exec("DELETE FROM advisory_packages WHERE advisory_id LIKE 'CVE-2099-01%'");
$db->exec("DELETE FROM advisories WHERE id LIKE 'CVE-2099-01%'");
$db->exec('DELETE FROM lifecycle');
$lc = json_decode((string) file_get_contents(__DIR__ . '/../../server/data/lifecycle.json'), true);
$li = $db->prepare('INSERT INTO lifecycle (product, cycle, eol, latest, updated_at) VALUES (?,?,?,?,?)');
foreach ($lc['products'] as $prod => $cycles) {
    foreach ($cycles as $c) {
        $li->execute([$prod, $c['cycle'], $c['eol'], $c['latest'], Util::sql()]);
    }
}
foreach (['osv' => 48424, 'kev' => 1826, 'epss' => 47508, 'lifecycle' => 221] as $feed => $n) {
    $db->prepare("INSERT INTO advisory_feeds (name, location, fetched_at, imported_at, records, status) VALUES (?,?,?,?,?, 'ok')
                  ON DUPLICATE KEY UPDATE fetched_at = VALUES(fetched_at), imported_at = VALUES(imported_at), records = VALUES(records), status = 'ok', detail = NULL")
        ->execute([$feed, LinTune\Domain\Advisories::FEEDS[$feed], $ago('2 hours'), $ago('2 hours'), $n]);
}
$advs = [
    ['CVE-2099-0101', 'critical', 9.8, 1, 0.94310, 'Heap overflow in the TLS record parser allows remote code execution', 'openssl', '3.0.13-0ubuntu3.7', '4 days'],
    ['CVE-2099-0102', 'high', 8.1, 1, 0.71200, 'Use after free in the HTTP/2 module allows a remote attacker to crash or take over the server', 'apache2', '2.4.58-1ubuntu8.10', '9 days'],
    ['CVE-2099-0103', 'high', 7.8, 0, 0.00420, 'Race condition in the memory manager allows local privilege escalation', 'linux', '7.0.0-16.16', '6 days'],
    ['CVE-2099-0104', 'medium', 6.5, 0, 0.00210, 'Crafted ZIP archives can write outside the target directory', 'unzip', null, '30 days'],
    ['CVE-2099-0105', 'medium', 5.9, 0, 0.00150, 'Timing side channel in certificate verification', 'gnutls28', '3.8.3-1.1ubuntu3.4', '15 days'],
    ['CVE-2099-0106', 'low', 3.3, 0, 0.00040, 'Denial of service through deeply nested documents', 'libxml2', '2.9.14+dfsg-1.3ubuntu3.3', '20 days'],
    ['CVE-2099-0107', 'high', 7.5, 0, 0.01800, 'Request smuggling through malformed chunked encoding', 'nodejs', null, '25 days'],
];
$ai = $db->prepare('INSERT INTO advisories (id, summary, priority, cvss, published, modified, kev, kev_added, kev_flagged_at, epss, epss_percentile, first_imported_at, imported_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)');
$pi = $db->prepare('INSERT INTO advisory_packages (release_id, source, advisory_id, introduced, fixed, pro_fixed, fixed_at, notices) VALUES (?,?,?,?,?,?,?,?)');
foreach ($advs as $i => [$cve, $pri, $cvss, $kev, $epss, $summary, $src, $fixed, $age]) {
    $ai->execute([$cve, $summary, $pri, $cvss, $ago($age), $ago('1 day'), $kev, $kev ? gmdate('Y-m-d', strtotime('-2 days')) : null, $kev ? $ago('2 days') : null,
                  $epss, min(0.99999, $epss * 1.05 + 0.3), $ago('40 days'), $ago('2 hours')]);
    foreach (['24.04', '26.04'] as $rel) {
        $pi->execute([$rel, $src, $cve, '0', $fixed, $src === 'unzip' ? '6.0-28ubuntu4.1+esm1' : null, $fixed ? $ago($age) : null, $fixed ? 'USN-99' . (10 + $i) . '-1' : null]);
    }
}
$open = [
    'web-slo-01' => [['CVE-2099-0101', 'openssl', '3.0.13-0ubuntu3.6', 'available', 1, '3 days'], ['CVE-2099-0102', 'apache2', '2.4.58-1ubuntu8.9', 'available', 1, '9 days'],
                     ['CVE-2099-0104', 'unzip', '6.0-28ubuntu4', 'subscription', 0, null]],
    'web-slo-02' => [['CVE-2099-0101', 'openssl', '3.0.13-0ubuntu3.6', 'available', 1, '3 days'], ['CVE-2099-0102', 'apache2', '2.4.58-1ubuntu8.9', 'available', 1, '9 days'],
                     ['CVE-2099-0107', 'nodejs', '18.20.4-1nodesource1', 'none', 1, null], ['CVE-2099-0106', 'libxml2', '2.9.14+dfsg-1.3ubuntu3.2', 'available', 0, '20 days']],
    'db-slo-01' => [['CVE-2099-0101', 'openssl', '3.0.13-0ubuntu3.6', 'available', 0, '3 days'], ['CVE-2099-0105', 'gnutls28', '3.8.3-1.1ubuntu3.3', 'available', 0, '15 days']],
    'ws-dux-014' => [['CVE-2099-0103', 'linux', '7.0.0-14.14', 'available', 0, '6 days'], ['CVE-2099-0104', 'unzip', '6.0-28ubuntu4', 'subscription', 0, null],
                     ['CVE-2099-0105', 'gnutls28', '3.8.3-1.1ubuntu3.3', 'available', 0, '15 days']],
    'ws-dux-015' => [['CVE-2099-0103', 'linux', '7.0.0-14.14', 'available', 0, '6 days']],
];
$vi = $db->prepare('INSERT INTO system_vulnerabilities (system_id, advisory_id, source, installed, fixed, fix, exposed, first_seen, fix_since, last_seen, resolved_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)');
$fixedOf = array_column($advs, 7, 0);
foreach ($open as $host => $rows) {
    $sysId = (string) $db->query("SELECT id FROM systems WHERE tenant_id = '$tenant' AND hostname = '$host'")->fetchColumn();
    foreach ($rows as [$cve, $src, $inst, $fix, $exposed, $since]) {
        $vi->execute([$sysId, $cve, $src, $inst, $fix === 'subscription' ? '6.0-28ubuntu4.1+esm1' : $fixedOf[$cve], $fix, $exposed, $ago('20 days'), $since ? $ago($since) : null, $ago('2 hours'), null]);
    }
    $db->prepare('UPDATE systems SET vulns_matched_at = ? WHERE id = ?')->execute([$ago('2 hours'), $sysId]);
}
// Flaws resolved lately, for the time to a running fix.
foreach (['ws-soc-003' => [['CVE-2099-0101', '3 days', '2 days'], ['CVE-2099-0105', '15 days', '14 days']], 'ws-soc-004' => [['CVE-2099-0101', '3 days', '2 days']],
          'web-slo-03' => [['CVE-2099-0102', '9 days', '8 days']], 'siem-slo-01' => [['CVE-2099-0106', '20 days', '19 days']]] as $host => $rows) {
    $sysId = (string) $db->query("SELECT id FROM systems WHERE tenant_id = '$tenant' AND hostname = '$host'")->fetchColumn();
    foreach ($rows as [$cve, $since, $resolved]) {
        $src = array_column($advs, 6, 0)[$cve];
        $vi->execute([$sysId, $cve, $src, 'old', $fixedOf[$cve], 'available', 0, $ago($since), $ago($since), $ago($resolved), $ago($resolved)]);
    }
    $db->prepare('UPDATE systems SET vulns_matched_at = ? WHERE id = ?')->execute([$ago('2 hours'), $sysId]);
}
$db->prepare('UPDATE tenants SET vuln_days_critical = 3, vuln_days_high = 7, vuln_days_medium = 30, vuln_days_low = 90 WHERE id = ?')->execute([$tenant]);
// Software from outside the archive past its support, and one workstation's fuller report.
foreach ([['web-slo-02', 'nodejs', '18.20.4-1nodesource1'], ['web-slo-03', 'php8.1-cli', '8.1.31-1+ubuntu26.04.1+deb.sury.org+1']] as [$host, $pkg, $ver]) {
    $sysId = (string) $db->query("SELECT id FROM systems WHERE tenant_id = '$tenant' AND hostname = '$host'")->fetchColumn();
    $db->prepare("INSERT INTO system_packages (system_id, name, arch, version, component, source, source_version) VALUES (?,?, 'amd64', ?, 'third-party', ?, ?)
                  ON DUPLICATE KEY UPDATE version = VALUES(version), component = 'third-party'")->execute([$sysId, $pkg, $ver, $pkg, $ver]);
}
$wsId = (string) $db->query("SELECT id FROM systems WHERE tenant_id = '$tenant' AND hostname = 'ws-dux-014'")->fetchColumn();
$f = json_decode((string) $db->query("SELECT facts FROM system_facts WHERE system_id = '$wsId'")->fetchColumn(), true) ?: [];
$f['privileged']['listening'] = [['port' => 22, 'scope' => 'all', 'process' => 'sshd', 'exe' => '/usr/sbin/sshd', 'package' => 'openssh-server'],
                                 ['port' => 631, 'scope' => 'local', 'process' => 'cupsd', 'exe' => '/usr/sbin/cupsd', 'package' => 'cups-daemon']];
$f['privileged']['software'] = [['type' => 'snap', 'name' => 'firefox', 'version' => '146.0.1-1', 'path' => '/snap/firefox'],
                                ['type' => 'snap', 'name' => 'thunderbird', 'version' => '140.6.0esr-1', 'path' => '/snap/thunderbird'],
                                ['type' => 'pip', 'name' => 'requests', 'version' => '2.32.3', 'path' => '/usr/local/lib/python3.14/dist-packages/requests-2.32.3.dist-info'],
                                ['type' => 'flatpak', 'name' => 'org.libreoffice.LibreOffice', 'version' => 'stable', 'path' => '/var/lib/flatpak/app/org.libreoffice.LibreOffice'],
                                ['type' => 'unknown', 'name' => 'vpn-helper', 'path' => '/usr/local/bin/vpn-helper']];
$f['privileged']['firmware'] = ['available' => true, 'devices' => [
    ['id' => 'a1', 'name' => 'System Firmware', 'vendor' => 'Dell Inc.', 'version' => '1.24.0', 'updatable' => true, 'update' => '1.25.1'],
    ['id' => 'a2', 'name' => 'UEFI dbx', 'vendor' => 'Linux Foundation', 'version' => '371', 'updatable' => true, 'update' => ''],
    ['id' => 'a3', 'name' => 'Samsung SSD 990 PRO', 'vendor' => 'Samsung', 'version' => '4B2QJXD7', 'updatable' => true, 'update' => '']]];
$db->prepare('UPDATE system_facts SET facts = ? WHERE system_id = ?')->execute([Util::json($f), $wsId]);
// Configuration: two profiles, assigned; one server's reported states and what its agent noticed.
$db->exec("DELETE FROM config_profiles WHERE tenant_id = '$tenant'");
$db->exec("UPDATE systems SET agent_version = '0.21.0' WHERE tenant_id = '$tenant' AND status = 'active'");
$profile = function (string $name, string $desc, array $revisions) use ($db, $tenant, $actor, $ago): string {
    $id = Util::uuid();
    $db->prepare('INSERT INTO config_profiles (id, tenant_id, name, description, revision, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)')
        ->execute([$id, $tenant, $name, $desc, count($revisions), $actor['id'], $ago('20 days'), $ago(end($revisions)[2])]);
    foreach ($revisions as $i => [$settings, $note, $when]) {
        $db->prepare('INSERT INTO config_revisions (profile_id, revision, settings, note, author_id, author, created_at) VALUES (?,?,?,?,?,?,?)')
            ->execute([$id, $i + 1, json_encode((object) $settings, JSON_UNESCAPED_SLASHES), $note, $actor['id'], $actor['username'], $ago($when)]);
    }
    return $id;
};
$base = ['kernel.dmesg_restrict' => true, 'kernel.kptr_restrict' => 1, 'kernel.protected_links' => true, 'kernel.accept_redirects' => false, 'kernel.send_redirects' => false,
         'kernel.accept_source_route' => false, 'kernel.syncookies' => true, 'modules.cramfs' => true, 'modules.udf' => true, 'modules.dccp' => true, 'modules.sctp' => true,
         'accounts.pass_max_days' => 365, 'accounts.umask' => '027', 'accounts.quality.minlen' => 12, 'accounts.lockout.enabled' => true, 'accounts.lockout.deny' => 10,
         'sudo.use_pty' => true, 'sudo.logfile' => '/var/log/sudo.log', 'time.timezone' => 'Etc/UTC', 'logging.storage' => 'persistent', 'kernel.core_dumps' => false,
         'updates.unattended' => 'lintune', 'banners.issue_net' => "Authorised use only. Activity on this system is monitored and recorded.\n", 'mac.apparmor' => true];
$pBase = $profile('Estate baseline', 'Settings every managed system takes', [
    [array_diff_key($base, ['accounts.lockout.enabled' => 1, 'accounts.lockout.deny' => 1]), 'First baseline', '20 days'],
    [$base, 'Lock out after ten failed sign-ins, as Cyber Essentials requires', '6 days']]);
$srv = ['ssh.log_level' => 'VERBOSE', 'ssh.max_sessions' => 4, 'ssh.disable_forwarding' => true, 'ssh.ciphers' => 'modern', 'ssh.macs' => 'modern', 'ssh.kex' => 'modern',
        'firewall.enabled' => true, 'firewall.inbound' => 'drop', 'firewall.log_refused' => true,
        'firewall.rules' => [['proto' => 'tcp', 'port' => 22, 'from' => '10.20.0.0/16', 'reason' => 'administration over SSH from the management network'],
                             ['proto' => 'tcp', 'port' => 443, 'reason' => 'the public web service']],
        'services.avahi' => 'masked', 'services.cups' => 'masked', 'services.bluetooth' => 'masked', 'filesystems.dev_shm' => true, 'kernel.ip_forward' => false];
$pSrv = $profile('Web servers', 'Slough web tier: firewall and SSH', [[$srv, 'Web tier firewall', '9 days']]);
$web = (string) $db->query("SELECT id FROM system_groups WHERE tenant_id = '$tenant' AND name = 'Web servers'")->fetchColumn();
$ca = $db->prepare('INSERT INTO config_assignments (id, tenant_id, profile_id, target_type, target_id, mode, exclusions, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?)');
$ca->execute([Util::uuid(), $tenant, $pBase, 'tenant', null, 'enforce', '[]', $actor['id'], $ago('19 days')]);
$ca->execute([Util::uuid(), $tenant, $pSrv, $web !== '' ? 'group' : 'tenant', $web !== '' ? $web : null, 'enforce', '[]', $actor['id'], $ago('9 days')]);
$webId = (string) $db->query("SELECT id FROM systems WHERE tenant_id = '$tenant' AND hostname = 'web-slo-01'")->fetchColumn();
$db->prepare('DELETE FROM system_settings WHERE system_id = ?')->execute([$webId]);
$db->prepare('DELETE FROM config_events WHERE system_id = ?')->execute([$webId]);
$ss = $db->prepare('INSERT INTO system_settings (system_id, setting_id, mode, profile, desired, current, state, detail, updated_at) VALUES (?,?,?,?,?,?,?,?,?)');
foreach (array_merge($base, $srv) as $sid => $v) {
    $prof = array_key_exists($sid, $srv) ? 'Web servers' : 'Estate baseline';
    $mode = $sid === 'mac.apparmor' ? 'audit' : 'enforce';
    [$state, $detail] = match ($sid) {
        'modules.udf' => ['compliant', 'still loaded until the next start'],
        'kernel.core_dumps' => ['changed', null],
        default => ['compliant', null],
    };
    $ss->execute([$webId, $sid, $mode, $prof, is_string($v) ? $v : json_encode($v), null, $state, $detail, $ago('20 minutes')]);
}
// The workstations' desktop, browsers, mail client and office suite, and what ws-dux-014 reported.
$wsApps = ['browser.home_page' => 'https://intranet.acme.example/', 'browser.password_manager' => false, 'browser.telemetry' => false,
           'browser.secure_dns' => 'off', 'browser.block_other_extensions' => true,
           'browser.firefox_extensions_required' => ['passwords@nextcloud https://addons.mozilla.org/firefox/downloads/latest/nextcloud-passwords/latest.xpi'],
           'browser.chromium_extensions_allowed' => ['cjpalhdlnbpafiamejdnhcphjbkeiagm'], 'browser.certificates' => ['acme-root-ca.crt'],
           'mail.remote_content' => false, 'mail.telemetry' => false, 'mail.block_other_add_ons' => true,
           'office.macros' => false, 'office.macro_security' => 'very_high', 'office.update_links' => 'never', 'office.remote_content' => false,
           'office.remove_personal_info' => true, 'office.default_format' => 'odf',
           'desktop.lock_preferences' => false, 'desktop.favourite_apps' => ['firefox_firefox.desktop', 'thunderbird_thunderbird.desktop', 'org.gnome.Nautilus.desktop', 'libreoffice-writer.desktop', 'im.riot.Riot.desktop'],
           'desktop.wallpaper' => '/usr/share/backgrounds/acme/acme-2027.png', 'desktop.keyboard_layouts' => ['gb'], 'desktop.user_extensions' => false, 'desktop.login_user_list' => false,
           'desktop.default_apps' => ['application/pdf=org.gnome.Papers.desktop', 'text/html=firefox_firefox.desktop', 'x-scheme-handler/mailto=thunderbird_thunderbird.desktop'],
           'desktop.autostart' => ['com.nextcloud.desktopclient.nextcloud.desktop', 'im.riot.Riot.desktop'], 'language.locale' => 'en_GB.UTF-8', 'language.keyboard' => 'gb'];
$pWsApps = $profile('Workstation desktop and applications', 'The desktop, browsers, Thunderbird and LibreOffice on every workstation', [
    [array_diff_key($wsApps, ['browser.certificates' => 1, 'desktop.autostart' => 1]), 'First desktop policy', '12 days'],
    [$wsApps, 'Trust the Acme root in Firefox; start Nextcloud and Element at login', '2 days']]);
$ca->execute([Util::uuid(), $tenant, $pWsApps, 'group', $dux, 'enforce', '[]', $actor['id'], $ago('12 days')]);
$db->prepare('DELETE FROM system_settings WHERE system_id = ?')->execute([$wsId]);
foreach (array_merge($base, $wsApps) as $sid => $v) {
    $prof = array_key_exists($sid, $wsApps) ? 'Workstation desktop and applications' : 'Estate baseline';
    $mode = $sid === 'mac.apparmor' ? 'audit' : 'enforce';
    [$state, $detail] = match ($sid) {
        'browser.certificates' => ['changed', null],
        'desktop.autostart' => ['changed', null],
        default => ['compliant', null],
    };
    $ss->execute([$wsId, $sid, $mode, $prof, is_string($v) ? $v : json_encode($v, JSON_UNESCAPED_SLASHES), null, $state, $detail, $ago('12 minutes')]);
}
$ce = $db->prepare('INSERT INTO config_events (system_id, seq, at, kind, settings, detail, received_at) VALUES (?,?,?,?,?,?,?)');
$ce->execute([$webId, 41, $ago('9 days'), 'confirmed', '["firewall.enabled","firewall.inbound","firewall.log_refused","firewall.rules"]', 'the system checked in with the server after the change, which is now permanent', $ago('9 days')]);
$ce->execute([$webId, 57, $ago('3 hours'), 'drift', '["ssh.ciphers","ssh.disable_forwarding","ssh.kex","ssh.log_level","ssh.macs","ssh.max_sessions"]', 'changed by hand: /etc/ssh/sshd_config.d/20-lintune-settings.conf', $ago('3 hours')]);
$ce->execute([$webId, 58, $ago('3 hours'), 'corrected', '["ssh.ciphers","ssh.disable_forwarding","ssh.kex","ssh.log_level","ssh.macs","ssh.max_sessions"]', 'the system had been changed by hand; LinTune put it right', $ago('3 hours')]);
$db->prepare('UPDATE systems SET settings_reported_at = ? WHERE id = ?')->execute([$ago('20 minutes'), $webId]);
// Standard configurations: Level 1 on the web tier in audit mode, with what
// each agent reported, an exception in force and one waiting for approval.
$db->exec("DELETE FROM standard_assignments WHERE tenant_id = '$tenant'");
$db->exec("DELETE FROM config_exceptions WHERE tenant_id = '$tenant'");
$db->exec("DELETE FROM approvals WHERE tenant_id = '$tenant' AND kind = 'config_exception'");
$l1 = Util::uuid();
$db->prepare("INSERT INTO standard_assignments (id, tenant_id, standard, version, target_type, target_id, mode, exclusions, variables, created_by, created_at, updated_at)
              VALUES (?,?, 'level1', '1.0', ?, ?, 'audit', '[]', ?, ?, ?, ?)")
    ->execute([$l1, $tenant, $web !== '' ? 'group' : 'tenant', $web !== '' ? $web : null, '{"ssh.client_alive_interval": 600}', $actor['id'], $ago('2 days'), $ago('2 days')]);
$webIds = $db->query("SELECT hostname, id FROM systems WHERE tenant_id = '$tenant' AND hostname LIKE 'web-slo-%' ORDER BY hostname")->fetchAll(PDO::FETCH_KEY_PAIR);
$x = $db->prepare('INSERT INTO config_exceptions (id, tenant_id, standard, setting_id, target_type, target_id, reason, owner_id, expires_at, state, requested_by, requested_at, approval_id, decided_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)');
$x->execute([Util::uuid(), $tenant, 'level1', 'filesystems.tmp', 'system', $webIds['web-slo-03'], 'The payment gateway vendor\'s installer runs from /tmp. Its replacement is scheduled for March; the system is not reachable from the internet meanwhile.',
             $dana['id'], gmdate('Y-m-d 00:00:00', time() + 60 * 86400), 'approved', $actor['id'], $ago('2 days'), null, $ago('1 day')]);
$pending = Util::uuid();
$x->execute([$pending, $tenant, 'level1', 'kernel.accept_ra', 'system', $webIds['web-slo-02'], 'Takes its IPv6 address from the hosting provider\'s router advertisements; a static address is being arranged.',
             $actor['id'], gmdate('Y-m-d 00:00:00', time() + 30 * 86400), 'pending', $actor['id'], $ago('3 hours'), null, null]);
$apId = (new Access($db, $tenant))->request($actor, 'config_exception', ['exception_id' => $pending], 'Except “IPv6 router advertisements” from Level 1 hardening on system web-slo-02 until ' . gmdate('Y-m-d', time() + 30 * 86400) . ' (Peter Bassill owns the risk)', '127.0.0.1');
$db->prepare('UPDATE config_exceptions SET approval_id = ? WHERE id = ?')->execute([$apId, $pending]);
// What each web server's agent reports for everything now resolved for it.
$t = LinTune\Domain\Configuration::load($db, $tenant);
$differs = ['web-slo-01' => ['ssh.client_alive_interval' => '0', 'kernel.rp_filter' => '2', 'kernel.accept_ra' => '1', 'accounts.quality.minlen' => '12'],
            'web-slo-02' => ['kernel.accept_ra' => '1', 'accounts.quality.minlen' => '12', 'modules.hfsplus' => 'false', 'kernel.protected_fifos' => '1'],
            'web-slo-03' => ['accounts.quality.minlen' => '12', 'ssh.client_alive_interval' => '0']];
foreach ($webIds as $host => $sysId) {
    $groups = LinTune\Domain\Identity::systemGroupsOf($db, $tenant, $sysId, 'server');
    $db->prepare('DELETE FROM system_settings WHERE system_id = ?')->execute([$sysId]);
    foreach (LinTune\Domain\Configuration::resolve($t, $sysId, $groups, 'server') as $sid => $r) {
        $w = $r['winner'];
        $missing = in_array($sid, ['services.samba', 'services.vsftpd', 'services.nfs_server', 'services.snmpd', 'services.rsync', 'services.cups', 'services.avahi', 'services.bluetooth', 'services.autofs'], true);
        $cur = $differs[$host][$sid] ?? null;
        [$state, $detail] = match (true) {
            $missing => ['not_applicable', 'not installed'],
            $cur !== null => ['different', null],
            $host === 'web-slo-01' && $sid === 'modules.udf' => ['compliant', 'still loaded until the next start'],
            $host === 'web-slo-01' && $sid === 'kernel.core_dumps' => ['changed', null],
            default => ['compliant', null],
        };
        $ss->execute([$sysId, $sid, $w['mode'], $w['profile'], is_string($w['value']) ? $w['value'] : json_encode($w['value'], JSON_UNESCAPED_SLASHES), $cur, $state, $detail, $ago('20 minutes')]);
    }
    $db->prepare('UPDATE systems SET settings_reported_at = ? WHERE id = ?')->execute([$ago('20 minutes'), $sysId]);
}
// Disk encryption: a policy for workstations bound to the TPM, one for the
// web tier that keeps each volume's own methods, and what the agents report.
$db->exec("DELETE FROM disk_retrievals WHERE tenant_id = '$tenant'");
$db->exec("DELETE FROM disk_policies WHERE tenant_id = '$tenant'");
$sysIds = $db->query("SELECT hostname, id FROM systems WHERE tenant_id = '$tenant' AND status = 'active'")->fetchAll(PDO::FETCH_KEY_PAIR);
foreach ($sysIds as $sysId) {
    foreach (['disk_escrow', 'disk_events', 'system_volumes', 'system_unencrypted'] as $tbl) {
        $db->prepare("DELETE FROM {$tbl} WHERE system_id = ?")->execute([$sysId]);
    }
}
$dp = $db->prepare('INSERT INTO disk_policies (id, tenant_id, name, description, unlock_method, pcrs, require_enc, offline_days, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)');
$laptops = Util::uuid();
$dp->execute([$laptops, $tenant, 'Workstations and laptops', 'Bound to the TPM; a laptop kept offline for a month needs its recovery key', 'tpm2', '7', 'all', 30, $actor['id'], $ago('5 days'), $ago('5 days')]);
$keep = Util::uuid();
$dp->execute([$keep, $tenant, 'Web tier', 'Servers unlock their data volumes as set up; LinTune keeps their recovery keys', 'keep', '', 'root', 0, $actor['id'], $ago('5 days'), $ago('5 days')]);
$da = $db->prepare("INSERT INTO disk_assignments (id, tenant_id, policy_id, target_type, target_id, exclusions, created_by, created_at) VALUES (?,?,?,?,?, '[]', ?, ?)");
$da->execute([Util::uuid(), $tenant, $laptops, 'tenant', null, $actor['id'], $ago('5 days')]);
if ($web !== '') {
    $da->execute([Util::uuid(), $tenant, $keep, 'group', $web, $actor['id'], $ago('5 days')]);
}
$vol = $db->prepare('INSERT INTO system_volumes (system_id, uuid, device, mounts, root, luks, cipher, state, slots, detail, recovery_slot, recovery_in_escrow, recovery_proved, recovery_rotation, tpm, tpm_detail, updated_at)
                     VALUES (?,?,?,?,?,2,?,?,?,?,?,?,?,?,?,?,?)');
$esc = $db->prepare('INSERT INTO disk_escrow (system_id, uuid, rotation, slot, sealed, made_at, deposited_at) VALUES (?,?,?,?,?,?,?)');
$evt = $db->prepare('INSERT INTO disk_events (system_id, seq, at, kind, uuid, detail, received_at) VALUES (?,?,?,?,?,?,?)');
$slots = fn(array $s) => json_encode(array_map(fn($x) => ['id' => $x[0], 'type' => $x[1], 'owner' => $x[2]], $s));
$n = 0;
foreach ($sysIds as $host => $sysId) {
    $n++;
    $uuid = sprintf('5f0e%04x-1c2b-4d3e-8f40-%012x', $n, $n * 7919);
    $isWeb = str_starts_with($host, 'web-');
    $server = str_contains($host, 'slo');
    $db->prepare('UPDATE systems SET disks_reported_at = ?, disk_tpm = ?, disk_initrd = ? WHERE id = ?')->execute([$ago('12 minutes'), $server ? 0 : 1, $server ? 'initramfs-tools' : 'dracut', $sysId]);
    if ($host === 'ws-soc-004') {
        $vol->execute([$sysId, $uuid, '/dev/nvme0n1p3', '["/"]', 1, 'aes-xts-plain64', 'awaiting_handover', $slots([[0, 'password', 'other']]),
            'LinTune has no key to this volume yet: run sudo lintune disk handover /dev/nvme0n1p3', 0, 0, null, 0, 'not_wanted', '', $ago('12 minutes')]);
        continue;
    }
    if ($host === 'db-slo-01' || $host === 'siem-slo-01') {
        $db->prepare('INSERT INTO system_unencrypted (system_id, mount, device, fstype) VALUES (?,?,?,?)')->execute([$sysId, '/', '/dev/sda2', 'ext4']);
        continue;
    }
    $root = !$server;
    $dev = $server ? '/dev/sdb1' : '/dev/nvme0n1p3';
    $mounts = $server ? '["/srv/www"]' : '["/", "/home"]';
    $tpmSlot = $isWeb ? [] : [[3, 'tpm2', 'lintune']];
    $recovery = $host === 'ws-dux-014' ? 4 : 2;
    $s = array_merge([[0, 'password', 'other'], [1, 'lintune', 'lintune'], [$recovery, 'recovery', 'lintune']], $tpmSlot);
    usort($s, fn($a, $b) => $a[0] <=> $b[0]);
    $vol->execute([$sysId, $uuid, $dev, $mounts, $root ? 1 : 0, 'aes-xts-plain64', 'managed', $slots($s), '', $recovery, 1, $ago('12 minutes'), $host === 'ws-dux-014' ? 2 : 1,
        $isWeb ? 'not_wanted' : 'enrolled', $isWeb ? '' : '', $ago('12 minutes')]);
    $sealed = base64_encode(random_bytes(120));
    $esc->execute([$sysId, $uuid, 1, 2, $sealed, $ago('5 days'), $ago('5 days')]);
    $evt->execute([$sysId, 1, $ago('5 days'), 'handover', $uuid, 'LinTune took key slot 1, given at the machine with lintune disk handover', $ago('5 days')]);
    $evt->execute([$sysId, 2, $ago('5 days'), 'recovery_enrolled', $uuid, 'a new recovery key in key slot 2 was sealed for escrow', $ago('5 days')]);
    if (!$isWeb) {
        $evt->execute([$sysId, 3, $ago('5 days'), 'tpm_enrolled', $uuid, 'bound to the TPM, sealed to PCR 7', $ago('5 days')]);
    }
    if ($host === 'ws-dux-014') {
        $esc->execute([$sysId, $uuid, 2, 4, base64_encode(random_bytes(120)), $ago('2 days'), $ago('2 days')]);
        $evt->execute([$sysId, 4, $ago('2 days'), 'recovery_rotated', $uuid, 'a new recovery key in key slot 4 was sealed for escrow', $ago('2 days')]);
        $evt->execute([$sysId, 5, $ago('2 days'), 'recovery_rotated', $uuid, 'the replaced recovery key, in key slot 2, was removed', $ago('2 days')]);
        $escrowId = (int) $db->query("SELECT MIN(id) FROM disk_escrow WHERE system_id = " . $db->quote($sysId))->fetchColumn();
        $db->prepare("INSERT INTO disk_retrievals (id, tenant_id, system_id, uuid, escrow_id, reason, state, requested_by, recipient_public, requested_at, approved_at, collected_at, rotate_at, rotated_at)
                      VALUES (?,?,?,?,?,?, 'collected', ?, ?, ?, ?, ?, ?, ?)")
            ->execute([Util::uuid(), $tenant, $sysId, $uuid, $escrowId, 'The laptop asked for its recovery key after a firmware update; the user is at the Duxford desk', $actor['id'],
                       base64_encode(random_bytes(32)), $ago('2 days 3 hours'), $ago('2 days 2 hours'), $ago('2 days 2 hours'), $ago('2 days'), $ago('2 days')]);
    }
}
// Application configuration: PHP and Apache on the web tier, Firefox and the
// Wazuh agent everywhere, the variables and secrets they use, and what the
// agents report, with one snippet Apache refused.
foreach (['appcfg_profiles', 'appcfg_variables'] as $tbl) {
    $db->prepare("DELETE FROM {$tbl} WHERE tenant_id = ?")->execute([$tenant]);
}
foreach ($sysIds as $sysId) {
    $db->prepare('DELETE FROM system_appcfg WHERE system_id = ?')->execute([$sysId]);
    $db->prepare('DELETE FROM appcfg_events WHERE system_id = ?')->execute([$sysId]);
    $db->prepare('UPDATE systems SET secrets_key = ?, apps_reported_at = ? WHERE id = ?')->execute([base64_encode(random_bytes(32)), $ago('9 minutes'), $sysId]);
}
$apIns = $db->prepare('INSERT INTO appcfg_profiles (id, tenant_id, app, name, description, revision, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)');
$apRev = $db->prepare('INSERT INTO appcfg_revisions (profile_id, revision, items, note, author_id, author, created_at) VALUES (?,?,?,?,?,?,?)');
$apAsg = $db->prepare("INSERT INTO appcfg_assignments (id, tenant_id, profile_id, target_type, target_id, mode, exclusions, created_by, created_at) VALUES (?,?,?,?,?,?, '[]', ?, ?)");
$profile = function (string $app, string $name, string $desc, array $revs) use ($apIns, $apRev, $tenant, $actor, $ago): string {
    $id = Util::uuid();
    $apIns->execute([$id, $tenant, $app, $name, $desc, count($revs), $actor['id'], $ago('9 days'), $ago('2 days')]);
    foreach ($revs as $i => [$note, $items, $when]) {
        $apRev->execute([$id, $i + 1, json_encode($items, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), $note, $actor['id'], $actor['username'], $ago($when)]);
    }
    return $id;
};
$phpItems = [
    ['target' => 'cli-ini', 'kind' => 'set', 'key' => ['PHP', 'expose_php'], 'value' => 'Off'],
    ['target' => 'apache2-ini', 'kind' => 'set', 'key' => ['PHP', 'expose_php'], 'value' => 'Off'],
    ['target' => 'apache2-ini', 'kind' => 'set', 'key' => ['Session', 'session.cookie_secure'], 'value' => '1'],
    ['target' => 'apache2-conf', 'kind' => 'template', 'name' => '99-lintune-sessions.ini',
     'content' => "; Sessions for {{fact.hostname}}, kept in the shared cache\nsession.save_handler = redis\nsession.save_path = \"tcp://{{var.cache_host}}:6379?auth={{secret.cache_password}}\"\n"],
];
$php = $profile('php', 'PHP on the web tier', 'Sessions in the shared cache; PHP does not announce itself', [
    ['Created', [], '9 days'], ['PHP not announced', array_slice($phpItems, 0, 2), '9 days'], ['Secure cookies, and sessions in the shared cache', $phpItems, '2 days']]);
$apache = $profile('apache2', 'Apache hardening', 'Headers and tokens for every site', [
    ['Created', [], '8 days'], ['Security headers', [['target' => 'conf', 'kind' => 'file', 'name' => 'lintune-headers.conf',
        'content' => "ServerTokens Prod\nServerSignature Off\nHeader always set X-Content-Type-Options \"nosniff\"\nHeader always set Referrer-Policy \"strict-origin-when-cross-origin\"\n"]], '8 days']]);
$firefox = $profile('firefox', 'Firefox for staff', 'The intranet as home page, telemetry off, passwords in Nextcloud', [
    ['Created', [], '6 days'], ['Staff policy', [
        ['target' => 'policies', 'kind' => 'set', 'key' => ['policies', 'DisableTelemetry'], 'value' => true],
        ['target' => 'policies', 'kind' => 'set', 'key' => ['policies', 'Homepage', 'URL'], 'value' => 'https://intranet.{{var.domain}}/'],
        ['target' => 'policies', 'kind' => 'set', 'key' => ['policies', 'PasswordManagerEnabled'], 'value' => false],
        ['target' => 'policies', 'kind' => 'set', 'key' => ['policies', 'DNSOverHTTPS'], 'value' => ['Enabled' => true, 'ProviderURL' => 'https://dns.{{var.domain}}/dns-query', 'Locked' => true]]], '6 days']]);
$wazuh = $profile('wazuh-agent', 'Wazuh agent', 'Every agent reports to the SOC\'s managers and enrols with the shared password', [
    ['Created', [], '7 days'], ['Managers and enrolment', [
        ['target' => 'ossec', 'kind' => 'set', 'key' => ['ossec_config', 'client', 'server', 'address'], 'value' => '{{var.wazuh_manager}}'],
        ['target' => 'ossec', 'kind' => 'set', 'key' => ['ossec_config', 'client', 'enrollment', 'enabled'], 'value' => 'yes'],
        ['target' => 'enrolment', 'kind' => 'template', 'content' => "{{secret.wazuh_enrolment}}\n"]], '7 days']]);
if ($web !== '') {
    $apAsg->execute([Util::uuid(), $tenant, $php, 'group', $web, 'enforce', $actor['id'], $ago('2 days')]);
    $apAsg->execute([Util::uuid(), $tenant, $apache, 'group', $web, 'enforce', $actor['id'], $ago('8 days')]);
}
$apAsg->execute([Util::uuid(), $tenant, $firefox, 'tenant', null, 'enforce', $actor['id'], $ago('6 days')]);
$apAsg->execute([Util::uuid(), $tenant, $wazuh, 'tenant', null, 'enforce', $actor['id'], $ago('7 days')]);
$var = $db->prepare('INSERT INTO appcfg_variables (id, tenant_id, scope_type, scope_id, name, kind, value, sealed, version, description, updated_by, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)');
$var->execute([Util::uuid(), $tenant, 'tenant', '', 'domain', 'value', json_encode('acme.example'), null, 1, 'The organisation\'s domain', $actor['username'], $ago('6 days')]);
$var->execute([Util::uuid(), $tenant, 'tenant', '', 'wazuh_manager', 'value', json_encode('xdr.acme.example'), null, 1, 'The load balancer in front of the Wazuh managers', $actor['username'], $ago('7 days')]);
$var->execute([Util::uuid(), $tenant, 'tenant', '', 'cache_host', 'value', json_encode('cache-slo-01.acme.example'), null, 1, 'The shared Valkey cache', $actor['username'], $ago('2 days')]);
if ($web !== '') {
    $var->execute([Util::uuid(), $tenant, 'group', $web, 'cache_host', 'value', json_encode('cache-slo-02.acme.example'), null, 2, 'The web tier\'s own cache', $actor['username'], $ago('2 days')]);
}
$var->execute([Util::uuid(), $tenant, 'tenant', '', 'jump_hosts', 'value', json_encode([['name' => 'db-*', 'via' => 'bastion-slo-01'], ['name' => 'siem-*', 'via' => 'bastion-slo-01']]), null, 1, 'Hosts reached through the bastion', $actor['username'], $ago('5 days')]);
$var->execute([Util::uuid(), $tenant, 'tenant', '', 'cache_password', 'secret', null, base64_encode(random_bytes(72)), 2, 'Password of the shared cache', $actor['username'], $ago('2 days')]);
$var->execute([Util::uuid(), $tenant, 'tenant', '', 'wazuh_enrolment', 'secret', null, base64_encode(random_bytes(80)), 1, 'Enrolment password of the Wazuh managers', $actor['username'], $ago('7 days')]);
$sac = $db->prepare('INSERT INTO system_appcfg (system_id, app, installed, state, detail, items, updated_at) VALUES (?,?,?,?,?,?,?)');
$rItem = fn(string $target, string $item, string $kind, string $profile, array $files, string $state, string $detail = '') =>
    ['target' => $target, 'item' => $item, 'kind' => $kind, 'mode' => 'enforce', 'profile' => $profile, 'files' => $files, 'state' => $state, 'detail' => $detail];
$ace = $db->prepare('INSERT INTO appcfg_events (system_id, seq, at, kind, items, detail, received_at) VALUES (?,?,?,?,?,?,?)');
foreach ($sysIds as $host => $sysId) {
    $server = str_contains($host, 'slo');
    $wz = [$rItem('ossec', 'ossec_config / client / server / address', 'set', 'Wazuh agent', ['/var/ossec/etc/ossec.conf'], 'compliant'),
           $rItem('ossec', 'ossec_config / client / enrollment / enabled', 'set', 'Wazuh agent', ['/var/ossec/etc/ossec.conf'], 'compliant'),
           $rItem('enrolment', '(the whole file)', 'template', 'Wazuh agent', ['/var/ossec/etc/authd.pass'], 'compliant')];
    $sac->execute([$sysId, 'wazuh-agent', 1, 'compliant', '3 compliant', json_encode($wz), $ago('9 minutes')]);
    if (!$server) {
        $ff = [];
        foreach (['policies / DisableTelemetry', 'policies / Homepage / URL', 'policies / PasswordManagerEnabled', 'policies / DNSOverHTTPS'] as $k) {
            $ff[] = $rItem('policies', $k, 'set', 'Firefox for staff', ['/etc/firefox/policies/policies.json'], $host === 'ws-dux-014' && $k === 'policies / DisableTelemetry' ? 'changed' : 'compliant');
        }
        $sac->execute([$sysId, 'firefox', 1, $host === 'ws-dux-014' ? 'changed' : 'compliant', ($host === 'ws-dux-014' ? '3 compliant, 1 changed; ' : '4 compliant; ') . 'takes effect when Firefox next starts', json_encode($ff), $ago('9 minutes')]);
        if ($host === 'ws-dux-014') {
            $ace->execute([$sysId, 1, $ago('1 hour'), 'corrected', json_encode(['firefox: policies / DisableTelemetry']), 'changed by hand; LinTune put it right', $ago('1 hour')]);
        }
    } else {
        $ni = [];
        foreach (['policies / DNSOverHTTPS', 'policies / DisableTelemetry', 'policies / Homepage / URL', 'policies / PasswordManagerEnabled'] as $k) {
            $ni[] = $rItem('policies', $k, 'set', 'Firefox for staff', [], 'not_installed', 'configured once Firefox is installed');
        }
        $sac->execute([$sysId, 'firefox', 0, 'not_installed', 'not installed on this system', json_encode($ni), $ago('9 minutes')]);
    }
    if (str_starts_with($host, 'web-')) {
        $phpR = [$rItem('cli-ini', 'PHP / expose_php', 'set', 'PHP on the web tier', ['/etc/php/8.3/cli/php.ini'], 'compliant'),
                 $rItem('apache2-ini', 'PHP / expose_php', 'set', 'PHP on the web tier', ['/etc/php/8.3/apache2/php.ini'], 'compliant'),
                 $rItem('apache2-ini', 'Session / session.cookie_secure', 'set', 'PHP on the web tier', ['/etc/php/8.3/apache2/php.ini'], 'compliant'),
                 $rItem('apache2-conf', '99-lintune-sessions.ini', 'template', 'PHP on the web tier', ['/etc/php/8.3/apache2/conf.d/99-lintune-sessions.ini'], 'compliant')];
        $sac->execute([$sysId, 'php', 1, 'compliant', '4 compliant', json_encode($phpR), $ago('9 minutes')]);
        $bad = $host === 'web-slo-02';
        $sac->execute([$sysId, 'apache2', 1, $bad ? 'failed' : 'compliant', $bad ? 'apache2ctl refused the change: AH00526: Syntax error on line 3 of /etc/apache2/conf-enabled/lintune-headers.conf: Invalid command \'Header\', perhaps misspelled or defined by a module not included in the server configuration' : '1 compliant',
            json_encode([$rItem('conf', 'lintune-headers.conf', 'file', 'Apache hardening', ['/etc/apache2/conf-enabled/lintune-headers.conf'], $bad ? 'failed' : 'compliant',
                $bad ? 'put back: apache2ctl refused the change: AH00526: Syntax error on line 3: Invalid command \'Header\'; enable mod_headers' : '')]), $ago('9 minutes')]);
        if ($bad) {
            $ace->execute([$sysId, 1, $ago('2 days'), 'failed', json_encode(['apache2: lintune-headers.conf']), 'apache2ctl refused the change: Invalid command \'Header\'', $ago('2 days')]);
        }
    }
}
// Remote support: sessions on a web server, one in progress.
$db->prepare('DELETE FROM support_sessions WHERE tenant_id = ?')->execute([$tenant]);
$sup = $db->prepare('INSERT INTO support_sessions (id, tenant_id, system_id, kind, reason, person, opened_by, opened_by_name, minutes, relay, state, agent_token, agent_token_sha256,
                     client_token_sha256, grant_json, requested_at, granted_at, accepted_at, connected_at, ended_at, not_after, ended_by, bytes_to_system, bytes_from_system, detail)
                     VALUES (?,?,?,?,?,?,?,?,?,?,?,NULL,?,?,NULL,?,?,?,?,?,?,?,?,?,?)');
$h = fn() => bin2hex(random_bytes(32));
$sysId = fn(string $host) => (string) $db->query("SELECT id FROM systems WHERE tenant_id = '$tenant' AND hostname = '$host'")->fetchColumn() ?: null;
$web1 = $sysId('web-slo-01');
$ws14 = $sysId('ws-dux-014');
foreach ([[$web1, 'connected', 'PHP sessions are being lost after the cache change', '', 60, '25 minutes', null, null, null, null, ''],
          [$web1, 'ended', 'Apache refused the headers snippet; enabling mod_headers', '', 30, '2 days', '2 days +22 minutes', 'a side closing', 48211, 912334, ''],
          [$web1, 'expired', 'Check the certificate renewal timer', '', 15, '6 days', null, null, null, null, ''],
          [$ws14, 'ended', 'Printer queue stuck after the driver update', 'Priya Shah', 60, '3 days', '3 days +41 minutes', 'peter', 30122, 188420, ''],
          [$ws14, 'failed', 'Laptop would not reach the file share', 'Priya Shah', 30, '5 days', null, null, null, null, 'the SSH server on this system did not answer: connection refused']] as [$sys, $state, $why, $who, $mins, $when, $endWhen, $endBy, $in, $out, $detail]) {
    if ($sys === null) {
        continue;
    }
    $connected = in_array($state, ['connected', 'ended'], true) ? $ago($when . ' +2 minutes') : null;
    $sup->execute([Util::uuid(), $tenant, $sys, 'ssh', $why, $who, $actor['id'], $actor['username'], $mins, 'agent.acme.example:8446', $state, $h(), $h(),
                   $ago($when), $ago($when . ' +10 seconds'), $ago($when . ' +40 seconds'), $connected, $endWhen ? $ago($endWhen) : ($state === 'expired' || $state === 'failed' ? $ago($when . ' +' . $mins . ' minutes') : null),
                   Util::sql($now->modify('-' . $when)->modify('+' . $mins . ' minutes')), $endBy, $in, $out, $detail]);
}
// At Priya's desktop: one session she allowed and gave control in, which she
// ended; one she declined; and one under way now, opened by peter, which
// shows him how to connect.
$priya = $db->query("SELECT username FROM users WHERE tenant_id = '$tenant' AND display_name = 'Priya Shah'")->fetchColumn() ?: 'priya.shah';
$consoleCfg = is_readable('/etc/lintune/console.php') ? (require '/etc/lintune/console.php') : [];
$boxKey = base64_decode((string) ($consoleCfg['secret_box_key'] ?? ''), true);
$desk = $db->prepare('INSERT INTO support_sessions (id, tenant_id, system_id, kind, reason, person, account, opened_by, opened_by_name, minutes, relay, state, consent, consent_at, control_at,
                      agent_token, agent_token_sha256, client_token_sha256, requested_at, granted_at, accepted_at, connected_at, ended_at, not_after, ended_by, bytes_to_system, bytes_from_system,
                      rdp_port, rdp_fingerprint, rdp_username, rdp_password_sealed, rdp_box_public)
                      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)');
if ($ws14 !== null) {
    $fp = implode(':', str_split(bin2hex(random_bytes(32)), 2));
    $desk->execute([Util::uuid(), $tenant, $ws14, 'desktop', 'Excel add-in missing from the ribbon', 'Priya Shah', $priya, $actor['id'], $actor['username'], 30, 'agent.acme.example:8446',
                    'ended', 'control', $ago('1 day +1 minute'), $ago('1 day +4 minutes'), $h(), $h(),
                    $ago('1 day'), $ago('1 day +10 seconds'), $ago('1 day +40 seconds'), $ago('1 day +2 minutes'), $ago('1 day +19 minutes'), $ago('1 day +31 minutes'),
                    'the person', 1840221, 98312004, 3389, $fp, 'lintune', null, null]);
    $desk->execute([Util::uuid(), $tenant, $ws14, 'desktop', 'Look at the VPN prompt together', 'Priya Shah', $priya, $dana['id'], $dana['username'], 15, 'agent.acme.example:8446',
                    'ended', 'refused', $ago('2 days +1 minute'), null, $h(), $h(),
                    $ago('2 days'), $ago('2 days +10 seconds'), $ago('2 days +40 seconds'), null, $ago('2 days +1 minute'), $ago('2 days +16 minutes'),
                    'the person, who declined', null, null, null, null, null, null, null]);
    if ($boxKey !== false && strlen($boxKey) === SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
        $pub = sodium_crypto_box_publickey(\LinTune\Core\SecretBox::supportKeypair($boxKey));
        $desk->execute([Util::uuid(), $tenant, $ws14, 'desktop', 'Teams audio drops when sharing a screen', 'Priya Shah', $priya, $actor['id'], $actor['username'], 60, 'agent.acme.example:8446',
                        'connected', 'view', $ago('3 minutes'), null, $h(), $h(),
                        $ago('5 minutes'), $ago('5 minutes +10 seconds'), $ago('5 minutes +40 seconds'), $ago('2 minutes'), null, Util::sql($now->modify('+55 minutes')),
                        null, null, null, 3389, $fp, 'lintune', sodium_crypto_box_seal('k7Qe2VwXz9Lm4TnB8pRs1HcJ', $pub), $pub]);
    }
}
// Session recording: the web servers are recorded, keystrokes and all, and
// two sessions on web-slo-01 have been taken in.
$db->prepare('DELETE FROM recording_groups WHERE tenant_id = ?')->execute([$tenant]);
$db->prepare('DELETE FROM session_recordings WHERE tenant_id = ?')->execute([$tenant]);
$db->prepare('INSERT INTO recording_groups (tenant_id, system_group_id, record_input, strict, created_by, created_by_name, created_at) VALUES (?,?,?,?,?,?,?)')
    ->execute([$tenant, $web, 1, 1, $actor['id'], $actor['username'], $ago('20 days')]);
$db->prepare('INSERT INTO recording_groups (tenant_id, system_group_id, record_input, strict, created_by, created_by_name, created_at) VALUES (?,?,?,?,?,?,?)')
    ->execute([$tenant, $soc, 0, 0, $actor['id'], $actor['username'], $ago('9 days')]);
$recording = function (string $host, string $user, string $runas, array $argv, string $cwd, string $when, array $chunks, string $keys, int $exit) use ($db, $tenant, $sysId, $ago): void {
    $sys = $sysId($host);
    if ($sys === null) {
        return;
    }
    $timing = "5 0.0 30 110\n";
    $out = '';
    $t = 0.0;
    foreach ($chunks as [$delay, $text]) {
        $timing .= sprintf("4 %.3f %d\n", $delay, strlen($text));
        $out .= $text;
        $t += $delay;
    }
    if ($keys !== '') {
        $timing .= sprintf("3 %.3f %d\n", 0.1, strlen($keys));
    }
    $started = $ago($when);
    $meta = ['timestamp' => ['seconds' => strtotime($started . ' UTC'), 'nanoseconds' => 0], 'submituser' => $user, 'runuser' => $runas, 'command' => '/usr/bin/' . $argv[0],
        'runargv' => $argv, 'runcwd' => $cwd, 'ttyname' => '/dev/pts/2', 'submithost' => $host, 'lines' => 30, 'columns' => 110,
        'run_time' => ['seconds' => (int) $t, 'nanoseconds' => 0], 'exit_value' => $exit];
    $data = gzencode(\LinTune\Domain\Recordings::tar(['log.json' => json_encode($meta, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), 'timing' => gzencode($timing),
        'ttyout' => gzencode($out), 'ttyin' => gzencode($keys)]));
    $db->prepare('INSERT INTO session_recordings (id, tenant_id, system_id, hostname, submit_user, run_user, command, cwd, tty, started_at, duration_ms, exit_value, term_lines, term_cols,
                  has_input, complete, size_bytes, data, source, imported_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
        ->execute([Util::uuid(), $tenant, $sys, $host, $user, $runas, '/usr/bin/' . implode(' ', $argv), $cwd, '/dev/pts/2', $started, (int) ($t * 1000), $exit, 30, 110,
            $keys !== '' ? 1 : 0, 1, strlen($data), $data, '/' . $host . '/' . bin2hex(random_bytes(3)), $started]);
};
$since = gmdate('D Y-m-d H:i:s', strtotime($ago('35 minutes') . ' UTC') + 9);
$p = "\e]0;root@web-slo-01: /etc/apache2\x07\e[01;31mroot@web-slo-01\e[00m:\e[01;34m/etc/apache2\e[00m# ";
$recording('web-slo-01', 'peter-adm', 'root', ['bash', '-l'], '/etc/apache2', '35 minutes', [
    [0.2, $p], [1.4, "a2enmod headers\r\n"], [0.3, "Enabling module headers.\r\nTo activate the new configuration, you need to run:\r\n  systemctl restart apache2\r\n" . $p],
    [2.1, "apachectl configtest\r\n"], [0.6, "Syntax OK\r\n" . $p], [1.8, "systemctl restart apache2\r\n"], [1.2, $p],
    [2.4, "systemctl --no-pager status apache2 | head -4\r\n"],
    [0.4, "\e[0;1;32m●\e[0m apache2.service - The Apache HTTP Server\r\n     Loaded: loaded (/usr/lib/systemd/system/apache2.service; enabled; preset: enabled)\r\n     Active: \e[0;1;32mactive (running)\e[0m since {$since} UTC; 3s ago\r\n       Docs: https://httpd.apache.org/docs/2.4/\r\n" . $p],
    [3.0, "exit\r\n"], [0.1, "logout\r\n"],
], "a2enmod headers\rapachectl configtest\rsystemctl restart apache2\rsystemctl --no-pager status apache2 | head -4\rexit\r", 0);
$recording('web-slo-01', 'dana-adm', 'root', ['journalctl', '-u', 'php8.3-fpm', '--since', 'today', '--no-pager', '-n', '3'], '/home/dana-adm', '2 days', [
    [0.3, "Dec 14 08:01:12 web-slo-01 php-fpm8.3[912]: [WARNING] [pool www] server reached pm.max_children setting (20), consider raising it\r\n"],
    [0.0, "Dec 14 08:01:40 web-slo-01 php-fpm8.3[912]: [WARNING] [pool www] server reached pm.max_children setting (20), consider raising it\r\n"],
    [0.0, "Dec 14 09:12:03 web-slo-01 systemd[1]: Reloading php8.3-fpm.service - The PHP 8.3 FastCGI Process Manager...\r\n"],
], '', 0);

// Printers: driverless ones for the offices and an older laser in the post room, and what ws-dux-014 reported of them.
$db->exec("DELETE FROM printers WHERE tenant_id = '$tenant'");
$printer = function (string $name, string $desc, string $loc, string $uri, string $driver, array $where) use ($db, $tenant, $actor, $ago): void {
    $id = Util::uuid();
    $db->prepare('INSERT INTO printers (id, tenant_id, name, description, location, uri, driver, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)')
        ->execute([$id, $tenant, $name, $desc, $loc, $uri, $driver, $actor['id'], $ago('12 days'), $ago('3 days')]);
    foreach ($where as [$type, $target, $default]) {
        $db->prepare('INSERT INTO printer_assignments (id, tenant_id, printer_id, target_type, target_id, is_default, created_by, created_at) VALUES (?,?,?,?,?,?,?,?)')
            ->execute([Util::uuid(), $tenant, $id, $type, $target, $default, $actor['id'], $ago('12 days')]);
    }
};
$wsDux = (string) $db->query("SELECT id FROM systems WHERE tenant_id = '$tenant' AND hostname = 'ws-dux-014'")->fetchColumn();
$printer('Reception', 'Reception, ground floor', 'Duxford', 'ipps://print-rec.acme.example/ipp/print', 'everywhere', [['tenant', null, 1]]);
$printer('Duxford-Colour', 'Colour printer, first floor', 'Duxford', 'ipps://print-dux.acme.example/ipp/print', 'everywhere', [['group', $dux, 1]]);
$printer('SOC-Mono', 'Security operations centre', 'Penryn', 'ipps://print-soc.acme.example/ipp/print', 'everywhere', [['group', $soc, 1]]);
$printer('Post-Room', 'Post room laser', 'Duxford', 'socket://10.20.1.40:9100', 'drv:///sample.drv/laserjet.ppd', [['system', $wsDux, 0]]);
$printer('Boardroom', 'Boardroom, awaiting its network point', 'Duxford', 'ipps://print-board.acme.example/ipp/print', 'everywhere', []);
$rep = $db->query("SELECT id, result FROM reports WHERE system_id = '$wsDux' ORDER BY id DESC LIMIT 1")->fetch();
if ($rep) {
    $res = json_decode((string) $rep['result'], true);
    $res['resources'] = array_values(array_filter($res['resources'] ?? [], fn($r) => ($r['kind'] ?? '') !== 'printer'));
    array_push($res['resources'],
        ['kind' => 'printer', 'id' => 'Duxford-Colour', 'outcome' => 'unchanged', 'detail' => 'ipps://print-dux.acme.example/ipp/print'],
        ['kind' => 'printer', 'id' => 'Post-Room', 'outcome' => 'changed', 'detail' => 'added: socket://10.20.1.40:9100'],
        ['kind' => 'printer', 'id' => 'Reception', 'outcome' => 'unchanged', 'detail' => 'ipps://print-rec.acme.example/ipp/print'],
        ['kind' => 'printer', 'id' => '(default)', 'outcome' => 'changed', 'detail' => 'Duxford-Colour is the default printer']);
    $db->prepare('UPDATE reports SET result = ? WHERE id = ?')->execute([json_encode($res), $rep['id']]);
}
// Sign-in, mail and shares: one profile for everyone, one for the SOC, an
// approved login script and a revision of it awaiting peter's approval, and
// what the helpers on two workstations reported.
$db->exec("DELETE FROM session_runs WHERE tenant_id = '$tenant'");
$db->exec("DELETE FROM session_profiles WHERE tenant_id = '$tenant'");
$db->exec("UPDATE tenants SET session_scripts_enabled = 1 WHERE id = '$tenant'");
$sessionProfile = function (string $name, string $desc, ?array $mail, array $shares, array $where) use ($db, $tenant, $actor, $ago): string {
    $id = Util::uuid();
    $db->prepare('INSERT INTO session_profiles (id, tenant_id, name, description, mail_label, imap_host, imap_port, imap_security, smtp_host, smtp_port, smtp_security, mail_login,
                  shares_json, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
        ->execute([$id, $tenant, $name, $desc, $mail[0] ?? null, $mail[1] ?? null, $mail ? 993 : null, $mail ? 'ssl' : null, $mail[1] ?? null, $mail ? 587 : null,
                   $mail ? 'starttls' : null, $mail ? 'email' : null, json_encode($shares), $actor['id'], $ago('9 days'), $ago('2 days')]);
    foreach ($where as [$type, $target]) {
        $db->prepare('INSERT INTO session_profile_assignments (id, tenant_id, profile_id, target_type, target_id, created_by, created_at) VALUES (?,?,?,?,?,?,?)')
            ->execute([Util::uuid(), $tenant, $id, $type, $target, $actor['id'], $ago('9 days')]);
    }
    return $id;
};
$everyone = $sessionProfile('Everyone', 'Company mail and the shared drives', ['Acme mail', 'mail.acme.example'],
    [['name' => 'Company', 'url' => 'smb://files.acme.example/company'], ['name' => 'Projects', 'url' => 'davs://cloud.acme.example/remote.php/dav/files/projects']], [['tenant', null]]);
$sessionProfile('Security operations', 'Case files for the SOC', null, [['name' => 'Cases', 'url' => 'smb://files-soc.acme.example/cases']], [['group', $soc]]);
$script = function (string $phase, string $name, int $rev, string $body, string $state, array $author, ?array $decider, string $when) use ($db, $tenant, $everyone, $ago): void {
    $db->prepare('INSERT INTO session_scripts (id, tenant_id, profile_id, phase, name, revision, interpreter, timeout_seconds, body, sha256, state, author_id, author_name, created_at,
                  decided_by, decided_by_name, decided_at, reason) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
        ->execute([Util::uuid(), $tenant, $everyone, $phase, $name, $rev, '/bin/sh', 60, $body, hash('sha256', $body), $state, $author['id'], $author['username'], $ago($when),
                   $decider['id'] ?? null, $decider['username'] ?? null, $decider ? $ago($when) : null, '']);
};
$v1 = "#!/bin/sh\n# Point the browser's downloads at the synchronised folder.\nmkdir -p \"\$HOME/Nextcloud/Downloads\"\necho \"downloads ready\"\n";
$v2 = "#!/bin/sh\n# Point the browser's downloads at the synchronised folder,\n# and keep a week of them.\nmkdir -p \"\$HOME/Nextcloud/Downloads\"\nfind \"\$HOME/Nextcloud/Downloads\" -type f -mtime +7 -delete\necho \"downloads ready\"\n";
$script('login', 'Downloads folder', 1, $v1, 'approved', $actor, $dana, '6 days');
$script('login', 'Downloads folder', 2, $v2, 'pending', $dana, null, '40 minutes');
$wsList = $db->query("SELECT id, hostname FROM systems WHERE tenant_id = '$tenant' AND class = 'workstation' AND status = 'active' ORDER BY hostname LIMIT 2")->fetchAll();
$run = $db->prepare('INSERT INTO session_runs (tenant_id, system_id, username, agent_ref, item, phase, kind, name, revision, outcome, exit_value, output, at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)');
foreach ($wsList as $n => $w) {
    $who = $n === 0 ? 'priya' : 'tom';
    $ref = bin2hex(random_bytes(12));
    $when = $ago(($n * 50 + 12) . ' minutes');
    $run->execute([$tenant, $w['id'], $who, $ref, 0, 'login', 'mail', 'Acme mail', null, $n === 0 ? 'done' : 'skipped', null, $n === 0 ? 'added to Thunderbird' : 'already set up', $when]);
    $run->execute([$tenant, $w['id'], $who, $ref, 1, 'login', 'share', 'Company', null, 'done', null, 'mounted', $when]);
    $run->execute([$tenant, $w['id'], $who, $ref, 2, 'login', 'share', 'Projects', null, $n === 0 ? 'skipped' : 'done', null, $n === 0 ? 'offered in Files; not mounted until the keyring holds credentials for it' : 'mounted', $when]);
    $run->execute([$tenant, $w['id'], $who, $ref, 3, 'login', 'script', 'Downloads folder', 1, 'done', 0, 'downloads ready', $when]);
}
echo "seeded\n";
