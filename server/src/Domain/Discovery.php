<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use PDO;

/**
 * Discovery: what an existing system already is, so that it can be adopted.
 * The report sorts what the agent found into what matters for taking a system
 * over: other tools that manage it, accounts that will need matching or that
 * collide with LinTune's ranges, privilege, keys, repositories and services.
 */
final class Discovery
{
    /** LinTune's numeric ID ranges (design specification, identity model). */
    public const MANAGED_USERS = [20000, 59999];
    public const ADMIN_ACCOUNTS = [60000, 64999];

    private const UBUNTU_ARCHIVES = '#^https?://([a-z0-9-]+\.)*(archive|security|ports|esm|old-releases)\.ubuntu\.com(/|$)|^https?://([a-z0-9-]+\.)*ubuntu\.com/ubuntu#';

    public static function report(array $facts): array
    {
        $priv = is_array($facts['privileged'] ?? null) ? $facts['privileged'] : null;
        $pw = [];
        foreach ((array) ($priv['passwords'] ?? []) as $p) {
            if (is_array($p) && isset($p['account'])) {
                $pw[$p['account']] = $p['status'] ?? '';
            }
        }
        $accounts = [];
        foreach ((array) ($facts['local_accounts'] ?? []) as $a) {
            if (!is_array($a)) {
                continue;
            }
            $uid = (int) ($a['uid'] ?? -1);
            $login = !preg_match('#/(nologin|false)$#', (string) ($a['shell'] ?? ''));
            $kind = match (true) {
                $uid === 0 => 'root',
                $uid < 1000 || $uid === 65534 => 'system',
                $uid >= self::MANAGED_USERS[0] && $uid <= self::MANAGED_USERS[1] => 'conflict-users',
                $uid >= self::ADMIN_ACCOUNTS[0] && $uid <= self::ADMIN_ACCOUNTS[1] => 'conflict-admin',
                default => 'person',
            };
            if ($kind === 'system' && !$login) {
                continue; // service accounts without a login are not of interest here
            }
            $accounts[] = ['name' => $a['name'] ?? '?', 'uid' => $uid, 'shell' => $a['shell'] ?? '', 'login' => $login,
                           'kind' => $kind, 'password' => $pw[$a['name'] ?? ''] ?? null];
        }

        $sudo = [];
        foreach ((array) ($priv['sudo'] ?? []) as $r) {
            if (is_array($r) && isset($r['rule'])) {
                $rule = (string) $r['rule'];
                $sudo[] = ['file' => $r['file'] ?? '', 'rule' => $rule,
                           'flag' => match (true) {
                               (bool) preg_match('/NOPASSWD/i', $rule) => 'Runs commands as root without a password',
                               (bool) preg_match('/^\s*[^%#\s][^\s]*\s+ALL\s*=\s*\(ALL(:ALL)?\)\s+ALL/i', $rule) && !str_starts_with($rule, 'root') => 'Gives a named account full root; LinTune grants root only to the sysadmin group',
                               default => '',
                           }];
            }
        }

        $sshd = (array) ($priv['sshd'] ?? []);
        $sshdNotes = [];
        $expect = ['permitrootlogin' => 'no', 'passwordauthentication' => 'no', 'kbdinteractiveauthentication' => 'no', 'permitemptypasswords' => 'no', 'x11forwarding' => 'no'];
        foreach ($sshd as $k => $v) {
            $sshdNotes[] = ['setting' => $k, 'value' => (string) $v, 'standard' => $expect[$k] ?? null, 'differs' => isset($expect[$k]) && strtolower((string) $v) !== $expect[$k]];
        }

        $repos = [];
        foreach ((array) ($facts['apt_sources'] ?? []) as $r) {
            if (!is_array($r)) {
                continue;
            }
            $uri = (string) ($r['uri'] ?? '');
            $kind = preg_match(self::UBUNTU_ARCHIVES, $uri) ? 'ubuntu' : (str_ends_with(rtrim($uri, '/'), '/repo') ? 'lintune' : 'third-party');
            $repos[] = $r + ['kind' => $kind];
        }

        $services = array_values(array_filter((array) ($facts['services'] ?? []), fn($s) => is_array($s) && ($s['state'] ?? '') === 'enabled'));

        return [
            'have_privileged' => $priv !== null,
            'privileged_at' => $priv['collected_at'] ?? null,
            'tools' => array_values(array_filter((array) ($facts['management_tools'] ?? []), 'is_array')),
            'managed_files' => array_values(array_filter((array) ($facts['managed_files'] ?? []), 'is_array')),
            'accounts' => $accounts,
            'sudo' => $sudo,
            'ssh_keys' => array_values(array_filter((array) ($priv['ssh_keys'] ?? []), 'is_array')),
            'sshd' => $sshdNotes,
            'repos' => $repos,
            'services' => $services,
            'ports' => array_values(array_filter((array) ($facts['listening_ports'] ?? []), fn($p) => is_array($p) && ($p['scope'] ?? '') !== 'loopback')),
        ];
    }

    /**
     * Across a group: the packages every member shares, the ones whose
     * version differs between members, and the ones most but not all have.
     * Usually the quickest way to find an estate's real standard.
     */
    public static function groupSpread(PDO $db, array $systemIds): array
    {
        $n = count($systemIds);
        if ($n < 2) {
            return ['members' => $n, 'common' => 0, 'versions' => [], 'partial' => []];
        }
        $in = implode(',', array_fill(0, $n, '?'));
        $st = $db->prepare("SELECT name, version, COUNT(*) AS c FROM system_packages WHERE system_id IN ($in) GROUP BY name, version");
        $st->execute($systemIds);
        $by = [];
        foreach ($st as $r) {
            $by[$r['name']][$r['version']] = (int) $r['c'];
        }
        $common = 0;
        $versions = [];
        $partial = [];
        foreach ($by as $name => $vs) {
            $have = array_sum($vs);
            if (count($vs) > 1) {
                arsort($vs);
                $versions[] = ['name' => $name, 'versions' => $vs, 'have' => $have];
            } elseif ($have === $n) {
                $common++;
            }
            if ($have < $n && $have * 2 >= $n) {
                $partial[] = ['name' => $name, 'have' => $have, 'missing' => $n - $have];
            }
        }
        usort($versions, fn($a, $b) => $b['have'] <=> $a['have'] ?: strcmp($a['name'], $b['name']));
        usort($partial, fn($a, $b) => $b['have'] <=> $a['have'] ?: strcmp($a['name'], $b['name']));
        return ['members' => $n, 'common' => $common, 'versions' => array_slice($versions, 0, 100), 'partial' => array_slice($partial, 0, 100)];
    }
}
