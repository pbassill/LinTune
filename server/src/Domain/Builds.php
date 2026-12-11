<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\HttpError;
use LinTune\Core\Util;
use PDO;

/**
 * Zero-touch builds. An administrator chooses what to build; LinTune issues a
 * pre-approved build token and returns an Ubuntu autoinstall file that
 * installs from stock Ubuntu media, installs the agent from LinTune's signed
 * repository through lintune-bootstrap, and enrols at first boot.
 */
final class Builds
{
    public const TARGETS = [
        'workstation-2604' => ['label' => 'Workstation, Ubuntu 26.04 LTS (desktop installer)', 'source' => 'ubuntu-desktop-minimal', 'server' => false],
        'server-2604' => ['label' => 'Server, Ubuntu 26.04 LTS', 'source' => 'ubuntu-server-minimal', 'server' => true],
        'server-2404' => ['label' => 'Server, Ubuntu 24.04 LTS', 'source' => 'ubuntu-server-minimal', 'server' => true],
    ];

    /** Stages of a build as far as this release can take it. */
    public const STAGES = ['Enrolled', 'Role identified', 'Approved', 'First manifest applied', 'Inventory received'];

    public function __construct(private PDO $db, private string $tenantId)
    {
    }

    /** SHA-512 crypt, as Ubuntu's installer expects. */
    public static function cryptPassword(string $password): string
    {
        $salt = substr(strtr(base64_encode(random_bytes(12)), '+', '.'), 0, 16);
        return crypt($password, '$6$rounds=656000$' . $salt . '$');
    }

    /**
     * Returns [file name, autoinstall YAML]. The YAML holds a live enrolment
     * token, so it is returned once and never stored.
     */
    public function generate(array $actor, Estate $estate, array $in, string $ip): array
    {
        $target = (string) ($in['target'] ?? '');
        if (!isset(self::TARGETS[$target])) {
            throw new HttpError(400, 'Choose what to build.');
        }
        $t = self::TARGETS[$target];
        $machines = (int) ($in['machines'] ?? 1);
        $days = (int) ($in['days'] ?? 7);
        if ($machines < 1 || $machines > 500 || $days < 1 || $days > 30) {
            throw new HttpError(400, 'Between 1 and 500 machines, valid for between 1 and 30 days.');
        }
        $hostname = strtolower(trim((string) ($in['hostname'] ?? '')));
        if ($hostname === '') {
            $hostname = $t['server'] ? 'lintune-server' : 'lintune-workstation';
        }
        if (!preg_match('/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/', $hostname)) {
            throw new HttpError(400, 'A hostname is letters, digits and hyphens, up to 63 characters.');
        }
        $groupId = (string) ($in['group_id'] ?? '');

        // The account the installer creates. By default it is a build account
        // whose password is random and never disclosed. Until LinTune manages
        // local accounts (phase 2), an interim administrator can be named
        // instead, so that the machine can be reached.
        $user = trim((string) ($in['admin_user'] ?? ''));
        $sshKey = trim((string) ($in['admin_ssh_key'] ?? ''));
        $password = (string) ($in['admin_password'] ?? '');
        if ($user === '') {
            $identity = ['realname' => 'LinTune build account', 'username' => 'lintune-build', 'password' => self::cryptPassword(Util::token(32))];
            $sshKey = '';
        } else {
            if (!preg_match('/^[a-z][a-z0-9_-]{0,31}$/', $user) || in_array($user, ['root', 'lintune', 'lintune-build'], true)) {
                throw new HttpError(400, 'The interim administrator needs a valid user name of up to 32 characters.');
            }
            if ($password === '' && $sshKey === '') {
                throw new HttpError(400, 'Give the interim administrator a password, an SSH public key, or both.');
            }
            if ($password !== '' && ($p = \LinTune\Core\Passwords::problem($password, $user)) !== null) {
                throw new HttpError(400, $p);
            }
            if ($sshKey !== '' && !preg_match('#^(ssh-ed25519|sk-ssh-ed25519@openssh\.com|ecdsa-sha2-nistp(256|384|521)|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/=]{40,1000}( [^\r\n]{0,200})?$#', $sshKey)) {
                throw new HttpError(400, 'The SSH key must be a single Ed25519 or ECDSA public key, or a hardware-backed (sk-) key.');
            }
            $identity = ['realname' => 'Interim administrator', 'username' => $user,
                         'password' => self::cryptPassword($password !== '' ? $password : Util::token(32))];
        }
        $identity = ['hostname' => $hostname] + $identity;

        $name = 'Build: ' . $t['label'] . ', ' . $machines . ' machine' . ($machines === 1 ? '' : 's');
        $token = $estate->createToken($actor, $name, $groupId !== '' ? $groupId : null, $machines, $days * 24, true, $ip, 'build');

        $bootstrap = (string) file_get_contents(__DIR__ . '/../../resources/lintune-bootstrap');
        $config = [
            'version' => 1,
            'locale' => 'en_GB.UTF-8',
            'keyboard' => ['layout' => 'gb'],
            'timezone' => 'Etc/UTC',
            'source' => ['id' => $t['source']],
            'identity' => $identity,
            'ssh' => ['install-server' => $t['server'], 'allow-pw' => false] + ($sshKey !== '' ? ['authorized-keys' => [$sshKey]] : []),
            'storage' => ['layout' => ['name' => 'lvm']],
            'updates' => 'security',
            'shutdown' => 'reboot',
            'late-commands' => [
                'mkdir -p /target/usr/local/sbin /target/etc/lintune',
                'echo ' . base64_encode($bootstrap) . ' | base64 -d > /target/usr/local/sbin/lintune-bootstrap',
                'chmod 0755 /target/usr/local/sbin/lintune-bootstrap',
                'sh -c \'umask 077; echo ' . base64_encode($token) . ' | base64 -d > /target/etc/lintune/enrol.token\'',
                'curtin in-target -- /usr/local/sbin/lintune-bootstrap --token-file /etc/lintune/enrol.token --defer-enrolment',
                'rm -f /target/usr/local/sbin/lintune-bootstrap',
            ],
        ];
        $header = "#cloud-config\n"
            . "# LinTune zero-touch build: " . $t['label'] . "\n"
            . "# Generated " . gmdate('Y-m-d H:i') . " UTC by " . $actor['username'] . ". Valid for " . $days . " day(s) and " . $machines . " machine(s).\n"
            . "# This file contains a pre-approved enrolment token. Keep it as you would a key:\n"
            . "# anyone holding it can enrol a machine until it expires or is revoked.\n"
            . "# Disk encryption bound to the TPM arrives with phase 4 of LinTune; this file\n"
            . "# installs to an unencrypted LVM layout.\n";
        $yaml = $header . self::yaml(['autoinstall' => $config]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'build.file_generated', 'tenant', $this->tenantId,
            ['target' => $target, 'machines' => $machines, 'days' => $days, 'hostname' => $hostname, 'interim_admin' => $user], $ip);
        return ['lintune-autoinstall-' . $target . '-' . gmdate('Ymd-His') . '.yaml', $yaml];
    }

    /** Emits block YAML. Every scalar string is written double-quoted, as JSON, which YAML reads unchanged. */
    public static function yaml(mixed $v, int $indent = 0): string
    {
        $pad = str_repeat('  ', $indent);
        $scalar = fn(mixed $s): string => is_bool($s) ? ($s ? 'true' : 'false') : (is_int($s) ? (string) $s : Util::json((string) $s));
        $out = '';
        if (is_array($v) && array_is_list($v)) {
            foreach ($v as $item) {
                $out .= is_array($item) ? $pad . "-\n" . self::yaml($item, $indent + 1) : $pad . '- ' . $scalar($item) . "\n";
            }
            return $out;
        }
        foreach ($v as $k => $item) {
            if (is_array($item)) {
                $out .= $item === [] ? $pad . $k . ": []\n" : $pad . $k . ":\n" . self::yaml($item, $indent + 1);
            } else {
                $out .= $pad . $k . ': ' . $scalar($item) . "\n";
            }
        }
        return $out;
    }

    /** Systems enrolled with build tokens, newest first, for the build monitor. */
    public function recent(): array
    {
        $st = $this->db->prepare("SELECT s.*, t.name AS token_name FROM systems s JOIN enrolment_tokens t ON t.id = s.enrolled_with
                                  WHERE s.tenant_id = ? AND t.purpose = 'build' ORDER BY s.enrolled_at DESC LIMIT 200");
        $st->execute([$this->tenantId]);
        return $st->fetchAll();
    }

    /** Which of the stages a system has reached, as one flag per stage. */
    public function progress(array $s): array
    {
        $groups = $this->db->prepare('SELECT COUNT(*) FROM group_members WHERE system_id = ?');
        $groups->execute([$s['id']]);
        $active = $s['status'] === 'active';
        return [
            true,
            (int) $groups->fetchColumn() > 0,
            $active,
            $active && (int) $s['reported_generation'] > 0,
            $s['last_inventory_at'] !== null,
        ];
    }
}
