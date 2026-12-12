<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Tests;

use LinTune\Core\HttpError;
use LinTune\Core\Passwords;
use LinTune\Domain\Access;
use LinTune\Domain\Directory;
use LinTune\Domain\Identity;
use LinTune\Domain\SshKeys;
use LinTune\Portal\PortalAuth;
use PHPUnit\Framework\TestCase;

final class IdentityTest extends TestCase
{
    private const HASH = '$6$rounds=200000$abcdefghijklmnop$' . 'x';

    /** A small tenant: alice and bob in staff, bob also an administrator; staff and sysadmin granted on "web". */
    private function tenant(array $override = []): array
    {
        return $override + [
            'users' => [
                'u1' => ['id' => 'u1', 'username' => 'alice', 'display_name' => 'Alice Smith', 'uid' => 20001, 'kind' => 'person', 'status' => 'active', 'shell' => '/bin/bash', 'password_hash' => self::HASH],
                'u2' => ['id' => 'u2', 'username' => 'bob', 'display_name' => 'Bob Jones', 'uid' => 20002, 'kind' => 'person', 'status' => 'disabled', 'shell' => '/bin/bash', 'password_hash' => self::HASH],
                'a2' => ['id' => 'a2', 'username' => 'bob-adm', 'display_name' => 'Bob Jones (administrative)', 'uid' => 60001, 'kind' => 'admin', 'status' => 'active', 'shell' => '/bin/bash', 'password_hash' => self::HASH],
                'u3' => ['id' => 'u3', 'username' => 'carol', 'display_name' => 'Carol', 'uid' => 20003, 'kind' => 'person', 'status' => 'removed', 'shell' => '/bin/bash', 'password_hash' => null],
                'u4' => ['id' => 'u4', 'username' => 'dave', 'display_name' => 'Dave', 'uid' => 20004, 'kind' => 'person', 'status' => 'active', 'shell' => '/bin/bash', 'password_hash' => self::HASH],
            ],
            'groups' => [
                'gs' => ['id' => 'gs', 'name' => 'staff1', 'gid' => 20010, 'kind' => 'normal'],
                'gx' => ['id' => 'gx', 'name' => 'sysadmin', 'gid' => 64999, 'kind' => 'sysadmin'],
                'go' => ['id' => 'go', 'name' => 'other', 'gid' => 20011, 'kind' => 'normal'],
            ],
            'members' => ['gs' => ['u1', 'u2'], 'gx' => ['a2'], 'go' => ['u4']],
            'grants' => [
                ['user_group_id' => 'gs', 'system_group_id' => 'web', 'sudo_role_id' => null],
                ['user_group_id' => 'gx', 'system_group_id' => 'web', 'sudo_role_id' => 'r1'],
                ['user_group_id' => 'go', 'system_group_id' => 'db', 'sudo_role_id' => null],
            ],
            'roles' => ['r1' => ['id' => 'r1', 'name' => 'full', 'commands' => "ALL"]],
            'home_policy' => 'retain',
            'ssh_ca' => 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHVlCVz8x0ZQcHZnCq6ZQb8z3G3kH4b3wYlB2f2xqv2Z lintune',
        ];
    }

    private static function byId(array $res): array
    {
        $out = [];
        foreach ($res as $r) {
            $out[$r['kind'] . '/' . $r['id']] = $r['spec'];
        }
        return $out;
    }

    public function testGrantsBecomeAccountsGroupsAndPrivilege(): void
    {
        [$res, $closed] = Identity::build($this->tenant(), ['web', 'all']);
        $r = self::byId($res);
        $this->assertTrue($closed);
        $this->assertSame(['gid' => 64999], $r['group/sysadmin']);
        $this->assertSame(20010, $r['group/staff1']['gid']);
        $this->assertArrayNotHasKey('group/other', $r, 'a group granted elsewhere is not sent');
        $this->assertSame('active', $r['account/alice']['state']);
        $this->assertSame(['staff1'], $r['account/alice']['groups']);
        $this->assertSame(self::HASH, $r['account/alice']['password_hash']);
        $this->assertSame('disabled', $r['account/bob']['state']);
        $this->assertSame(['sysadmin'], $r['account/bob-adm']['groups']);
        $this->assertSame('absent', $r['account/carol']['state'], 'removed accounts are taken off every system');
        $this->assertArrayNotHasKey('account/dave', $r, 'nobody is sent where they have no grant');
        $this->assertSame(['group' => 'sysadmin', 'commands' => ['ALL']], $r['sudo_role/full']);
        $this->assertArrayHasKey('root_policy/root', $r);
        $this->assertSame(1, count($r['ssh_policy/sshd']['trusted_user_ca_keys']));
        // Groups before accounts, so that every group an account names exists.
        $kinds = array_column($res, 'kind');
        $this->assertLessThan(array_search('account', $kinds, true), array_search('group', $kinds, true));
    }

    public function testRootStaysOpenUntilSomeoneCanAdministerTheSystem(): void
    {
        $t = $this->tenant();
        $t['users']['a2']['status'] = 'disabled';
        [$res, $closed] = Identity::build($t, ['web']);
        $r = self::byId($res);
        $this->assertFalse($closed);
        $this->assertArrayNotHasKey('root_policy/root', $r);
        $this->assertArrayNotHasKey('ssh_policy/sshd', $r);
        $this->assertArrayNotHasKey('sudo_role/full', $r);
        $this->assertSame('disabled', $r['account/bob-adm']['state']);

        [$res2, $closed2] = Identity::build($this->tenant(), ['db']);
        $this->assertFalse($closed2, 'no sudo role is granted on db');
        $this->assertArrayHasKey('account/dave', self::byId($res2));
    }

    public function testAPersonNeverReachesSysadmin(): void
    {
        $t = $this->tenant();
        $t['members']['gx'][] = 'u1'; // even if the database were changed by hand
        [$res] = Identity::build($t, ['web']);
        $this->assertNotContains('sysadmin', self::byId($res)['account/alice']['groups']);
    }

    public function testASudoRoleOnAnOrdinaryGroupIsIgnored(): void
    {
        $t = $this->tenant();
        $t['grants'] = [['user_group_id' => 'gs', 'system_group_id' => 'web', 'sudo_role_id' => 'r1']];
        [$res, $closed] = Identity::build($t, ['web']);
        $this->assertFalse($closed);
        $this->assertArrayNotHasKey('sudo_role/full', self::byId($res));
    }

    public function testNames(): void
    {
        $this->assertNull(Directory::checkUsername('alice'));
        $this->assertNull(Directory::checkUsername('j-smith_2'));
        foreach (['Alice', '1alice', 'alice-adm', 'root', 'sudo', 'systemd-network', str_repeat('a', 29), 'a b', 'lintune'] as $bad) {
            $this->assertNotNull(Directory::checkUsername($bad), $bad);
        }
        $this->assertNull(Directory::checkGroupName('finance'));
        foreach (['docker', 'lxd', 'sysadmin', 'wheel', 'x-adm', 'Finance'] as $bad) {
            $this->assertNotNull(Directory::checkGroupName($bad), $bad);
        }
    }

    public function testSudoCommands(): void
    {
        $this->assertNull(Access::checkCommands(['ALL']));
        $this->assertNull(Access::checkCommands(['/usr/bin/systemctl restart apache2', '/usr/bin/journalctl']));
        foreach ([[], ['systemctl'], ['/bin/sh, /bin/bash'], ['NOPASSWD: ALL'], ['/usr/bin/env FOO=1 x'], ['/bin/x\\'], array_fill(0, 101, '/bin/true')] as $bad) {
            $this->assertNotNull(Access::checkCommands($bad), json_encode($bad));
        }
    }

    public function testCodesAreNormalised(): void
    {
        $code = Directory::enrolmentCode();
        $this->assertMatchesRegularExpression('/^[A-HJ-NP-Z2-9]{4}(-[A-HJ-NP-Z2-9]{4}){4}$/', $code);
        $this->assertSame(Directory::hashCode($code), Directory::hashCode(strtolower(str_replace('-', ' ', $code))));
        $codes = PortalAuth::recoveryCodes();
        $this->assertCount(PortalAuth::RECOVERY_CODES, array_unique($codes));
        $this->assertMatchesRegularExpression('/^[A-HJ-NP-Z2-9]{4}(-[A-HJ-NP-Z2-9]{4}){3}$/', $codes[0]);
    }

    public function testSystemPasswordsAreSha512CryptThatPamAccepts(): void
    {
        $h = Passwords::systemHash('correct horse battery staple');
        $this->assertMatchesRegularExpression('/^\$6\$rounds=' . Passwords::SYSTEM_ROUNDS . '\$[.\/0-9A-Za-z]{16}\$[.\/0-9A-Za-z]{86}$/', $h);
        $this->assertTrue(Passwords::systemVerify('correct horse battery staple', $h));
        $this->assertFalse(Passwords::systemVerify('correct horse battery stapler', $h));
        $this->assertFalse(Passwords::systemVerify('anything', null));
        $this->assertFalse(Passwords::systemVerify('anything', '$argon2id$v=19$m=65536,t=4,p=1$x$y'));
    }

    public function testOnlySecurityKeysAreAcceptedForSsh(): void
    {
        $blob = pack('N', 26) . 'sk-ssh-ed25519@openssh.com' . pack('N', 32) . random_bytes(32) . pack('N', 4) . 'ssh:';
        [$type, , $comment, $fp] = SshKeys::parse('sk-ssh-ed25519@openssh.com ' . base64_encode($blob) . ' bob@laptop');
        $this->assertSame('sk-ssh-ed25519@openssh.com', $type);
        $this->assertSame('bob@laptop', $comment);
        $this->assertStringStartsWith('SHA256:', $fp);
        $plain = pack('N', 11) . 'ssh-ed25519' . pack('N', 32) . random_bytes(32);
        foreach (['ssh-ed25519 ' . base64_encode($plain), 'sk-ssh-ed25519@openssh.com ' . base64_encode($plain), 'not a key', 'sk-ssh-ed25519@openssh.com !!!!'] as $bad) {
            try {
                SshKeys::parse($bad);
                $this->fail('accepted ' . $bad);
            } catch (HttpError $e) {
                $this->assertSame(400, $e->status);
            }
        }
    }
}
