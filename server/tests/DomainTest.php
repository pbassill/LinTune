<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Tests;

use LinTune\Core\Passwords;
use LinTune\Domain\Admins;
use LinTune\Domain\Builds;
use LinTune\Domain\Discovery;
use LinTune\Domain\Notifier;
use PHPUnit\Framework\TestCase;

final class DomainTest extends TestCase
{
    public function testTemporaryPasswordsMeetThePasswordRule(): void
    {
        $seen = [];
        for ($i = 0; $i < 50; $i++) {
            $p = Admins::temporaryPassword();
            $this->assertMatchesRegularExpression('/^[a-z2-9]{5}(-[a-z2-9]{5}){3}$/', $p);
            $this->assertNull(Passwords::problem($p, 'someone'));
            $seen[$p] = true;
        }
        $this->assertCount(50, $seen);
    }

    public function testYamlRoundTripsThroughAYamlParser(): void
    {
        if (!function_exists('yaml_parse')) {
            // Without the YAML extension, check the emitter's shape directly.
            $y = Builds::yaml(['a' => ['b' => "x: y\n# not a comment", 'c' => [1, true, 'z']], 'd' => []]);
            $this->assertSame("a:\n  b: \"x: y\\n# not a comment\"\n  c:\n    - 1\n    - true\n    - \"z\"\nd: []\n", $y);
            return;
        }
        $data = ['autoinstall' => ['version' => 1, 'late-commands' => ["echo 'a' | base64 -d", 'b'], 'ssh' => ['allow-pw' => false]]];
        $this->assertSame($data, yaml_parse(Builds::yaml($data)));
    }

    public function testInstallerPasswordHashIsSha512Crypt(): void
    {
        $h = Builds::cryptPassword('Gantry-Willow-Copper-41');
        $this->assertStringStartsWith('$6$rounds=656000$', $h);
        $this->assertTrue(hash_equals($h, crypt('Gantry-Willow-Copper-41', $h)));
    }

    public function testNotificationsMergeAThousandEventsIntoOneMessage(): void
    {
        \LinTune\Core\Config::set(['console_url' => 'https://lintune.example.org:8443']);
        $events = [];
        for ($i = 0; $i < 1000; $i++) {
            $events[] = ['type' => 'system.silent', 'severity' => 'warning', 'summary' => "host-{$i} has not checked in"];
        }
        $events[] = ['type' => 'keycert.expiring', 'severity' => 'critical', 'summary' => 'The signing key certificate expires in 5 days'];
        [$subject, $body] = Notifier::compose($events);
        $this->assertSame('LinTune: 1001 alerts (critical)', $subject);
        $this->assertStringContainsString('A system has stopped checking in (1000):', $body);
        $this->assertStringContainsString('… and 980 more', $body);
        $this->assertStringContainsString('/alerts', $body);
        $this->assertLessThan(5000, strlen($body));
    }

    public function testDiscoveryReport(): void
    {
        $r = Discovery::report([
            'local_accounts' => [
                ['name' => 'root', 'uid' => 0, 'shell' => '/bin/bash'],
                ['name' => 'daemon', 'uid' => 1, 'shell' => '/usr/sbin/nologin'],
                ['name' => 'alice', 'uid' => 1000, 'shell' => '/bin/bash'],
                ['name' => 'svc', 'uid' => 20001, 'shell' => '/bin/bash'],
                ['name' => 'old-admin', 'uid' => 60010, 'shell' => '/bin/bash'],
            ],
            'apt_sources' => [
                ['uri' => 'http://archive.ubuntu.com/ubuntu', 'suites' => 'noble', 'signed_by' => true],
                ['uri' => 'https://download.docker.com/linux/ubuntu', 'suites' => 'noble', 'signed_by' => false],
            ],
            'privileged' => [
                'sudo' => [['file' => '/etc/sudoers', 'rule' => 'root ALL=(ALL:ALL) ALL'], ['file' => '/etc/sudoers.d/x', 'rule' => 'bob ALL=(ALL) NOPASSWD: ALL'],
                           ['file' => '/etc/sudoers.d/y', 'rule' => 'carol ALL=(ALL:ALL) ALL']],
                'passwords' => [['account' => 'alice', 'status' => 'set']],
                'sshd' => ['permitrootlogin' => 'yes', 'passwordauthentication' => 'no'],
            ],
        ]);
        $kinds = array_column($r['accounts'], 'kind', 'name');
        $this->assertSame(['root' => 'root', 'alice' => 'person', 'svc' => 'conflict-users', 'old-admin' => 'conflict-admin'], $kinds);
        $this->assertSame(['ubuntu', 'third-party'], array_column($r['repos'], 'kind'));
        $flags = array_column($r['sudo'], 'flag');
        $this->assertSame('', $flags[0]);
        $this->assertStringContainsString('without a password', $flags[1]);
        $this->assertStringContainsString('full root', $flags[2]);
        $differs = array_column($r['sshd'], 'differs', 'setting');
        $this->assertTrue($differs['permitrootlogin']);
        $this->assertFalse($differs['passwordauthentication']);
        $this->assertTrue($r['have_privileged']);
    }
}
