<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Tests;

use LinTune\Core\HttpError;
use LinTune\Domain\Applications;
use PHPUnit\Framework\TestCase;

final class ApplicationsTest extends TestCase
{
    private static function keyring(int $seed = 1): string
    {
        $body = "\x04\x65\x00\x00\x00\x16";
        for ($i = 0; $i < 40; $i++) {
            $body .= chr(($seed + $i) & 0xff);
        }
        return "\xC6" . chr(strlen($body)) . $body;
    }

    private function tenant(array $override = []): array
    {
        $app = fn(string $id, string $pkg, array $x = []) => $x + ['id' => $id, 'name' => $pkg, 'kind' => 'deb', 'package' => $pkg, 'repository_id' => null,
                                                                   'version' => '', 'hold' => 0, 'channel' => '', 'classic' => 0];
        $as = fn(string $app, string $type, ?string $target, string $intent, array $x = []) => $x + ['application_id' => $app, 'target_type' => $type,
                                                                                                   'target_id' => $target, 'intent' => $intent, 'mode' => 'enforce', 'exclusion_ids' => []];
        return $override + [
            'apps' => [
                'a1' => $app('a1', 'htop', ['repository_id' => 'r1', 'version' => '3.3*', 'hold' => 1]),
                'a2' => $app('a2', 'telnet'),
                'a3' => $app('a3', 'gimp'),
                'a4' => $app('a4', 'code', ['kind' => 'snap', 'channel' => 'latest/stable', 'classic' => 1]),
                'a5' => $app('a5', 'nmap'),
            ],
            'repos' => ['r1' => ['id' => 'r1', 'name' => 'tools', 'uri' => 'https://repo.example.org/apt', 'suites' => 'stable', 'components' => 'main',
                                 'architectures' => '', 'keyring' => self::keyring(), 'priority' => 600]],
            'assignments' => [
                'a1' => [$as('a1', 'tenant', null, 'required')],
                // telnet: prohibited everywhere, but required by a higher-priority group, and by a lower one.
                'a2' => [$as('a2', 'tenant', null, 'prohibited'), $as('a2', 'group', 'g-low', 'available'), $as('a2', 'group', 'g-high', 'required')],
                // gimp: available to workstations except those in the lab.
                'a3' => [$as('a3', 'group', 'g-ws', 'available', ['exclusion_ids' => ['g-lab']])],
                'a4' => [$as('a4', 'system', 's1', 'required', ['mode' => 'audit']), $as('a4', 'tenant', null, 'prohibited')],
                // nmap: two groups of equal priority disagree; the more restrictive wins.
                'a5' => [$as('a5', 'group', 'g-ws', 'required'), $as('a5', 'group', 'g-low', 'prohibited')],
            ],
            'self' => ['s1' => ['a3' => ['installed']], 's2' => ['a3' => ['removed']]],
            'priority' => ['g-low' => 0, 'g-high' => 10, 'g-ws' => 0, 'g-lab' => 0],
            'policy' => ['mode' => 'strict', 'allowed' => ['libpam-u2f']],
        ];
    }

    public function testPrecedence(): void
    {
        $r = Applications::resolve($this->tenant(), 's1', ['g-low', 'g-high', 'g-ws']);
        $this->assertSame('required', $r['a2']['winner']['intent'], 'the higher-priority group wins');
        $this->assertSame('g-high', $r['a2']['winner']['target_id']);
        $this->assertCount(2, $r['a2']['overridden']);
        $this->assertSame('required', $r['a4']['winner']['intent'], 'an assignment to the system outranks one to every system');
        $this->assertSame('prohibited', $r['a5']['winner']['intent'], 'between equals, the more restrictive intent wins');
        $lab = Applications::resolve($this->tenant(), 's3', ['g-ws', 'g-lab']);
        $this->assertArrayNotHasKey('a3', $lab, 'an exclusion beats an inclusion');
        $this->assertSame('prohibited', Applications::resolve($this->tenant(), 's9', [])['a2']['winner']['intent']);
    }

    public function testResourcesForASystem(): void
    {
        $res = Applications::build($this->tenant(), 's1', ['g-low', 'g-high', 'g-ws']);
        $by = [];
        foreach ($res as $x) {
            $by[$x['kind'] . '/' . $x['id']] = $x['spec'];
        }
        $this->assertSame(['mode' => 'strict', 'allowed' => ['libpam-u2f']], $by['component_policy/apt']);
        $this->assertSame('https://repo.example.org/apt', $by['apt_repository/tools']['uri']);
        $this->assertSame(['main'], $by['apt_repository/tools']['components']);
        $this->assertSame(base64_encode(self::keyring()), $by['apt_repository/tools']['key']);
        $this->assertSame(['state' => 'present', 'version' => '3.3*', 'hold' => true], $by['package/htop']);
        $this->assertSame(['state' => 'present'], $by['package/telnet']);
        $this->assertSame(['state' => 'present'], $by['package/gimp'], 'chosen in the portal');
        $this->assertSame(['state' => 'present', 'channel' => 'latest/stable', 'classic' => true, 'audit' => true], $by['snap/code']);
        $this->assertSame(['state' => 'absent'], $by['package/nmap']);
        $this->assertSame('component_policy', $res[0]['kind'], 'the policy comes before what it governs');

        $s2 = Applications::build($this->tenant(), 's2', ['g-ws']);
        $kinds = array_column($s2, 'spec', 'id');
        $this->assertSame(['state' => 'absent'], $kinds['gimp'], 'taken away again in the portal');
        $this->assertSame(['state' => 'absent'], $kinds['code'], 'prohibited everywhere else');
        $s3 = Applications::build($this->tenant(['self' => []]), 's3', ['g-ws']);
        $this->assertNotContains('gimp', array_column($s3, 'id'), 'offered but not chosen: nothing is sent');
    }

    public function testRepositoryOnlyWhereNeeded(): void
    {
        $t = $this->tenant();
        $t['assignments']['a1'] = [['application_id' => 'a1', 'target_type' => 'tenant', 'target_id' => null, 'intent' => 'prohibited', 'mode' => 'enforce', 'exclusion_ids' => []]];
        $res = Applications::build($t, 's1', []);
        $this->assertNotContains('apt_repository', array_column($res, 'kind'), 'a repository is given only to systems that install from it');
        $this->assertContains(['kind' => 'package', 'id' => 'htop', 'spec' => ['state' => 'absent']], $res);
    }

    public function testFingerprintsMatchTheAgent(): void
    {
        $k = self::keyring(1);
        $body = substr($k, 2);
        $this->assertSame([strtoupper(sha1("\x99\x00" . chr(strlen($body)) . $body))], Applications::fingerprints($k));
        $armoured = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" . chunk_split(base64_encode($k), 64, "\n") . "=abcd\n-----END PGP PUBLIC KEY BLOCK-----\n";
        $this->assertSame($k, Applications::dearmor($armoured));
        foreach (['secret key' => "\xC5\x06\x04\x00\x00\x00\x00\x16", 'version 3' => "\xC6\x06\x03\x00\x00\x00\x00\x01", 'trailing' => $k . 'x', 'empty' => ''] as $name => $bad) {
            try {
                Applications::fingerprints($bad);
                $this->fail('accepted: ' . $name);
            } catch (HttpError) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testAgentVersions(): void
    {
        $this->assertTrue(Applications::agentSupports('0.6.0'));
        $this->assertTrue(Applications::agentSupports('0.10.2'));
        $this->assertFalse(Applications::agentSupports('0.5.0'));
        $this->assertFalse(Applications::agentSupports('0.1.0-dev'));
        $this->assertFalse(Applications::agentSupports(null));
    }
}
