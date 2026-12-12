<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Tests;

use LinTune\Domain\Patching;
use PHPUnit\Framework\TestCase;

final class PatchingTest extends TestCase
{
    private function tenant(array $override = []): array
    {
        $pol = fn(string $id, string $stage) => ['id' => $id, 'name' => $id, 'stage' => $stage, 'window_days' => '1,2,3,4,5', 'window_start' => '02:00', 'window_hours' => 4,
            'other_updates' => 'weekly', 'other_weekday' => 6, 'restart_services' => 1, 'reboot_days_workstation' => 3, 'reboot_days_server' => 7];
        return $override + [
            'policies' => ['p-pilot' => $pol('p-pilot', 'pilot'), 'p-broad' => $pol('p-broad', 'broad'), 'p-lab' => $pol('p-lab', 'broad')],
            'assignments' => [
                ['policy_id' => 'p-broad', 'target_type' => 'tenant', 'target_id' => null, 'exclusion_ids' => []],
                ['policy_id' => 'p-pilot', 'target_type' => 'group', 'target_id' => 'g-pilot', 'exclusion_ids' => []],
                ['policy_id' => 'p-lab', 'target_type' => 'group', 'target_id' => 'g-lab', 'exclusion_ids' => ['g-pilot']],
            ],
            'latest' => '20261212T000000Z', 'promoted' => '20261211T000000Z',
            'expedite' => [['id' => '0190f1a2-3b4c-7d5e-8f60-718293a4b5c6', 'packages' => 'openssl libssl3t64', 'snapshot' => '20261212T093000Z',
                            'target_type' => 'group', 'target_id' => 'g-lab']],
            'priority' => ['g-pilot' => 0, 'g-lab' => 0],
        ];
    }

    public function testPrecedenceAndRings(): void
    {
        $t = $this->tenant();
        $this->assertSame('p-broad', Patching::resolve($t, 's1', [])['policy']['id']);
        $this->assertSame('p-pilot', Patching::resolve($t, 's2', ['g-pilot'])['policy']['id']);
        $this->assertSame('p-pilot', Patching::resolve($t, 's3', ['g-pilot', 'g-lab'])['policy']['id'], 'the lab policy excludes pilot systems');
        $both = $this->tenant(['assignments' => [['policy_id' => 'p-lab', 'target_type' => 'group', 'target_id' => 'g-lab', 'exclusion_ids' => []],
                                                  ['policy_id' => 'p-pilot', 'target_type' => 'group', 'target_id' => 'g-pilot', 'exclusion_ids' => []]]]);
        $this->assertSame('p-pilot', Patching::resolve($both, 's4', ['g-lab', 'g-pilot'])['policy']['id'], 'between equal groups the pilot policy wins');
        $this->assertNull(Patching::resolve($this->tenant(['assignments' => []]), 's1', []));
    }

    public function testManifestResource(): void
    {
        $t = $this->tenant();
        $pilot = Patching::build($t, ['id' => 's2', 'class' => 'workstation'], ['g-pilot'])[0]['spec'];
        $this->assertSame('20261212T000000Z', $pilot['snapshot'], 'pilots install the newest snapshot');
        $this->assertSame(['days' => [1, 2, 3, 4, 5], 'start' => '02:00', 'hours' => 4], $pilot['window']);
        $this->assertSame(3, $pilot['reboot_days']);
        $this->assertSame('workstation', $pilot['class']);
        $this->assertArrayNotHasKey('expedite', $pilot);
        $lab = Patching::build($t, ['id' => 's5', 'class' => 'server'], ['g-lab'])[0]['spec'];
        $this->assertSame('20261211T000000Z', $lab['snapshot'], 'broad systems install the promoted snapshot');
        $this->assertSame(7, $lab['reboot_days']);
        $this->assertSame([['id' => '0190f1a2-3b4c-7d5e-8f60-718293a4b5c6', 'packages' => ['openssl', 'libssl3t64'], 'snapshot' => '20261212T093000Z']], $lab['expedite']);
        $this->assertSame([], Patching::build($this->tenant(['promoted' => null]), ['id' => 's1', 'class' => 'server'], []), 'nothing promoted yet: broad systems wait');
    }

    public function testSnapshotIdsAndAgents(): void
    {
        $this->assertSame('20261212T000000Z', Patching::snapshotId(new \DateTimeImmutable('2026-12-12 00:00:00', new \DateTimeZone('UTC'))));
        $this->assertTrue(Patching::agentSupports('0.7.0'));
        $this->assertFalse(Patching::agentSupports('0.6.0'), 'a 0.6 agent would refuse the whole manifest');
    }
}
