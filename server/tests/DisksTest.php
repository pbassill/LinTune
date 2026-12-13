<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Tests;

use LinTune\Domain\Disks;
use PHPUnit\Framework\TestCase;

final class DisksTest extends TestCase
{
    private function tenant(): array
    {
        $policy = fn(string $id, string $name, string $unlock, string $pcrs, int $offline) => ['id' => $id, 'name' => $name, 'unlock_method' => $unlock, 'pcrs' => $pcrs,
            'require_enc' => 'all', 'offline_days' => $offline];
        return [
            'policies' => ['laptops' => $policy('laptops', 'Laptops', 'tpm2', '7', 30), 'servers' => $policy('servers', 'Servers', 'keep', '', 0),
                           'lab' => $policy('lab', 'Lab', 'tpm2', '7+11', 0)],
            'assignments' => [
                ['policy_id' => 'servers', 'target_type' => 'tenant', 'target_id' => null, 'exclusion_ids' => ['g-kiosk']],
                ['policy_id' => 'laptops', 'target_type' => 'group', 'target_id' => 'g-laptops', 'exclusion_ids' => []],
                ['policy_id' => 'lab', 'target_type' => 'group', 'target_id' => 'g-lab', 'exclusion_ids' => []],
            ],
            'priority' => ['g-laptops' => 1, 'g-lab' => 5],
        ];
    }

    public function testResolutionAndTheResource(): void
    {
        $t = $this->tenant();
        $this->assertSame('servers', Disks::resolve($t, 's1', [])['id']);
        $this->assertSame('laptops', Disks::resolve($t, 's2', ['g-laptops'])['id'], 'a group outranks every system');
        $this->assertSame('lab', Disks::resolve($t, 's3', ['g-laptops', 'g-lab'])['id'], 'between groups, the higher priority');
        $this->assertNull(Disks::resolve($t, 's4', ['g-kiosk']), 'an exclusion keeps the policy off');

        $key = base64_encode(str_repeat("\x01", 32));
        $res = Disks::build($t, ['id' => 's2', 'disk_rotation' => 3], ['g-laptops'], $key);
        $this->assertSame([['kind' => 'disk_encryption', 'id' => 'disks', 'spec' => ['policy' => 'Laptops', 'unlock' => 'tpm2', 'require' => 'all',
            'escrow_key' => $key, 'rotation' => 3, 'pcrs' => [7], 'offline_days' => 30]]], $res);
        $lab = Disks::build($t, ['id' => 's3', 'disk_rotation' => 1], ['g-lab'], $key);
        $this->assertSame([7, 11], $lab[0]['spec']['pcrs']);
        $keep = Disks::build($t, ['id' => 's1'], [], $key)[0]['spec'];
        $this->assertArrayNotHasKey('pcrs', $keep);
        $this->assertArrayNotHasKey('offline_days', $keep);
        $this->assertSame([], Disks::build($t, ['id' => 's1'], [], null), 'without an escrow key, nothing is sent');
    }

    public function testAgentVersions(): void
    {
        $this->assertTrue(Disks::agentSupports('0.11.0'));
        $this->assertTrue(Disks::agentSupports('0.12.3'));
        $this->assertFalse(Disks::agentSupports('0.10.0'));
        $this->assertFalse(Disks::agentSupports(''));
    }
}
