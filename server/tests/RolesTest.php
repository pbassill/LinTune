<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Tests;

use LinTune\Domain\Applications;
use LinTune\Domain\Configuration;
use LinTune\Domain\Roles;
use LinTune\Domain\Standards;
use PHPUnit\Framework\TestCase;

final class RolesTest extends TestCase
{
    public function testTheRolesAreThoseOfTheSpecification(): void
    {
        $this->assertSame(['office', 'pentest', 'soc', 'key-station', 'cracking-server'], array_keys(Roles::all()));
        $this->assertSame(['office', 'pentest'], array_column(Roles::chain('pentest'), 'id'));
        $this->assertSame(['office', 'soc'], array_column(Roles::chain('soc'), 'id'));
        $this->assertSame(['repository', 'element'], Roles::source(['source' => 'repository:element']));
        $this->assertTrue(Roles::deployed(['source' => 'repository:element']));
        $this->assertTrue(Roles::deployed(['source' => 'universe']));
        $this->assertFalse(Roles::deployed(['source' => 'toolkit']));
        $this->expectException(\LinTune\Core\HttpError::class);
        Roles::role('no-such-role');
    }

    public function testEveryItemIsOneTheConsoleWouldAccept(): void
    {
        $repos = Roles::data()['repositories'];
        foreach (Roles::all() as $id => $r) {
            foreach ($r['login'] as $g) {
                $this->assertTrue($g === 'sysadmin' || \LinTune\Domain\Directory::checkGroupName($g) === null, "{$id}: the user group {$g} cannot be made");
            }
            foreach ($r['standards'] as $s) {
                $this->assertArrayHasKey($s, Standards::all(), "{$id}: {$s}");
            }
            foreach ($r['profile']['settings'] ?? [] as $sid => $v) {
                $def = Configuration::catalogue()[$sid] ?? null;
                $this->assertNotNull($def, "{$id}: {$sid}");
                $this->assertNull(Configuration::check($def, $v), "{$id}: {$sid}");
            }
            foreach ($r['items'] as $it) {
                if (!Roles::deployed($it)) {
                    $this->assertNotEmpty($it['note'], "{$id}: {$it['name']} says why it is listed only");
                    continue;
                }
                [$kind, $repo] = Roles::source($it);
                $this->assertMatchesRegularExpression($it['kind'] === 'snap' ? Applications::SNAP_NAME : Applications::DEB_NAME, $it['package']);
                $this->assertLessThanOrEqual(100, mb_strlen($it['name']));
                if ($repo !== null) {
                    $this->assertArrayHasKey($repo, $repos);
                }
            }
        }
    }
}
