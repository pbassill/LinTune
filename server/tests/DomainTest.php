<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Tests;

use LinTune\Core\Passwords;
use LinTune\Domain\Admins;
use LinTune\Domain\Builds;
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
}
