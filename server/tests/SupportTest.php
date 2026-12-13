<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Tests;

use LinTune\Domain\Support;
use PHPUnit\Framework\TestCase;

final class SupportTest extends TestCase
{
    public function testAgentsAndDurations(): void
    {
        $this->assertFalse(Support::agentSupports('0.12.0'));
        $this->assertTrue(Support::agentSupports('0.13.0'));
        $this->assertFalse(Support::agentSupports(null));
        $this->assertSame('', Support::duration(['connected_at' => null, 'ended_at' => null, 'state' => 'granted', 'not_after' => null]));
        $this->assertSame('42 min', Support::duration(['connected_at' => '2026-12-13 10:00:00', 'ended_at' => '2026-12-13 10:42:30', 'state' => 'ended', 'not_after' => null]));
        $this->assertSame('30 s', Support::duration(['connected_at' => '2026-12-13 10:00:00', 'ended_at' => '2026-12-13 10:00:30', 'state' => 'ended', 'not_after' => null]));
    }
}
