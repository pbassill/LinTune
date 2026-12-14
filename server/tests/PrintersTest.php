<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Tests;

use LinTune\Domain\Printers;
use PHPUnit\Framework\TestCase;

final class PrintersTest extends TestCase
{
    public function testAQueueIsCheckedAsTheAgentWillCheckIt(): void
    {
        [$q, $e] = Printers::check(['name' => 'Finance-M404', 'description' => 'Finance, second floor', 'uri' => 'ipps://printer-2.acme.example/ipp/print']);
        $this->assertNull($e);
        $this->assertSame('everywhere', $q['driver']);
        $this->assertNull(Printers::check(['name' => 'Plotter', 'uri' => 'socket://10.0.4.20:9100', 'driver' => 'drv:///hpcups.drv/hp-designjet_t230.ppd'])[1]);
        foreach ([
            ['name' => 'a b', 'uri' => 'ipp://p/ipp/print'],
            ['name' => 'a', 'uri' => 'http://p/ipp/print'],
            ['name' => 'a', 'uri' => 'socket://p:9100'],
            ['name' => 'a', 'uri' => 'ipp://p/../x'],
            ['name' => 'a', 'uri' => 'ipp://p/', 'driver' => '../../etc/shadow'],
            ['name' => 'a', 'uri' => 'ipp://p/', 'description' => "two\nlines"],
        ] as $bad) {
            $this->assertNotNull(Printers::check($bad)[1], json_encode($bad));
        }
    }

    public function testTheNearestDefaultWins(): void
    {
        $row = fn(string $name, string $type, ?string $target, int $default) => ['name' => $name, 'description' => '', 'location' => '',
            'uri' => 'ipp://' . strtolower($name) . '/ipp/print', 'driver' => 'everywhere', 'target_type' => $type, 'target_id' => $target, 'is_default' => $default];
        $rows = [
            $row('Reception', 'tenant', null, 1),
            $row('Finance', 'group', 'g-finance', 1),
            $row('Plotter', 'group', 'g-design', 0),
            $row('Boardroom', 'system', 's-ceo', 1),
        ];
        [$q, $d] = Printers::resolve($rows, 's-1', ['g-finance']);
        $this->assertSame(['Finance', 'Reception'], array_column($q, 'name'));
        $this->assertSame('Finance', $d);
        [$q, $d] = Printers::resolve($rows, 's-ceo', ['g-finance', 'g-design']);
        $this->assertSame(['Boardroom', 'Finance', 'Plotter', 'Reception'], array_column($q, 'name'));
        $this->assertSame('Boardroom', $d);
        [$q, $d] = Printers::resolve($rows, 's-2', []);
        $this->assertSame('Reception', $d);
        $this->assertSame([], Printers::build([], 's-1', []));
        $this->assertSame(['kind' => 'printers', 'id' => 'cups', 'spec' => ['queues' => []]], Printers::build([$row('Plotter', 'group', 'g-design', 0)], 's-1', [])[0]);
    }
}
