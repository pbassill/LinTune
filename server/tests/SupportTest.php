<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Tests;

use LinTune\Core\Config;
use LinTune\Core\SecretBox;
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

    public function testDesktopNeedsALaterAgent(): void
    {
        $this->assertTrue(Support::agentSupports('0.18.0'));
        $this->assertFalse(Support::agentSupports('0.18.0', 'desktop'));
        $this->assertTrue(Support::agentSupports('0.19.0', 'desktop'));
        $this->assertNotContains(240, Support::DESKTOP_MINUTES);
    }

    public function testCredentialsAreSealedForTheConsoleAlone(): void
    {
        Config::set(['secret_box_key' => base64_encode(str_repeat("\x02", 32))]);
        $pair = SecretBox::supportKeypair();
        $this->assertSame($pair, SecretBox::supportKeypair(), 'the key pair is the same each time');
        $sealed = sodium_crypto_box_seal('Zq3VtY8mN2pK7rLs9wXc', sodium_crypto_box_publickey($pair));
        $this->assertSame('Zq3VtY8mN2pK7rLs9wXc', sodium_crypto_box_seal_open($sealed, $pair));
        Config::set(['secret_box_key' => base64_encode(str_repeat("\x03", 32))]);
        $this->assertFalse(sodium_crypto_box_seal_open($sealed, SecretBox::supportKeypair()), 'another server key cannot open it');
    }
}
