<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Tests;

use LinTune\Core\Audit;
use LinTune\Core\Config;
use LinTune\Core\Passwords;
use LinTune\Core\SecretBox;
use LinTune\Core\Totp;
use LinTune\Core\Util;
use LinTune\Domain\Estate;
use PHPUnit\Framework\TestCase;

final class CoreTest extends TestCase
{
    protected function setUp(): void
    {
        Config::set(['secret_box_key' => base64_encode(str_repeat("\x01", 32))]);
    }

    /** RFC 6238 appendix B, SHA-1, truncated to six digits. */
    public function testTotpMatchesRfc6238(): void
    {
        $secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'; // "12345678901234567890"
        foreach ([59 => '287082', 1111111109 => '081804', 1234567890 => '005924', 2000000000 => '279037'] as $t => $code) {
            $this->assertSame($code, Totp::at($secret, intdiv($t, 30)));
        }
    }

    public function testTotpRefusesReuseAndDrift(): void
    {
        $secret = Totp::newSecret();
        $now = 1_800_000_000;
        $counter = intdiv($now, 30);
        $code = Totp::at($secret, $counter);
        $this->assertSame($counter, Totp::verify($secret, $code, null, $now));
        $this->assertNull(Totp::verify($secret, $code, $counter, $now), 'a code must not be accepted twice');
        $this->assertNull(Totp::verify($secret, Totp::at($secret, $counter + 3), null, $now), 'codes beyond one step are refused');
        $this->assertNull(Totp::verify($secret, 'abcdef', null, $now));
    }

    public function testSecretBoxRoundTripAndTamper(): void
    {
        $sealed = SecretBox::seal('JBSWY3DPEHPK3PXP');
        $this->assertSame('JBSWY3DPEHPK3PXP', SecretBox::open($sealed));
        $sealed[30] = chr(ord($sealed[30]) ^ 1);
        $this->expectException(\RuntimeException::class);
        SecretBox::open($sealed);
    }

    public function testPasswordRule(): void
    {
        $this->assertNotNull(Passwords::problem('short'));
        $this->assertNotNull(Passwords::problem('aaaaaaaaaaaaaaaa'));
        $this->assertNotNull(Passwords::problem('peter-is-great-2026', 'peter'));
        $this->assertNotNull(Passwords::problem('123123qweqwe'), 'common passwords are refused');
        $this->assertNull(Passwords::problem('Gantry-Willow-Copper-41', 'peter'));
    }

    public function testAuditCanonicalFormIgnoresKeyOrder(): void
    {
        $base = ['seq' => 3, 'tenant_id' => null, 'at' => '2026-12-11 10:00:00.000000', 'actor_type' => 'admin', 'actor_id' => 'x',
                 'actor_name' => 'peter', 'action' => 'a.b', 'target_type' => 't', 'target_id' => 'y', 'ip' => '', 'prev_hash' => Audit::GENESIS];
        $written = Audit::canonical($base + ['detail' => ['slug' => 'acme', 'name' => 'Acme', 'nested' => ['z' => 1, 'a' => [2, 1]]]]);
        // As MySQL returns it: keys reordered.
        $read = Audit::canonical($base + ['detail' => '{"name": "Acme", "slug": "acme", "nested": {"a": [2, 1], "z": 1}}']);
        $this->assertSame($written, $read);
        $this->assertSame(Audit::canonical($base + ['detail' => []]), Audit::canonical($base + ['detail' => '{}']));
        $this->assertNotSame($written, Audit::canonical($base + ['detail' => ['slug' => 'acme', 'name' => 'Acme', 'nested' => ['z' => 1, 'a' => [1, 2]]]]));
    }

    public function testUuidIsVersion7(): void
    {
        $u = Util::uuid();
        $this->assertTrue(Util::isUuid($u));
        $this->assertSame('7', $u[14]);
        $this->assertContains($u[19], ['8', '9', 'a', 'b']);
    }

    public function testPresence(): void
    {
        $ago = fn(int $s) => Util::sql(Util::now()->modify("-{$s} seconds"));
        $this->assertSame('online', Estate::presence(['status' => 'active', 'class' => 'server', 'last_seen_at' => $ago(60)]));
        $this->assertSame('silent', Estate::presence(['status' => 'active', 'class' => 'server', 'last_seen_at' => $ago(600)]));
        $this->assertSame('offline', Estate::presence(['status' => 'active', 'class' => 'workstation', 'last_seen_at' => $ago(3600)]));
        $this->assertSame('silent', Estate::presence(['status' => 'active', 'class' => 'workstation', 'last_seen_at' => $ago(8 * 86400)]));
        $this->assertSame('never', Estate::presence(['status' => 'pending', 'class' => 'server', 'last_seen_at' => null]));
    }
}
