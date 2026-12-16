<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Tests;

use LinTune\Core\HttpError;
use LinTune\Core\WebAuthn;
use LinTune\Core\WebAuthnError;
use LinTune\Domain\Identity;
use LinTune\Domain\SecurityKeys;
use LinTune\Domain\YubicoOtp;
use PHPUnit\Framework\TestCase;

/**
 * Security keys: WebAuthn checked against a software authenticator with its
 * own attestation authority, YubiKey one-time passwords, the advisories, and
 * what the identity compiler sends for sign-in and break-glass.
 */
final class SecurityKeysTest extends TestCase
{
    private const RP = 'lintune.test';
    private const ORIGIN = 'https://lintune.test:8443';

    private static array $ca;

    /** A test attestation root and a leaf certificate it signs, as an authenticator maker would have. */
    public static function setUpBeforeClass(): void
    {
        $cnf = tempnam(sys_get_temp_dir(), 'lt-cnf');
        file_put_contents($cnf, "[req]\ndistinguished_name=dn\n[dn]\n[root]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n"
            . "subjectKeyIdentifier=hash\n[leaf]\nbasicConstraints=critical,CA:FALSE\nauthorityKeyIdentifier=keyid\n");
        $gen = ['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1'];
        $ec = ['config' => $cnf];
        $rootKey = openssl_pkey_new($gen);
        $rootCsr = openssl_csr_new(['commonName' => 'LinTune Test Attestation Root', 'organizationName' => 'LinTune tests'], $rootKey, $ec + ['digest_alg' => 'sha256']);
        $root = openssl_csr_sign($rootCsr, null, $rootKey, 30, $ec + ['digest_alg' => 'sha256', 'x509_extensions' => 'root'], 1);
        $leafKey = openssl_pkey_new($gen);
        $leafCsr = openssl_csr_new(['commonName' => 'LinTune Test Key EE', 'organizationName' => 'LinTune tests', 'organizationalUnitName' => 'Authenticator Attestation', 'countryName' => 'GB'],
            $leafKey, $ec + ['digest_alg' => 'sha256']);
        $leaf = openssl_csr_sign($leafCsr, $root, $rootKey, 30, $ec + ['digest_alg' => 'sha256', 'x509_extensions' => 'leaf'], 2);
        openssl_x509_export($root, $rootPem);
        openssl_x509_export($leaf, $leafPem);
        $other = openssl_pkey_new($gen);
        $otherCsr = openssl_csr_new(['commonName' => 'Somebody else'], $other, ['digest_alg' => 'sha256']);
        openssl_x509_export(openssl_csr_sign($otherCsr, null, $other, 30, ['digest_alg' => 'sha256']), $otherPem);
        unlink($cnf);
        self::$ca = ['root' => $rootPem, 'leaf' => $leafPem, 'leafKey' => $leafKey, 'other' => $otherPem];
    }

    // --- a small CBOR writer, enough for an authenticator's replies ---

    private static function head(int $major, int $n): string
    {
        return match (true) {
            $n < 24 => chr(($major << 5) | $n),
            $n < 256 => chr(($major << 5) | 24) . chr($n),
            $n < 65536 => chr(($major << 5) | 25) . pack('n', $n),
            default => chr(($major << 5) | 26) . pack('N', $n),
        };
    }

    private static function cbor(mixed $v): string
    {
        if (is_int($v)) {
            return $v >= 0 ? self::head(0, $v) : self::head(1, -1 - $v);
        }
        if ($v instanceof Bytes) {
            return self::head(2, strlen($v->b)) . $v->b;
        }
        if (is_string($v)) {
            return self::head(3, strlen($v)) . $v;
        }
        if (is_array($v) && array_is_list($v)) {
            return self::head(4, count($v)) . implode('', array_map([self::class, 'cbor'], $v));
        }
        $o = self::head(5, count($v));
        foreach ($v as $k => $x) {
            $o .= self::cbor($k) . self::cbor($x);
        }
        return $o;
    }

    /** A software security key: a P-256 credential and a signature counter. */
    private function authenticator(): array
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        $d = openssl_pkey_get_details($key)['ec'];
        // OpenSSL drops a coordinate's leading zero bytes; an authenticator
        // always sends all 32, as COSE requires.
        return ['key' => $key, 'x' => str_pad($d['x'], 32, "\0", STR_PAD_LEFT), 'y' => str_pad($d['y'], 32, "\0", STR_PAD_LEFT), 'id' => random_bytes(32), 'count' => 0];
    }

    private static function derCert(string $pem): string
    {
        return base64_decode(preg_replace('/-----[^-]+-----|\s/', '', $pem));
    }

    private function register(array &$a, string $challenge, string $fmt = 'packed', string $origin = self::ORIGIN, string $rp = self::RP): array
    {
        $client = json_encode(['type' => 'webauthn.create', 'challenge' => $challenge, 'origin' => $origin, 'crossOrigin' => false]);
        $cose = self::cbor([1 => 2, 3 => -7, -1 => 1, -2 => new Bytes($a['x']), -3 => new Bytes($a['y'])]);
        $aaguid = str_repeat("\x11", 16);
        $authData = hash('sha256', $rp, true) . chr(0x41) . pack('N', ++$a['count']) . $aaguid . pack('n', strlen($a['id'])) . $a['id'] . $cose;
        $stmt = [];
        if ($fmt === 'packed') {
            openssl_sign($authData . hash('sha256', $client, true), $sig, self::$ca['leafKey'], OPENSSL_ALGO_SHA256);
            $stmt = ['alg' => -7, 'sig' => new Bytes($sig), 'x5c' => [new Bytes(self::derCert(self::$ca['leaf']))]];
        } elseif ($fmt === 'self') {
            openssl_sign($authData . hash('sha256', $client, true), $sig, $a['key'], OPENSSL_ALGO_SHA256);
            $stmt = ['alg' => -7, 'sig' => new Bytes($sig)];
            $fmt = 'packed';
        }
        return [$client, self::cbor(['fmt' => $fmt, 'attStmt' => $stmt, 'authData' => new Bytes($authData)])];
    }

    private function assertion(array &$a, string $challenge, ?int $count = null): array
    {
        $client = json_encode(['type' => 'webauthn.get', 'challenge' => $challenge, 'origin' => self::ORIGIN]);
        $a['count'] = $count ?? $a['count'] + 1;
        $authData = hash('sha256', self::RP, true) . chr(0x01) . pack('N', $a['count']);
        openssl_sign($authData . hash('sha256', $client, true), $sig, $a['key'], OPENSSL_ALGO_SHA256);
        return [$client, $authData, $sig];
    }

    public function testAttestedRegistrationAndSignIn(): void
    {
        $a = $this->authenticator();
        $ch = WebAuthn::challenge();
        [$client, $att] = $this->register($a, $ch);
        $cred = WebAuthn::verifyRegistration($client, $att, $ch, [self::ORIGIN], self::RP, [self::$ca['root']]);
        $this->assertTrue($cred['attested'], 'chains to the pinned root');
        $this->assertStringContainsString('LinTune Test Key EE', $cred['attestation_subject']);
        $this->assertSame(WebAuthn::b64u($a['id']), $cred['id']);
        $this->assertSame(-7, $cred['alg']);
        $this->assertSame('11111111-1111-1111-1111-111111111111', $cred['aaguid']);

        $stored = ['alg' => $cred['alg'], 'public_key' => $cred['public_key'], 'sign_count' => $cred['count']];
        $ch2 = WebAuthn::challenge();
        [$c2, $ad2, $sig2] = $this->assertion($a, $ch2);
        $this->assertSame(2, WebAuthn::verifyAssertion($c2, $ad2, $sig2, $ch2, [self::ORIGIN], self::RP, $stored));

        // A replayed or cloned key's counter does not move forward.
        $stored['sign_count'] = 2;
        $ch3 = WebAuthn::challenge();
        [$c3, $ad3, $sig3] = $this->assertion($a, $ch3, 2);
        $this->expectException(WebAuthnError::class);
        WebAuthn::verifyAssertion($c3, $ad3, $sig3, $ch3, [self::ORIGIN], self::RP, $stored);
    }

    public function testAttestationToAnotherRootIsNotProof(): void
    {
        $a = $this->authenticator();
        $ch = WebAuthn::challenge();
        [$client, $att] = $this->register($a, $ch);
        $this->assertFalse(WebAuthn::verifyRegistration($client, $att, $ch, [self::ORIGIN], self::RP, [self::$ca['other']])['attested']);
        $this->assertFalse(WebAuthn::verifyRegistration($client, $att, $ch, [self::ORIGIN], self::RP, [])['attested']);
        // Self attestation and none prove nothing about the maker.
        $ch = WebAuthn::challenge();
        [$client, $att] = $this->register($a, $ch, 'self');
        $this->assertFalse(WebAuthn::verifyRegistration($client, $att, $ch, [self::ORIGIN], self::RP, [self::$ca['root']])['attested']);
        $ch = WebAuthn::challenge();
        [$client, $att] = $this->register($a, $ch, 'none');
        $this->assertFalse(WebAuthn::verifyRegistration($client, $att, $ch, [self::ORIGIN], self::RP, [self::$ca['root']])['attested']);
    }

    /** @return iterable<string, array{0: callable}> */
    public static function refusals(): iterable
    {
        yield 'another challenge' => [fn($t, &$a, $ch) => [...$t->register($a, WebAuthn::challenge()), $ch]];
        yield 'another origin' => [fn($t, &$a, $ch) => [...$t->register($a, $ch, 'packed', 'https://evil.test'), $ch]];
        yield 'another site' => [fn($t, &$a, $ch) => [...$t->register($a, $ch, 'packed', self::ORIGIN, 'evil.test'), $ch]];
    }

    public function testRefusesReplayAndPhishing(): void
    {
        foreach (self::refusals() as $name => [$make]) {
            $a = $this->authenticator();
            $ch = WebAuthn::challenge();
            [$client, $att, $want] = $make($this, $a, $ch);
            try {
                WebAuthn::verifyRegistration($client, $att, $want, [self::ORIGIN], self::RP, [self::$ca['root']]);
                $this->fail("accepted: {$name}");
            } catch (WebAuthnError) {
                $this->addToAssertionCount(1);
            }
        }
        // A tampered signature.
        $a = $this->authenticator();
        $ch = WebAuthn::challenge();
        [$client, $att] = $this->register($a, $ch);
        $this->expectException(WebAuthnError::class);
        WebAuthn::verifyRegistration(str_replace('"crossOrigin":false', '"crossOrigin":true', $client), $att, $ch, [self::ORIGIN], self::RP, [self::$ca['root']]);
    }

    public function testYubicoOneTimePasswords(): void
    {
        $privateId = random_bytes(6);
        $aes = random_bytes(16);
        $otp = YubicoOtp::make("\xcc\xcc\x01\x02\x03\x04", $privateId, $aes, 7, 3);
        $this->assertSame(44, strlen($otp));
        $this->assertMatchesRegularExpression('/^[cbdefghijklnrtuv]{44}$/', $otp);
        $this->assertSame((7 << 8) | 3, YubicoOtp::check(substr($otp, 12), $privateId, $aes), 'use and session counters combine in order');
        $this->assertNull(YubicoOtp::check(substr($otp, 12), $privateId, random_bytes(16)), 'another key does not open it');
        $this->assertNull(YubicoOtp::check(substr($otp, 12), random_bytes(6), $aes), 'another private identity is refused');
        $flipped = substr($otp, 12, 31) . ($otp[43] === 'c' ? 'b' : 'c');
        $this->assertNull(YubicoOtp::check($flipped, $privateId, $aes), 'the checksum catches a changed character');
        $this->assertSame("\x00\xff", YubicoOtp::unmodhex(YubicoOtp::modhex("\x00\xff")));
    }

    public function testAdvisoriesFollowModelAndFirmware(): void
    {
        $ids = fn(string $m, string $f) => array_column(SecurityKeys::advisoriesFor($m, $f), 'id');
        $this->assertSame(['YSA-2024-03', 'YSA-2024-02'], $ids('YubiKey 5C NFC', '5.4.3'));
        $this->assertSame([], $ids('YubiKey 5C NFC', '5.7.0'));
        $this->assertSame(['YSA-2024-03'], $ids('YubiKey Bio - FIDO Edition', '5.6.4'), 'the Bio was fixed for one advisory at 5.6.4');
        $this->assertSame([], $ids('YubiKey Bio - FIDO Edition', '5.7.2'));
        $this->assertSame(['YSA-2024-03', 'YSA-2024-02'], $ids('Security Key NFC by Yubico', '5.4.3'));
        $this->assertSame([], $ids('Some other token', '1.0.0'), 'advisories name only the models they cover');
    }

    public function testPamU2fLinesAreParsedStrictly(): void
    {
        $kh = rtrim(strtr(base64_encode(random_bytes(64)), '+/', '-_'), '=');
        $pk = base64_encode(random_bytes(65));
        $creds = SecurityKeys::parseU2f("alice:{$kh},{$pk},es256,+presence\n");
        $this->assertSame(["{$kh},{$pk},es256,+presence"], $creds);
        $this->assertCount(2, SecurityKeys::parseU2f("alice:{$kh},{$pk},es256,+presence:{$kh},{$pk},eddsa,+presence"));
        foreach (["{$kh},{$pk},es256,+presence\nrm -rf /", "alice:{$kh},{$pk},md5,+presence", 'alice:', "alice:{$kh};{$pk},es256,+presence"] as $bad) {
            try {
                SecurityKeys::parseU2f($bad);
                $this->fail('accepted: ' . $bad);
            } catch (HttpError) {
                $this->addToAssertionCount(1);
            }
        }
    }

    private function tenant(array $extra = []): array
    {
        $hash = '$6$rounds=200000$abcdefghijklmnop$x';
        return $extra + [
            'users' => [
                'u1' => ['id' => 'u1', 'username' => 'alice', 'display_name' => 'Alice', 'uid' => 20001, 'kind' => 'person', 'status' => 'active', 'shell' => '/bin/bash', 'password_hash' => $hash, 'expires_on' => '2027-03-31'],
                'a1' => ['id' => 'a1', 'username' => 'alice-adm', 'display_name' => 'Alice (administrative)', 'uid' => 60001, 'kind' => 'admin', 'person_id' => 'u1', 'status' => 'active', 'shell' => '/bin/bash', 'password_hash' => $hash],
                'u2' => ['id' => 'u2', 'username' => 'bob', 'display_name' => 'Bob', 'uid' => 20002, 'kind' => 'person', 'status' => 'active', 'shell' => '/bin/bash', 'password_hash' => $hash],
            ],
            'groups' => [
                'gs' => ['id' => 'gs', 'name' => 'staff1', 'gid' => 20010, 'kind' => 'normal'],
                'gx' => ['id' => 'gx', 'name' => 'sysadmin', 'gid' => 64999, 'kind' => 'sysadmin'],
            ],
            'members' => ['gs' => ['u1', 'u2'], 'gx' => ['a1']],
            'grants' => [
                ['user_group_id' => 'gs', 'system_group_id' => 'ws', 'sudo_role_id' => null],
                ['user_group_id' => 'gx', 'system_group_id' => 'ws', 'sudo_role_id' => 'r1'],
            ],
            'roles' => ['r1' => ['id' => 'r1', 'name' => 'full', 'commands' => 'ALL']],
            'home_policy' => 'retain',
            'ssh_ca' => 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHVlCVz8x0ZQcHZnCq6ZQb8z3G3kH4b3wYlB2f2xqv2Z lintune',
            'leases' => ['ws' => 30, 'laptops' => 14],
            'u2f' => ['u1' => ['khA,pkA,es256,+presence']],
            'bypass' => ['sys1' => ['bob']],
            'revoked_keys' => ['ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGd0Ym9yZXZva2VkMDAwMDAwMDAwMDAwMDAwMDAwMDA='],
            'require_keys' => true,
            'escrow_key' => base64_encode(random_bytes(32)),
        ];
    }

    public function testWorkstationsGetSignInPolicyAndBreakglass(): void
    {
        $t = $this->tenant();
        [$res] = Identity::build($t, ['ws', 'laptops'], ['id' => 'sys1', 'class' => 'workstation', 'breakglass_rotation' => 3]);
        $r = [];
        foreach ($res as $x) {
            $r[$x['kind'] . '/' . $x['id']] = $x['spec'];
        }
        $this->assertSame(14, $r['account/alice']['lease_days'], 'the shortest lease of the system’s groups');
        $this->assertSame('2027-03-31', $r['account/alice']['expires']);
        $this->assertSame('2027-03-31', $r['account/alice-adm']['expires'], 'a person’s end date ends their administrative account too');
        $this->assertArrayNotHasKey('expires', $r['account/bob']);
        $this->assertSame(['alice' => ['khA,pkA,es256,+presence'], 'alice-adm' => ['khA,pkA,es256,+presence']], $r['login_policy/pam']['credentials'],
            'an administrative account signs in with its person’s keys');
        $this->assertSame(['bob'], $r['login_policy/pam']['bypass']);
        $this->assertTrue($r['login_policy/pam']['require']);
        $this->assertSame(['escrow_key' => $t['escrow_key'], 'rotation' => 3], $r['breakglass/breakglass']);
        $this->assertSame($t['revoked_keys'], $r['ssh_policy/sshd']['revoked_keys']);
        $kinds = array_column($res, 'kind');
        $this->assertSame(['login_policy', 'breakglass'], array_slice($kinds, -2));
    }

    public function testServersGetNoSignInPolicy(): void
    {
        [$res] = Identity::build($this->tenant(['leases' => []]), ['ws'], ['id' => 'sys2', 'class' => 'server', 'breakglass_rotation' => 1]);
        $kinds = array_column($res, 'kind');
        $this->assertNotContains('login_policy', $kinds, 'a key cannot be touched over SSH, so servers use certificates');
        $this->assertContains('breakglass', $kinds);
        foreach ($res as $x) {
            if ($x['kind'] === 'account') {
                $this->assertArrayNotHasKey('lease_days', $x['spec']);
            }
        }
        [$res] = Identity::build($this->tenant(['escrow_key' => null]), ['ws'], ['id' => 'sys2', 'class' => 'server', 'breakglass_rotation' => 1]);
        $this->assertNotContains('breakglass', array_column($res, 'kind'), 'no escrow key, no break-glass account');
    }
}

/** A CBOR byte string, as distinct from a text string. */
final class Bytes
{
    public function __construct(public string $b)
    {
    }
}
