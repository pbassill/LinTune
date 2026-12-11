<?php
// SPDX-License-Identifier: Apache-2.0

declare(strict_types=1);

namespace LinTune\Core;

/**
 * A second, independent implementation of the LinTune signed-message
 * verification rules (the reference is core/protocol in Go). The server uses
 * it where it must check signatures for itself, such as in the restore drill,
 * and the unit tests run it against the published conformance vectors, so
 * that the two implementations are held to the same answers.
 */
final class Protocol
{
    public const TYPE_KEYCERT = 'lintune.keycert.v1';
    public const TYPE_TRUST = 'lintune.trust.v1';
    public const TYPE_MANIFEST = 'lintune.manifest.v1';
    private const MAX_LIFETIME = 30 * 86400;

    /** @param array $roots list of {role, public_key, fingerprint} */
    public function __construct(private array $roots)
    {
    }

    public static function keyId(string $pub): string
    {
        return substr(hash('sha256', $pub), 0, 32);
    }

    /** Verifies an envelope under one key and returns the payload bytes. */
    public static function verifyEnvelope(mixed $env, string $type, string $pub): string
    {
        if (!is_array($env) || ($env['type'] ?? null) !== $type) {
            throw new \DomainException('envelope type is not ' . $type);
        }
        if (strlen($pub) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
            throw new \DomainException('invalid public key');
        }
        if (($env['key_id'] ?? null) !== self::keyId($pub)) {
            throw new \DomainException('envelope signed by another key');
        }
        $payload = base64_decode((string) ($env['payload'] ?? ''), true);
        $sig = base64_decode((string) ($env['signature'] ?? ''), true);
        if ($payload === false || $sig === false || strlen($sig) !== SODIUM_CRYPTO_SIGN_BYTES) {
            throw new \DomainException('malformed envelope');
        }
        if (!sodium_crypto_sign_verify_detached($sig, "LinTune signed message v1\0" . $type . "\0" . $payload, $pub)) {
            throw new \DomainException('signature does not verify');
        }
        return $payload;
    }

    private function rootKeys(): array
    {
        $keys = [];
        foreach ($this->roots as $r) {
            $pub = base64_decode((string) ($r['public_key'] ?? ''), true);
            if ($pub === false || strlen($pub) !== 32 || hash('sha256', $pub) !== ($r['fingerprint'] ?? '')) {
                throw new \DomainException('root fingerprint does not match its key');
            }
            $keys[] = $pub;
        }
        if ($keys === []) {
            throw new \DomainException('no roots');
        }
        return $keys;
    }

    private function verifyByRoot(mixed $env, string $type): array
    {
        foreach ($this->rootKeys() as $k) {
            if (is_array($env) && ($env['key_id'] ?? null) === self::keyId($k)) {
                return self::decode(self::verifyEnvelope($env, $type, $k));
            }
        }
        throw new \DomainException('envelope not signed by a pinned root');
    }

    private static function decode(string $payload): array
    {
        $v = json_decode($payload, true, 32);
        if (!is_array($v)) {
            throw new \DomainException('payload is not a JSON object');
        }
        return $v;
    }

    /** RFC 3339 time as [seconds, nanoseconds], for exact comparison. */
    public static function time(mixed $s): array
    {
        if (!is_string($s) || !preg_match('/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/', $s, $m)) {
            throw new \DomainException('invalid time');
        }
        $t = new \DateTimeImmutable($m[1] . ($m[3] === 'Z' ? '+00:00' : $m[3]));
        $secs = $t->getTimestamp();
        if ($secs <= -62135596800) { // Go's zero time, 0001-01-01T00:00:00Z
            throw new \DomainException('missing time');
        }
        return [$secs, (int) str_pad($m[2] ?? '', 9, '0')];
    }

    private static function before(array $a, array $b): bool
    {
        return $a[0] < $b[0] || ($a[0] === $b[0] && $a[1] < $b[1]);
    }

    /** Returns [key certificate, certified public key]. */
    public function verifyKeyCert(mixed $env, string $purpose, string $tenant, array $now): array
    {
        $kc = $this->verifyByRoot($env, self::TYPE_KEYCERT);
        if (($kc['type'] ?? null) !== self::TYPE_KEYCERT || ($kc['purpose'] ?? null) !== $purpose || ($kc['tenant'] ?? null) !== $tenant) {
            throw new \DomainException('key certificate has the wrong type, purpose or tenant');
        }
        if (self::before($now, self::time($kc['not_before'] ?? null)) || !self::before($now, self::time($kc['not_after'] ?? null))) {
            throw new \DomainException('key certificate is not valid at this time');
        }
        $pub = base64_decode((string) ($kc['public_key'] ?? ''), true);
        if ($pub === false || strlen($pub) !== 32 || self::keyId($pub) !== ($kc['key_id'] ?? '')) {
            throw new \DomainException('key certificate key id does not match its key');
        }
        return [$kc, $pub];
    }

    public function verifyTrustStatement(mixed $env, array $now): array
    {
        $ts = $this->verifyByRoot($env, self::TYPE_TRUST);
        if (($ts['type'] ?? null) !== self::TYPE_TRUST) {
            throw new \DomainException('trust statement has the wrong type');
        }
        if (self::before($now, self::time($ts['not_before'] ?? null)) || !self::before($now, self::time($ts['not_after'] ?? null))) {
            throw new \DomainException('trust statement is not valid at this time');
        }
        if (!is_array($ts['ca_sha256'] ?? null) || $ts['ca_sha256'] === []) {
            throw new \DomainException('trust statement names no certificate authority');
        }
        return $ts;
    }

    /** Verifies a signed manifest exactly as an agent does, and returns the manifest. */
    public function verifyManifest(mixed $sm, string $tenant, string $systemId, int $lastGeneration, array $now): array
    {
        if (!is_array($sm) || !isset($sm['keycert'], $sm['manifest'])) {
            throw new \DomainException('manifest incomplete');
        }
        [, $pub] = $this->verifyKeyCert($sm['keycert'], 'policy', $tenant, $now);
        $m = self::decode(self::verifyEnvelope($sm['manifest'], self::TYPE_MANIFEST, $pub));
        $gen = $m['generation'] ?? null;
        if (($m['type'] ?? null) !== self::TYPE_MANIFEST) {
            throw new \DomainException('manifest has the wrong type');
        }
        if (!is_string($m['tenant'] ?? null) || !preg_match('/^[a-z0-9][a-z0-9-]{0,62}$/', $m['tenant'])
            || !is_string($m['system_id'] ?? null) || !Util::isUuid($m['system_id'])) {
            throw new \DomainException('manifest has an invalid tenant or system');
        }
        if (!is_int($gen) || $gen <= 0) {
            throw new \DomainException('manifest generation must be positive');
        }
        $issued = self::time($m['issued_at'] ?? null);
        $notAfter = self::time($m['not_after'] ?? null);
        if (!self::before($issued, $notAfter)) {
            throw new \DomainException('manifest not_after precedes issued_at');
        }
        if (self::before([$issued[0] + self::MAX_LIFETIME, $issued[1]], $notAfter)) {
            throw new \DomainException('manifest lifetime too long');
        }
        $mode = $m['mode'] ?? '';
        if (!in_array($mode, ['', 'enforce', 'observe'], true)) {
            throw new \DomainException('manifest mode unknown');
        }
        $seen = [];
        foreach ((array) ($m['resources'] ?? []) as $r) {
            $kind = $r['kind'] ?? '';
            $id = $r['id'] ?? '';
            if (!is_string($kind) || !is_string($id) || $kind === '' || $id === '' || isset($seen[$kind . '/' . $id])) {
                throw new \DomainException('manifest resource missing or repeated');
            }
            $seen[$kind . '/' . $id] = true;
        }
        if ($m['tenant'] !== $tenant || $m['system_id'] !== $systemId) {
            throw new \DomainException('manifest addressed to another system');
        }
        if (!self::before($now, $notAfter)) {
            throw new \DomainException('manifest expired');
        }
        if ($gen <= $lastGeneration) {
            throw new \DomainException('manifest generation is not newer');
        }
        return $m;
    }
}
