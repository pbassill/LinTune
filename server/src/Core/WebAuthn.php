<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Core;

/**
 * WebAuthn, written for LinTune and no wider: registration with "packed",
 * "fido-u2f" or "none" attestation, and assertion, for ES256, EdDSA and RS256
 * credentials. It follows the W3C Web Authentication Level 2 recommendation.
 *
 * Attestation is how a security key proves who made it. A registration's
 * attestation certificate chain is checked against roots the operator pins
 * (for YubiKeys, Yubico's FIDO attestation root); a key that cannot prove it
 * chains to one is still usable where policy allows, but is marked as not
 * attested, and issuing refuses it.
 */
final class WebAuthn
{
    public const ES256 = -7;
    public const EDDSA = -8;
    public const RS256 = -257;
    private const FLAG_UP = 0x01;
    private const FLAG_UV = 0x04;
    private const FLAG_AT = 0x40;
    /** id-fido-gen-ce-aaguid: the AAGUID in an attestation certificate. */
    private const OID_AAGUID = '1.3.6.1.4.1.45724.1.1.4';

    public static function b64u(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }

    public static function unb64u(string $s): string
    {
        if (!preg_match('/^[A-Za-z0-9_-]*$/', $s)) {
            throw new WebAuthnError('Not base64url.');
        }
        $b = base64_decode(strtr($s, '-_', '+/') . str_repeat('=', (4 - strlen($s) % 4) % 4), true);
        if ($b === false) {
            throw new WebAuthnError('Not base64url.');
        }
        return $b;
    }

    public static function challenge(): string
    {
        return self::b64u(random_bytes(32));
    }

    /** Options for navigator.credentials.create(), with binary fields in base64url. */
    public static function creationOptions(string $rpId, string $rpName, string $userHandle, string $userName, string $displayName,
                                           string $challenge, array $excludeIds = [], bool $resident = false): array
    {
        return [
            'rp' => ['id' => $rpId, 'name' => $rpName],
            'user' => ['id' => self::b64u($userHandle), 'name' => $userName, 'displayName' => $displayName],
            'challenge' => $challenge,
            'pubKeyCredParams' => [['type' => 'public-key', 'alg' => self::ES256], ['type' => 'public-key', 'alg' => self::EDDSA], ['type' => 'public-key', 'alg' => self::RS256]],
            'timeout' => 120000,
            'attestation' => 'direct',
            'excludeCredentials' => array_map(fn($id) => ['type' => 'public-key', 'id' => $id], $excludeIds),
            'authenticatorSelection' => ['authenticatorAttachment' => 'cross-platform', 'userVerification' => 'preferred',
                                         'residentKey' => $resident ? 'preferred' : 'discouraged'],
        ];
    }

    /** Options for navigator.credentials.get(). */
    public static function requestOptions(string $rpId, string $challenge, array $allowIds): array
    {
        return ['rpId' => $rpId, 'challenge' => $challenge, 'timeout' => 120000, 'userVerification' => 'preferred',
                'allowCredentials' => array_map(fn($id) => ['type' => 'public-key', 'id' => $id], $allowIds)];
    }

    private static function checkClientData(string $clientDataJSON, string $type, string $challenge, array $origins): void
    {
        $c = json_decode($clientDataJSON, true);
        if (!is_array($c) || ($c['type'] ?? '') !== $type) {
            throw new WebAuthnError('The browser’s response is not of the expected kind.');
        }
        if (!is_string($c['challenge'] ?? null) || !hash_equals($challenge, $c['challenge'])) {
            throw new WebAuthnError('The response answers a different challenge. Reload the page and try again.');
        }
        if (!in_array($c['origin'] ?? '', $origins, true)) {
            throw new WebAuthnError('The response came from another web address.');
        }
        if (isset($c['tokenBinding']['status']) && $c['tokenBinding']['status'] === 'present') {
            throw new WebAuthnError('Token binding is not supported.');
        }
    }

    /** Splits authenticator data, checking the relying party and flags. */
    private static function parseAuthData(string $ad, string $rpId, bool $requireUV): array
    {
        if (strlen($ad) < 37) {
            throw new WebAuthnError('Authenticator data too short.');
        }
        if (!hash_equals(hash('sha256', $rpId, true), substr($ad, 0, 32))) {
            throw new WebAuthnError('The key answered for another site.');
        }
        $flags = ord($ad[32]);
        if (!($flags & self::FLAG_UP)) {
            throw new WebAuthnError('The key was not touched.');
        }
        if ($requireUV && !($flags & self::FLAG_UV)) {
            throw new WebAuthnError('The key did not check its PIN.');
        }
        $out = ['flags' => $flags, 'uv' => (bool) ($flags & self::FLAG_UV), 'count' => unpack('N', substr($ad, 33, 4))[1]];
        if ($flags & self::FLAG_AT) {
            if (strlen($ad) < 55) {
                throw new WebAuthnError('Attested credential data too short.');
            }
            $out['aaguid'] = substr($ad, 37, 16);
            $len = unpack('n', substr($ad, 53, 2))[1];
            if ($len < 16 || $len > 1023) {
                throw new WebAuthnError('Credential ID of an unacceptable length.');
            }
            $out['credentialId'] = substr($ad, 55, $len);
            $offset = 55 + $len;
            $out['cose'] = Cbor::decodePrefix($ad, $offset);
        }
        return $out;
    }

    /**
     * Verifies a registration. Returns the credential to keep: id (base64url),
     * public key (PEM, or raw for EdDSA), algorithm, counter, AAGUID, and
     * whether its attestation chains to a pinned root, with the attestation
     * certificate's subject when it does.
     *
     * @param string[] $roots PEM certificates of the attestation roots to trust
     */
    public static function verifyRegistration(string $clientDataJSON, string $attestationObject, string $challenge,
                                              array $origins, string $rpId, array $roots, bool $requireUV = false): array
    {
        self::checkClientData($clientDataJSON, 'webauthn.create', $challenge, $origins);
        $att = Cbor::decode($attestationObject);
        if (!is_array($att) || !isset($att['fmt'], $att['authData']) || !is_string($att['authData'])) {
            throw new WebAuthnError('The attestation could not be read.');
        }
        $ad = self::parseAuthData($att['authData'], $rpId, $requireUV);
        if (!isset($ad['credentialId'])) {
            throw new WebAuthnError('No credential in the registration.');
        }
        [$alg, $key] = self::coseKey($ad['cose']);
        $clientHash = hash('sha256', $clientDataJSON, true);
        $stmt = is_array($att['attStmt'] ?? null) ? $att['attStmt'] : [];
        $attested = false;
        $subject = '';
        switch ($att['fmt']) {
            case 'none':
                break;
            case 'packed':
                if (!isset($stmt['sig']) || !is_string($stmt['sig']) || ($stmt['alg'] ?? null) !== $alg && !isset($stmt['x5c'])) {
                    throw new WebAuthnError('A packed attestation is incomplete.');
                }
                $signed = $att['authData'] . $clientHash;
                if (isset($stmt['x5c'])) {
                    $chain = self::certs($stmt['x5c']);
                    if (!self::verifySig((int) $stmt['alg'], openssl_pkey_get_public($chain[0]), $signed, $stmt['sig'])) {
                        throw new WebAuthnError('The attestation signature is not valid.');
                    }
                    self::checkAttestationCert($chain[0], $ad['aaguid']);
                    [$attested, $subject] = self::chainsTo($chain, $roots);
                } else {
                    // Self attestation proves only that the key holds its own credential.
                    if (!self::verifySig($alg, $key, $signed, $stmt['sig'])) {
                        throw new WebAuthnError('The self-attestation signature is not valid.');
                    }
                }
                break;
            case 'fido-u2f':
                if ($alg !== self::ES256 || !isset($stmt['x5c'], $stmt['sig']) || !is_string($stmt['sig'])) {
                    throw new WebAuthnError('A U2F attestation is incomplete.');
                }
                $chain = self::certs($stmt['x5c']);
                $cose = $ad['cose'];
                $signed = "\x00" . substr($att['authData'], 0, 32) . $clientHash . $ad['credentialId'] . "\x04" . $cose[-2] . $cose[-3];
                if (!self::verifySig(self::ES256, openssl_pkey_get_public($chain[0]), $signed, $stmt['sig'])) {
                    throw new WebAuthnError('The U2F attestation signature is not valid.');
                }
                [$attested, $subject] = self::chainsTo($chain, $roots);
                break;
            default:
                throw new WebAuthnError('Attestation format “' . $att['fmt'] . '” is not supported.');
        }
        return [
            'id' => self::b64u($ad['credentialId']),
            'public_key' => $alg === self::EDDSA ? base64_encode($key) : $key,
            'alg' => $alg,
            'count' => $ad['count'],
            'aaguid' => self::uuid($ad['aaguid']),
            'attested' => $attested,
            'attestation_subject' => $subject,
            'uv' => $ad['uv'],
        ];
    }

    /**
     * Verifies an assertion for a stored credential. Returns the new signature
     * counter. A counter that goes backwards means the key may have been
     * cloned, and the assertion is refused.
     */
    public static function verifyAssertion(string $clientDataJSON, string $authenticatorData, string $signature, string $challenge,
                                           array $origins, string $rpId, array $credential, bool $requireUV = false): int
    {
        self::checkClientData($clientDataJSON, 'webauthn.get', $challenge, $origins);
        $ad = self::parseAuthData($authenticatorData, $rpId, $requireUV);
        $alg = (int) $credential['alg'];
        $key = $alg === self::EDDSA ? base64_decode((string) $credential['public_key']) : openssl_pkey_get_public((string) $credential['public_key']);
        if (!self::verifySig($alg, $key, $authenticatorData . hash('sha256', $clientDataJSON, true), $signature)) {
            throw new WebAuthnError('The security key’s signature is not valid.');
        }
        $stored = (int) $credential['sign_count'];
        if (($ad['count'] !== 0 || $stored !== 0) && $ad['count'] <= $stored) {
            throw new WebAuthnError('The security key’s counter went backwards, which a cloned key would do. It has been refused.');
        }
        return $ad['count'];
    }

    /** Converts a COSE public key to [alg, key] where key is PEM, or raw bytes for EdDSA. */
    public static function coseKey(mixed $cose): array
    {
        if (!is_array($cose) || !isset($cose[1], $cose[3])) {
            throw new WebAuthnError('The credential’s public key could not be read.');
        }
        $kty = $cose[1];
        $alg = $cose[3];
        if ($kty === 2 && $alg === self::ES256 && ($cose[-1] ?? null) === 1 && strlen($cose[-2] ?? '') === 32 && strlen($cose[-3] ?? '') === 32) {
            $der = hex2bin('3059301306072a8648ce3d020106082a8648ce3d030107034200') . "\x04" . $cose[-2] . $cose[-3];
            return [$alg, self::pem($der)];
        }
        if ($kty === 1 && $alg === self::EDDSA && ($cose[-1] ?? null) === 6 && strlen($cose[-2] ?? '') === 32) {
            return [$alg, $cose[-2]];
        }
        if ($kty === 3 && $alg === self::RS256 && is_string($cose[-1] ?? null) && is_string($cose[-2] ?? null) && strlen($cose[-1]) >= 256) {
            $seq = Asn1::seq(Asn1::int($cose[-1]) . Asn1::int($cose[-2]));
            $der = Asn1::seq(Asn1::seq(hex2bin('06092a864886f70d010101') . "\x05\x00") . Asn1::bitString($seq));
            return [$alg, self::pem($der)];
        }
        throw new WebAuthnError('The credential uses an algorithm LinTune does not accept.');
    }

    private static function pem(string $der): string
    {
        return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
    }

    private static function verifySig(int $alg, mixed $key, string $data, string $sig): bool
    {
        return match ($alg) {
            self::ES256 => $key !== false && openssl_verify($data, $sig, $key, OPENSSL_ALGO_SHA256) === 1,
            self::RS256 => $key !== false && openssl_verify($data, $sig, $key, OPENSSL_ALGO_SHA256) === 1,
            self::EDDSA => is_string($key) && strlen($key) === 32 && strlen($sig) === 64 && sodium_crypto_sign_verify_detached($sig, $data, $key),
            default => false,
        };
    }

    /** @return string[] PEM certificates, leaf first */
    private static function certs(mixed $x5c): array
    {
        if (!is_array($x5c) || $x5c === [] || count($x5c) > 5) {
            throw new WebAuthnError('The attestation certificate chain could not be read.');
        }
        $out = [];
        foreach ($x5c as $der) {
            if (!is_string($der) || strlen($der) > 4096) {
                throw new WebAuthnError('The attestation certificate chain could not be read.');
            }
            $pem = "-----BEGIN CERTIFICATE-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END CERTIFICATE-----\n";
            if (openssl_x509_read($pem) === false) {
                throw new WebAuthnError('An attestation certificate could not be read.');
            }
            $out[] = $pem;
        }
        return $out;
    }

    /** The requirements on a packed attestation certificate, section 8.2.1 of the recommendation. */
    private static function checkAttestationCert(string $pem, string $aaguid): void
    {
        $c = openssl_x509_parse($pem, false);
        if (!is_array($c) || (int) ($c['version'] ?? 0) !== 2) {
            throw new WebAuthnError('The attestation certificate is not version 3.');
        }
        if (($c['subject']['organizationalUnitName'] ?? '') !== 'Authenticator Attestation') {
            throw new WebAuthnError('The attestation certificate is not an authenticator attestation certificate.');
        }
        if (str_contains((string) ($c['extensions']['basicConstraints'] ?? ''), 'CA:TRUE')) {
            throw new WebAuthnError('The attestation certificate must not be a CA.');
        }
        $ext = self::extension($pem, self::OID_AAGUID);
        if ($ext !== null && !str_ends_with($ext, $aaguid)) {
            throw new WebAuthnError('The attestation certificate names another model of key.');
        }
    }

    /** The raw value of an extension, found in the certificate's DER. */
    private static function extension(string $pem, string $oid): ?string
    {
        $der = base64_decode(preg_replace('/-----[^-]+-----|\s/', '', $pem));
        $needle = Asn1::oid($oid);
        $pos = strpos($der, $needle);
        if ($pos === false) {
            return null;
        }
        // After the OID: an optional critical flag, then an OCTET STRING whose
        // contents are themselves an OCTET STRING of 16 bytes for the AAGUID.
        $rest = substr($der, $pos + strlen($needle), 40);
        $i = strpos($rest, "\x04\x12\x04\x10");
        return $i === false ? '' : substr($rest, $i + 4, 16);
    }

    /** True, with the leaf's subject, if the chain verifies to one of the pinned roots. */
    private static function chainsTo(array $chain, array $roots): array
    {
        if ($roots === []) {
            return [false, ''];
        }
        $dir = sys_get_temp_dir();
        $ca = tempnam($dir, 'lt-att-ca');
        $mid = tempnam($dir, 'lt-att-im');
        try {
            file_put_contents($ca, implode("\n", $roots));
            file_put_contents($mid, implode("\n", array_slice($chain, 1)) ?: '');
            $ok = openssl_x509_checkpurpose($chain[0], X509_PURPOSE_ANY, [$ca], count($chain) > 1 ? $mid : null);
        } finally {
            @unlink($ca);
            @unlink($mid);
        }
        $c = openssl_x509_parse($chain[0], false);
        $subject = is_array($c) ? (string) ($c['name'] ?? '') : '';
        return [$ok === true, $ok === true ? mb_substr($subject, 0, 250) : ''];
    }

    private static function uuid(string $b): string
    {
        $h = bin2hex(str_pad($b, 16, "\0"));
        return substr($h, 0, 8) . '-' . substr($h, 8, 4) . '-' . substr($h, 12, 4) . '-' . substr($h, 16, 4) . '-' . substr($h, 20);
    }
}

final class WebAuthnError extends \RuntimeException
{
}

/** A CBOR reader (RFC 8949) for what WebAuthn uses: no floats, no tags beyond skipping. */
final class Cbor
{
    public static function decode(string $data): mixed
    {
        $o = 0;
        $v = self::item($data, $o, 0);
        if ($o !== strlen($data)) {
            throw new WebAuthnError('Trailing bytes after CBOR data.');
        }
        return $v;
    }

    /** Decodes one item at an offset, moving the offset past it. */
    public static function decodePrefix(string $data, int &$offset): mixed
    {
        return self::item($data, $offset, 0);
    }

    private static function need(string $d, int $o, int $n): void
    {
        if ($n < 0 || $o + $n > strlen($d)) {
            throw new WebAuthnError('CBOR data ends early.');
        }
    }

    private static function item(string $d, int &$o, int $depth): mixed
    {
        if ($depth > 16) {
            throw new WebAuthnError('CBOR nested too deeply.');
        }
        self::need($d, $o, 1);
        $ib = ord($d[$o++]);
        $major = $ib >> 5;
        $ai = $ib & 0x1f;
        if ($major === 7) {
            return match ($ai) { 20 => false, 21 => true, 22, 23 => null, default => throw new WebAuthnError('Unsupported CBOR value.') };
        }
        $n = self::length($d, $o, $ai);
        switch ($major) {
            case 0:
                return $n;
            case 1:
                return -1 - $n;
            case 2:
            case 3:
                self::need($d, $o, $n);
                $s = substr($d, $o, $n);
                $o += $n;
                return $s;
            case 4:
                if ($n > 64) {
                    throw new WebAuthnError('CBOR array too long.');
                }
                $a = [];
                for ($i = 0; $i < $n; $i++) {
                    $a[] = self::item($d, $o, $depth + 1);
                }
                return $a;
            case 5:
                if ($n > 64) {
                    throw new WebAuthnError('CBOR map too long.');
                }
                $m = [];
                for ($i = 0; $i < $n; $i++) {
                    $k = self::item($d, $o, $depth + 1);
                    if (!is_int($k) && !is_string($k)) {
                        throw new WebAuthnError('Unsupported CBOR map key.');
                    }
                    if (array_key_exists($k, $m)) {
                        throw new WebAuthnError('Repeated CBOR map key.');
                    }
                    $m[$k] = self::item($d, $o, $depth + 1);
                }
                return $m;
            case 6:
                return self::item($d, $o, $depth + 1); // tag: the value alone
        }
        throw new WebAuthnError('Unsupported CBOR type.');
    }

    private static function length(string $d, int &$o, int $ai): int
    {
        if ($ai < 24) {
            return $ai;
        }
        $bytes = match ($ai) { 24 => 1, 25 => 2, 26 => 4, 27 => 8, default => throw new WebAuthnError('Indefinite CBOR lengths are not supported.') };
        self::need($d, $o, $bytes);
        $v = 0;
        for ($i = 0; $i < $bytes; $i++) {
            $v = ($v << 8) | ord($d[$o + $i]);
        }
        $o += $bytes;
        if ($v < 0 || $v > 1 << 24) {
            throw new WebAuthnError('CBOR length out of range.');
        }
        return $v;
    }
}

/** Just enough DER to write RSA public keys and find OIDs. */
final class Asn1
{
    public static function len(int $n): string
    {
        if ($n < 128) {
            return chr($n);
        }
        $b = ltrim(pack('N', $n), "\0");
        return chr(0x80 | strlen($b)) . $b;
    }

    public static function seq(string $c): string
    {
        return "\x30" . self::len(strlen($c)) . $c;
    }

    public static function int(string $unsigned): string
    {
        $v = ltrim($unsigned, "\0");
        if ($v === '' || ord($v[0]) & 0x80) {
            $v = "\0" . $v;
        }
        return "\x02" . self::len(strlen($v)) . $v;
    }

    public static function bitString(string $c): string
    {
        return "\x03" . self::len(strlen($c) + 1) . "\0" . $c;
    }

    public static function oid(string $dotted): string
    {
        $p = array_map('intval', explode('.', $dotted));
        $body = chr($p[0] * 40 + $p[1]);
        foreach (array_slice($p, 2) as $n) {
            $enc = chr($n & 0x7f);
            while ($n >>= 7) {
                $enc = chr(0x80 | ($n & 0x7f)) . $enc;
            }
            $body .= $enc;
        }
        return "\x06" . self::len(strlen($body)) . $body;
    }
}
