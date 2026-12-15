<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Core;

/** Time-based one-time passwords (RFC 6238, SHA-1, 6 digits, 30 seconds). */
final class Totp
{
    private const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    public static function newSecret(): string
    {
        $bytes = random_bytes(20);
        $bits = '';
        foreach (str_split($bytes) as $c) {
            $bits .= str_pad(decbin(ord($c)), 8, '0', STR_PAD_LEFT);
        }
        $out = '';
        foreach (str_split($bits, 5) as $chunk) {
            $out .= self::ALPHABET[bindec(str_pad($chunk, 5, '0'))];
        }
        return $out;
    }

    private static function decode(string $b32): string
    {
        $b32 = strtoupper(preg_replace('/[^A-Za-z2-7]/', '', $b32));
        $bits = '';
        foreach (str_split($b32) as $c) {
            $bits .= str_pad(decbin(strpos(self::ALPHABET, $c)), 5, '0', STR_PAD_LEFT);
        }
        $out = '';
        foreach (str_split($bits, 8) as $byte) {
            if (strlen($byte) === 8) {
                $out .= chr(bindec($byte));
            }
        }
        return $out;
    }

    public static function at(string $secret, int $counter): string
    {
        $key = self::decode($secret);
        $msg = pack('N2', ($counter >> 32) & 0xffffffff, $counter & 0xffffffff);
        $h = hash_hmac('sha1', $msg, $key, true);
        $o = ord($h[19]) & 0x0f;
        $code = ((ord($h[$o]) & 0x7f) << 24) | (ord($h[$o + 1]) << 16) | (ord($h[$o + 2]) << 8) | ord($h[$o + 3]);
        return str_pad((string) ($code % 1000000), 6, '0', STR_PAD_LEFT);
    }

    /**
     * Verifies a code within one step either side of now. Returns the counter
     * that matched, or null. A counter at or below $lastCounter is refused so
     * that a code cannot be used twice.
     */
    public static function verify(string $secret, string $code, ?int $lastCounter, ?int $now = null): ?int
    {
        $code = preg_replace('/\s+/', '', $code);
        if (!preg_match('/^\d{6}$/', $code)) {
            return null;
        }
        $t = intdiv($now ?? time(), 30);
        foreach ([$t - 1, $t, $t + 1] as $c) {
            if ($lastCounter !== null && $c <= $lastCounter) {
                continue;
            }
            if (hash_equals(self::at($secret, $c), $code)) {
                return $c;
            }
        }
        return null;
    }

    public static function uri(string $secret, string $account, string $issuer = 'LinTune'): string
    {
        return 'otpauth://totp/' . rawurlencode($issuer . ':' . $account)
            . '?secret=' . $secret . '&issuer=' . rawurlencode($issuer) . '&algorithm=SHA1&digits=6&period=30';
    }
}

/** Encrypts small secrets at rest with a server key (libsodium secretbox). */
final class SecretBox
{
    private static function key(): string
    {
        $k = base64_decode((string) Config::get('secret_box_key', ''), true);
        if ($k === false || strlen($k) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
            throw new \RuntimeException('secret_box_key is not configured correctly');
        }
        return $k;
    }

    public static function seal(string $plain): string
    {
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        return $nonce . sodium_crypto_secretbox($plain, $nonce, self::key());
    }

    /**
     * The key pair that desktop support credentials are sealed to. The agent
     * API, which does not hold the server key, seals to the public half the
     * console stored on the session; only the console can open them.
     */
    public static function supportKeypair(?string $serverKey = null): string
    {
        return sodium_crypto_box_seed_keypair(sodium_crypto_generichash('LinTune desktop support credentials', $serverKey ?? self::key(), SODIUM_CRYPTO_BOX_SEEDBYTES));
    }

    public static function open(string $sealed): string
    {
        $nonce = substr($sealed, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $plain = sodium_crypto_secretbox_open(substr($sealed, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), $nonce, self::key());
        if ($plain === false) {
            throw new \RuntimeException('a stored secret could not be decrypted');
        }
        return $plain;
    }
}

/** Password hashing and the Cyber Essentials password rule. */
final class Passwords
{
    public const MIN_LENGTH = 12;

    public static function hash(string $password): string
    {
        return password_hash($password, PASSWORD_ARGON2ID, ['memory_cost' => 65536, 'time_cost' => 4, 'threads' => 1]);
    }

    /**
     * A hash that Ubuntu's login, sudo and screen locker can check:
     * SHA-512 crypt with many rounds. PHP has no yescrypt, Ubuntu's own
     * default, and PAM accepts both. The portal checks people's passwords
     * against the same hash.
     */
    public const SYSTEM_ROUNDS = 200000;

    public static function systemHash(string $password): string
    {
        $alphabet = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
        $salt = '';
        for ($i = 0; $i < 16; $i++) {
            $salt .= $alphabet[random_int(0, 63)];
        }
        $h = crypt($password, '$6$rounds=' . self::SYSTEM_ROUNDS . '$' . $salt . '$');
        if (!str_starts_with($h, '$6$')) {
            throw new \RuntimeException('SHA-512 crypt is not available');
        }
        return $h;
    }

    public static function systemVerify(string $password, ?string $hash): bool
    {
        if ($hash === null || !str_starts_with($hash, '$6$')) {
            // Even out the time taken, so that a missing account is not evident.
            crypt($password, '$6$rounds=' . self::SYSTEM_ROUNDS . '$timingtimingtimi$');
            return false;
        }
        return hash_equals($hash, crypt($password, $hash));
    }

    /** Returns a reason the password is unacceptable, or null. */
    public static function problem(string $password, string $username = ''): ?string
    {
        if (mb_strlen($password) < self::MIN_LENGTH) {
            return 'The password must be at least ' . self::MIN_LENGTH . ' characters long.';
        }
        if (mb_strlen($password) > 1024) {
            return 'The password is too long to process.';
        }
        $lower = mb_strtolower($password);
        if ($username !== '' && str_contains($lower, mb_strtolower($username))) {
            return 'The password must not contain the username.';
        }
        if (count(array_unique(mb_str_split($lower))) < 5) {
            return 'The password uses too few different characters.';
        }
        if (self::isCommon($lower)) {
            return 'That password is on the list of common passwords. Please choose another.';
        }
        return null;
    }

    private static function isCommon(string $lower): bool
    {
        $list = __DIR__ . '/../../resources/common-passwords.txt';
        if (!is_file($list)) {
            return false;
        }
        $h = fopen($list, 'r');
        while (($line = fgets($h)) !== false) {
            if (rtrim($line, "\r\n") === $lower) {
                fclose($h);
                return true;
            }
        }
        fclose($h);
        return false;
    }
}

/** Counts attempts in Valkey; without Valkey it does not limit. */
final class RateLimit
{
    public static function exceeded(string $bucket, int $limit, int $window): bool
    {
        $n = Valkey::instance()->hit('rl:' . $bucket, $window);
        return $n !== null && $n > $limit;
    }
}
