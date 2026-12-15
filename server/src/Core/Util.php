<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Core;

/** Small helpers used throughout: identifiers, time, encoding. */
final class Util
{
    /** A time-ordered UUID (version 7). */
    public static function uuid(): string
    {
        $ms = (int) floor(microtime(true) * 1000);
        $b = random_bytes(16);
        $time = str_pad(dechex($ms), 12, '0', STR_PAD_LEFT);
        $b[0] = chr(hexdec(substr($time, 0, 2)));
        $b[1] = chr(hexdec(substr($time, 2, 2)));
        $b[2] = chr(hexdec(substr($time, 4, 2)));
        $b[3] = chr(hexdec(substr($time, 6, 2)));
        $b[4] = chr(hexdec(substr($time, 8, 2)));
        $b[5] = chr(hexdec(substr($time, 10, 2)));
        $b[6] = chr((ord($b[6]) & 0x0f) | 0x70);
        $b[8] = chr((ord($b[8]) & 0x3f) | 0x80);
        $h = bin2hex($b);
        return substr($h, 0, 8) . '-' . substr($h, 8, 4) . '-' . substr($h, 12, 4) . '-' . substr($h, 16, 4) . '-' . substr($h, 20, 12);
    }

    public static function isUuid(string $s): bool
    {
        return (bool) preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/', $s);
    }

    public static function now(): \DateTimeImmutable
    {
        return new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
    }

    /** Formats a time for a DATETIME(6) column. */
    public static function sql(?\DateTimeImmutable $t = null): string
    {
        return ($t ?? self::now())->format('Y-m-d H:i:s.u');
    }

    /** A stored UTC time as RFC 3339, for the agent; empty when there is none. */
    public static function iso(?string $s): string
    {
        $t = self::fromSql($s);
        return $t === null ? '' : $t->format('Y-m-d\TH:i:s\Z');
    }

    public static function fromSql(?string $s): ?\DateTimeImmutable
    {
        if ($s === null || $s === '') {
            return null;
        }
        return new \DateTimeImmutable($s, new \DateTimeZone('UTC'));
    }

    public static function base64url(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }

    public static function token(int $bytes = 32): string
    {
        return self::base64url(random_bytes($bytes));
    }

    /** "3 minutes ago", for display. */
    public static function ago(?string $sqlTime): string
    {
        $t = self::fromSql($sqlTime);
        if ($t === null) {
            return 'never';
        }
        $s = self::now()->getTimestamp() - $t->getTimestamp();
        return match (true) {
            $s < 60 => $s . ' s ago',
            $s < 3600 => intdiv($s, 60) . ' min ago',
            $s < 86400 => intdiv($s, 3600) . ' h ago',
            $s < 172800 => '1 day ago',
            default => intdiv($s, 86400) . ' days ago',
        };
    }

    public static function json(mixed $v): string
    {
        return json_encode($v, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }
}
