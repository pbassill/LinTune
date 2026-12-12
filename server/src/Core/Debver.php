<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Core;

/**
 * Debian package version comparison, as dpkg does it: epoch, then the
 * upstream version, then the revision, each compared by alternating runs of
 * non-digits (where "~" sorts before everything, even the end, and letters
 * before other characters) and runs of digits compared as numbers.
 */
final class Debver
{
    /** Negative, zero or positive as $a is older than, equal to or newer than $b. */
    public static function compare(string $a, string $b): int
    {
        [$ea, $ua, $ra] = self::split($a);
        [$eb, $ub, $rb] = self::split($b);
        if ($ea !== $eb) {
            return $ea <=> $eb;
        }
        return self::part($ua, $ub) ?: self::part($ra, $rb);
    }

    /** @return array{int, string, string} */
    private static function split(string $v): array
    {
        $v = trim($v);
        $epoch = 0;
        $c = strpos($v, ':');
        if ($c !== false && ctype_digit(substr($v, 0, $c)) && $c > 0) {
            $epoch = (int) substr($v, 0, $c);
            $v = substr($v, $c + 1);
        }
        $d = strrpos($v, '-');
        return $d === false ? [$epoch, $v, ''] : [$epoch, substr($v, 0, $d), substr($v, $d + 1)];
    }

    private static function order(string $s, int $i): int
    {
        if ($i >= strlen($s)) {
            return 0;
        }
        $c = $s[$i];
        if ($c === '~') {
            return -1;
        }
        if (ctype_digit($c)) {
            return 0;
        }
        if (ctype_alpha($c)) {
            return ord($c);
        }
        return ord($c) + 256;
    }

    private static function part(string $a, string $b): int
    {
        $i = $j = 0;
        $la = strlen($a);
        $lb = strlen($b);
        while ($i < $la || $j < $lb) {
            while (($i < $la && !ctype_digit($a[$i])) || ($j < $lb && !ctype_digit($b[$j]))) {
                $oa = self::order($a, $i);
                $ob = self::order($b, $j);
                if ($oa !== $ob) {
                    return $oa <=> $ob;
                }
                $i++;
                $j++;
            }
            $na = '';
            while ($i < $la && ctype_digit($a[$i])) {
                $na .= $a[$i++];
            }
            $nb = '';
            while ($j < $lb && ctype_digit($b[$j])) {
                $nb .= $b[$j++];
            }
            $na = ltrim($na, '0');
            $nb = ltrim($nb, '0');
            if (strlen($na) !== strlen($nb)) {
                return strlen($na) <=> strlen($nb);
            }
            if ($na !== $nb) {
                return strcmp($na, $nb) <=> 0;
            }
        }
        return 0;
    }
}
