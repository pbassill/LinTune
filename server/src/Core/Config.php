<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Core;

/** Loads /etc/lintune/server.php, or the file named by LINTUNE_CONFIG. */
final class Config
{
    private static ?array $config = null;

    public static function load(): array
    {
        if (self::$config === null) {
            $path = getenv('LINTUNE_CONFIG') ?: '/etc/lintune/server.php';
            if (!is_file($path) || !is_readable($path)) {
                throw new \RuntimeException('LinTune configuration not found at ' . $path);
            }
            $cfg = require $path;
            if (!is_array($cfg)) {
                throw new \RuntimeException('LinTune configuration must return an array');
            }
            self::$config = $cfg;
        }
        return self::$config;
    }

    public static function get(string $key, mixed $default = null): mixed
    {
        $cfg = self::load();
        foreach (explode('.', $key) as $part) {
            if (!is_array($cfg) || !array_key_exists($part, $cfg)) {
                return $default;
            }
            $cfg = $cfg[$part];
        }
        return $cfg;
    }

    /** For tests. */
    public static function set(array $config): void
    {
        self::$config = $config;
    }
}
