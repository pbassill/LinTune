<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Core;

use PDO;

/** Opens a PDO connection for one face, with real prepared statements and UTC. */
final class Db
{
    public static function connect(string $face): PDO
    {
        $c = Config::get('db.' . $face);
        if (!is_array($c)) {
            throw new \RuntimeException("No database account configured for {$face}");
        }
        $options = [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES   => false,
            PDO::ATTR_STRINGIFY_FETCHES  => false,
        ];
        if (!empty($c['ssl_ca'])) {
            $options[PDO::MYSQL_ATTR_SSL_CA] = $c['ssl_ca'];
            $options[PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT] = true;
        }
        $pdo = new PDO($c['dsn'], $c['user'], $c['password'], $options);
        $pdo->exec("SET time_zone = '+00:00', SESSION sql_mode = 'STRICT_ALL_TABLES,NO_ZERO_DATE,NO_ENGINE_SUBSTITUTION,ERROR_FOR_DIVISION_BY_ZERO'");
        return $pdo;
    }
}
