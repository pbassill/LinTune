<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Configuration for the LinTune admin part. Install as /etc/lintune/admin.php,
// owned root:root with mode 0600. It carries only this part's
// database account, so that a compromise of one part does not yield another's.

declare(strict_types=1);

return array_replace_recursive(require __DIR__ . '/common.php', [
    'db' => [
        'migrate' => [
            'dsn' => 'mysql:unix_socket=/run/mysqld/mysqld.sock;dbname=lintune;charset=utf8mb4',
            'user' => 'lintune_migrate',
            'password' => '',
        ],
    ],
]);
