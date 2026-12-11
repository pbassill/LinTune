<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Configuration for the LinTune worker part. Install as /etc/lintune/worker.php,
// owned root:lintune-worker with mode 0640. It carries only this part's
// database account, so that a compromise of one part does not yield another's.

declare(strict_types=1);

return array_replace_recursive(require __DIR__ . '/common.php', [
    'db' => [
        'worker' => [
            'dsn' => 'mysql:unix_socket=/run/mysqld/mysqld.sock;dbname=lintune;charset=utf8mb4',
            'user' => 'lintune_worker',
            'password' => '',
        ],
    ],
    // The same notification key as in console.php.
    'notify_key' => '',
]);
