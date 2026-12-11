<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Configuration for the LinTune console part. Install as /etc/lintune/console.php,
// owned root:lintune-console with mode 0640. It carries only this part's
// database account, so that a compromise of one part does not yield another's.

declare(strict_types=1);

return array_replace_recursive(require __DIR__ . '/common.php', [
    'db' => [
        'console' => [
            'dsn' => 'mysql:unix_socket=/run/mysqld/mysqld.sock;dbname=lintune;charset=utf8mb4',
            'user' => 'lintune_console',
            'password' => '',
        ],
    ],
    // Encrypts administrators' authenticator secrets at rest. 32 random bytes, base64:
    //   php -r 'echo base64_encode(random_bytes(32)), "\n";'
    'secret_box_key' => '',
]);
