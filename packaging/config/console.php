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
    // Encrypts notification channel secrets (Matrix tokens, webhook secrets).
    // The same value goes in worker.php, which sends the notifications.
    'notify_key' => '',
    // SHA-256 (hex) of the bearer token a Prometheus scraper presents at
    // /api/v1/metrics; leave empty to turn the endpoint off. To make one:
    //   t=$(openssl rand -hex 32); echo "$t" > scraper.token; printf %s "$t" | sha256sum
    'metrics_token_sha256' => '',
]);
