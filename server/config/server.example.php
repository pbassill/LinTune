<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// LinTune server configuration. Install as /etc/lintune/server.php, owned by
// root and readable only by the accounts that run the LinTune services.
// Each face of the control plane connects to MySQL with its own account,
// holding only the privileges that face needs (see packaging/mysql/grants.sql.in and grants-app.sql).

declare(strict_types=1);

return [
    // Public addresses. The agent address is the one placed in enrolment tokens.
    'console_url'      => 'https://lintune.example.internal',
    'agent_url'        => 'https://agent.lintune.example.internal',
    // The organisation pre-filled on the sign-in form, if there is only one.
    'default_tenant' => '',

    // Database accounts, one for each face.
    'db' => [
        'console' => ['dsn' => 'mysql:unix_socket=/run/mysqld/mysqld.sock;dbname=lintune;charset=utf8mb4', 'user' => 'lintune_console', 'password' => ''],
        'agent'   => ['dsn' => 'mysql:unix_socket=/run/mysqld/mysqld.sock;dbname=lintune;charset=utf8mb4', 'user' => 'lintune_agent',   'password' => ''],
        'worker'  => ['dsn' => 'mysql:unix_socket=/run/mysqld/mysqld.sock;dbname=lintune;charset=utf8mb4', 'user' => 'lintune_worker',  'password' => ''],
        'migrate' => ['dsn' => 'mysql:unix_socket=/run/mysqld/mysqld.sock;dbname=lintune;charset=utf8mb4', 'user' => 'lintune_migrate', 'password' => ''],
    ],

    // Valkey (Redis-compatible), on a local socket, optionally with an ACL user.
    // Leave 'socket' empty to run without it; LinTune falls back to the database.
    'valkey' => [
        'socket'   => '/run/valkey/valkey.sock',
        'host'     => '',
        'port'     => 6379,
        'user'     => '',
        'password' => '',
        'prefix'   => 'lt:',
    ],

    // The signing service's Unix socket.
    'signer_socket' => '/run/lintune/signer.sock',

    // A 32-byte key, base64, used to encrypt authenticator secrets at rest.
    // Generate with: php -r 'echo base64_encode(random_bytes(32)), PHP_EOL;'
    'secret_box_key' => '',

    // Fingerprint of the active root, placed in enrolment tokens.
    'root_fingerprint' => '',

    // Console session limits, in seconds.
    'session_idle'     => 1800,
    'session_absolute' => 28800,

    // Proxies whose X-Forwarded-For header may be believed. Empty: none.
    'trusted_proxies' => [],
];
