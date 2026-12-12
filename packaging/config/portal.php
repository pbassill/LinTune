<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Configuration for the LinTune self-service portal. Install as
// /etc/lintune/portal.php, owned root:lintune-portal with mode 0640. The
// portal faces the people who use the estate, often from the internet, so it
// holds the least of any part: its own database account, which can read and
// change only people's own sign-in records, and the key that protects their
// authenticator secrets. It cannot reach the signing service.

declare(strict_types=1);

return array_replace_recursive(require __DIR__ . '/common.php', [
    'db' => [
        'portal' => [
            'dsn' => 'mysql:unix_socket=/run/mysqld/mysqld.sock;dbname=lintune;charset=utf8mb4',
            'user' => 'lintune_portal',
            'password' => '',
        ],
    ],
    // Encrypts people's authenticator secrets at rest. 32 random bytes, base64,
    // different from the console's key:
    //   php -r 'echo base64_encode(random_bytes(32)), "\n";'
    'secret_box_key' => '',
    // Security keys (WebAuthn) for signing in to the portal: its own host name
    // and the addresses it is reached at.
    'webauthn' => [
        'rp_id' => 'portal.example.org',
        'origins' => ['https://portal.example.org'],
    ],
    // Secret half of the one-time password key (lintune-admin otp-keypair).
    // It opens the secrets of YubiKeys' one-time password slots, so it lives
    // only here.
    'otp_secret_key' => '',
]);
