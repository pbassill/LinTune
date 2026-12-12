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
    // Security keys (WebAuthn) for signing in to the console. The relying
    // party is the console's host name; origins lists each address it is
    // reached at, scheme and port included. A key registered for one host
    // name does not work at another, so choose it once.
    'webauthn' => [
        'rp_id' => 'lintune.example.org',
        'origins' => ['https://lintune.example.org:8443'],
    ],
    // PEM file of the roots a key's attestation must chain to before it is
    // issued. For YubiKeys, Yubico's FIDO attestation root, from
    // https://developers.yubico.com/PKI/ — check its fingerprint against the
    // one Yubico publishes. Empty refuses every issue.
    'attestation_roots' => '/etc/lintune/attestation-roots.pem',
    // Public half of the portal's one-time password key; see
    //   lintune-admin otp-keypair
    // Empty means keys are issued without their one-time password slot.
    'portal_otp_public_key' => '',
]);
