<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Settings shared by every part of the LinTune server. Install as
// /etc/lintune/common.php, owned by root, mode 0644. It holds no secrets:
// each part's own file (console.php, agent.php, worker.php, admin.php) adds
// that part's database account and nothing else, and is readable only by the
// account that runs that part.

declare(strict_types=1);

return [
    // Public addresses. The agent address is the one placed in enrolment tokens.
    'console_url' => 'https://lintune.example.org:8443',
    'agent_url'   => 'https://agent.lintune.example.org',
    // The self-service portal's address, which the desktop companion shows
    // people when they have something to confirm there.
    'portal_url'  => 'https://portal.lintune.example.org',
    // The organisation pre-filled on the sign-in form, if there is only one.
    'default_tenant' => '',
    // Fingerprint of the active root, from roots.json after the key ceremony.
    'root_fingerprint' => '',

    'valkey' => ['socket' => '/run/valkey/valkey-server.sock', 'prefix' => 'lt:'],
    'signer_socket' => '/run/lintune/signer.sock',
    // The support relay's public name and port, which agents and sysadmins
    // connect to. Use the agent address's name, whose certificate the relay
    // presents.
    'support_relay' => 'agent.lintune.example.org:8446',
    // The session recorder's name and port, which systems in a recorded group
    // send what is done through sudo to. Use a name its certificate carries.
    // Leave empty where no recorder is installed.
    'recorder' => '',
    // How many days recordings are kept.
    'recording_retention_days' => 365,

    // Email notifications are sent by SMTP to this relay. A relay other than
    // this machine must offer STARTTLS.
    'notifications' => ['from' => '', 'smtp_host' => '127.0.0.1', 'smtp_port' => 25],

    'session_idle' => 1800,
    'session_absolute' => 28800,
    // Addresses of reverse proxies whose X-Forwarded-For header is believed.
    'trusted_proxies' => [],
];
