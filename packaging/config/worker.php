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
    // The session recorder's directory, where the worker finds finished sessions.
    'recordings_dir' => '/var/lib/lintune-recorder/io',
    // The same notification key as in console.php.
    'notify_key' => '',
    // Advisory data. Each feed is an https:// address or, for an installation
    // without internet access, a local file kept up to date by hand. Leave a
    // feed out to use its default (Advisories::FEEDS).
    'advisories' => [
        'dir' => '/var/lib/lintune/advisories',
        // 'osv' => 'https://security-metadata.canonical.com/osv/osv-all.tar.xz',
        // 'kev' => 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
        // 'epss' => 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz',
        // 'lifecycle' => 'https://endoflife.date/api/',
    ],
]);
