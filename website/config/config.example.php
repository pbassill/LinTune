<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Configuration for www.lintune.com. Install as config/config.php in the
// site's own directory (/var/www/sites/lintune.com/config/config.php), beside
// public/ and never inside it, owned by root, group www-data, mode 0640. It
// holds the database password and the secret; the site refuses to start if
// it is under public/ or readable by everyone.

return [
    'base_url' => 'https://www.lintune.com',
    'github' => 'https://github.com/pbassill/LinTune',
    'db' => [
        'dsn' => 'mysql:unix_socket=/run/mysqld/mysqld.sock;dbname=lintune_site;charset=utf8mb4',
        'user' => 'lintune_site',
        'password' => 'CHANGE-ME',
    ],
    // 64 hexadecimal characters: openssl rand -hex 32. It signs form tokens
    // and the links to leave the list; changing it breaks links already sent.
    'secret' => 'CHANGE-ME-TO-64-HEX-CHARACTERS',
    'mail' => [
        'from' => 'LinTune <hello@lintune.com>',
        'envelope' => 'bounces@lintune.com',
        // 'sendmail' hands messages to the local mail system. 'file:/path'
        // writes them to a directory instead, for development; use one within
        // the site's directory, such as /var/www/sites/lintune.com/var/mail.
        'transport' => 'sendmail',
    ],
    // The controller of the mailing list, shown on the privacy page.
    'operator' => [
        'name' => 'UK Cyber Defence Ltd',
        'company' => 'registered in England and Wales, company number 16199391',
        'ico' => 'ZC010849',
        'address' => '',
        'email' => 'privacy@lintune.com',
    ],
];
