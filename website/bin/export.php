#!/usr/bin/env php
<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Writes the confirmed addresses as CSV, each with its own link to leave the
// list, for whatever sends the announcement.
// Usage: bin/export.php [self|cloud|both] > list.csv
//   With an interest, includes those who chose it or chose both.

declare(strict_types=1);

require dirname(__DIR__) . '/src/Site.php';

use LinTuneSite\Site;

$want = $argv[1] ?? null;
if ($want !== null && !isset(Site::INTERESTS[$want])) {
    fwrite(STDERR, "usage: export.php [self|cloud|both]\n");
    exit(2);
}
$sql = "SELECT id, email, interest, confirmed_at FROM subscribers WHERE state = 'confirmed'";
$args = [];
if ($want !== null && $want !== 'both') {
    $sql .= " AND interest IN (?, 'both')";
    $args[] = $want;
}
$st = Site::db()->prepare($sql . ' ORDER BY id');
$st->execute($args);
$out = fopen('php://stdout', 'w');
fputcsv($out, ['email', 'interest', 'confirmed_at_utc', 'leave_url'], ',', '"', '');
foreach ($st as $r) {
    fputcsv($out, [$r['email'], $r['interest'], $r['confirmed_at'], Site::leaveUrl((int) $r['id'])], ',', '"', '');
}
