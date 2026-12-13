#!/usr/bin/env php
<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Sends one plain-text announcement to the confirmed addresses, each with
// its own link to leave the list and the headers that let mail programs
// offer one-click unsubscribe. Shows what it would send unless --send is
// given.
// Usage: bin/announce.php [--send] [--to=self|cloud|both] subject.txt body.txt
//   subject.txt holds one line; body.txt is the message, in plain text.

declare(strict_types=1);

require dirname(__DIR__) . '/src/Site.php';

use LinTuneSite\Site;

$send = false;
$to = null;
$files = [];
foreach (array_slice($argv, 1) as $a) {
    if ($a === '--send') {
        $send = true;
    } elseif (str_starts_with($a, '--to=') && isset(Site::INTERESTS[substr($a, 5)])) {
        $to = substr($a, 5);
    } else {
        $files[] = $a;
    }
}
if (count($files) !== 2 || !is_readable($files[0]) || !is_readable($files[1])) {
    fwrite(STDERR, "usage: announce.php [--send] [--to=self|cloud|both] subject.txt body.txt\n");
    exit(2);
}
$subject = trim((string) file_get_contents($files[0]));
$body = rtrim((string) file_get_contents($files[1])) . "\n";
if ($subject === '' || preg_match('/[\r\n]/', $subject) || mb_strlen($subject) > 150) {
    fwrite(STDERR, "the subject must be one line of at most 150 characters\n");
    exit(2);
}
$sql = "SELECT id, email FROM subscribers WHERE state = 'confirmed'";
$args = [];
if ($to !== null && $to !== 'both') {
    $sql .= " AND interest IN (?, 'both')";
    $args[] = $to;
}
$st = Site::db()->prepare($sql . ' ORDER BY id');
$st->execute($args);
$n = 0;
foreach ($st->fetchAll() as $r) {
    $leave = Site::leaveUrl((int) $r['id']);
    if ($send) {
        Site::mail($r['email'], $subject, $body . "\nYou are receiving this because you joined the LinTune mailing list. To leave it:\n" . $leave . "\n", $leave);
        usleep(200000); // five a second, gentle on the mail system
    }
    $n++;
}
fwrite(STDOUT, ($send ? 'sent to ' : 'would send to ') . $n . " addresses\n");
