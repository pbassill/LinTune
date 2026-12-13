#!/usr/bin/env php
<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Deletes addresses never confirmed within seven days, and request counts
// older than a day. Run daily by lintune-website-prune.timer.

declare(strict_types=1);

require dirname(__DIR__) . '/src/Site.php';

use LinTuneSite\Site;

$db = Site::db();
$st = $db->prepare("DELETE FROM subscribers WHERE state = 'pending' AND token_at < ?");
$st->execute([gmdate('Y-m-d H:i:s', time() - Site::CONFIRM_DAYS * 86400)]);
$pending = $st->rowCount();
$st = $db->prepare('DELETE FROM rate_events WHERE at < ?');
$st->execute([gmdate('Y-m-d H:i:s', time() - 86400)]);
fwrite(STDOUT, "deleted {$pending} unconfirmed addresses and {$st->rowCount()} request counts\n");
