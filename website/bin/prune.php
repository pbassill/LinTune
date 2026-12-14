#!/usr/bin/env php
<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Deletes addresses never confirmed within seven days, and request counts
// older than a day. The site does this itself whenever someone asks to
// join; this script is for a crontab, should the list be quiet for a while.

declare(strict_types=1);

require dirname(__DIR__) . '/src/Site.php';

use LinTuneSite\Site;

[$pending, $counts] = Site::prune();
fwrite(STDOUT, "deleted {$pending} unconfirmed addresses and {$counts} request counts\n");
