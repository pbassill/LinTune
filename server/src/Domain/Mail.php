<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Util;
use PDO;

/**
 * Mail to people, as distinct from alerts to the operations team: notices
 * that their password was changed, their sign-in reset, or their access
 * withdrawn. The console and the portal only queue it; the worker sends it,
 * so that neither web-facing part needs to reach the mail relay.
 */
final class Mail
{
    /** With the wait doubling from one minute, ten attempts span about seventeen hours. */
    public const MAX_ATTEMPTS = 10;

    public static function queue(PDO $db, string $to, string $subject, string $body): void
    {
        if (!filter_var($to, FILTER_VALIDATE_EMAIL)) {
            return;
        }
        $db->prepare('INSERT INTO mail_outbox (recipient, subject, body, created_at) VALUES (?,?,?,?)')
            ->execute([$to, mb_substr($subject, 0, 300), $body . "\n-- \nLinTune. All times are UTC.\n", Util::sql()]);
    }

    /** Sends what is queued; returns the number sent. Run by the worker. */
    public static function run(PDO $db, int $limit = 50): int
    {
        $st = $db->prepare("SELECT * FROM mail_outbox WHERE status = 'queued' AND (next_at IS NULL OR next_at <= UTC_TIMESTAMP(6)) ORDER BY id LIMIT " . max(1, min($limit, 500)));
        $st->execute();
        $sent = 0;
        foreach ($st->fetchAll() as $m) {
            try {
                Notifier::smtp($m['recipient'], $m['subject'], $m['body'], 'lintune-mail-' . $m['id']);
                $db->prepare("UPDATE mail_outbox SET status = 'sent', sent_at = ?, attempts = attempts + 1 WHERE id = ?")->execute([Util::sql(), $m['id']]);
                $sent++;
            } catch (\Throwable $t) {
                // MySQL applies the assignments in order, so the later ones see the new count.
                $db->prepare("UPDATE mail_outbox SET attempts = attempts + 1, last_error = ?, status = IF(attempts >= ?, 'failed', 'queued'),
                                     next_at = UTC_TIMESTAMP(6) + INTERVAL POW(2, attempts - 1) MINUTE WHERE id = ?")
                    ->execute([mb_substr($t->getMessage(), 0, 500), self::MAX_ATTEMPTS, $m['id']]);
            }
        }
        return $sent;
    }
}
