<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\HttpError;
use LinTune\Core\Util;
use PDO;

/**
 * Events: conditions that someone may need to know about. An event is open
 * while its condition lasts and is cleared when it ends. The same condition
 * on the same subject is one event however often it is seen, with a count.
 */
final class Events
{
    public const TYPES = [
        'system.silent' => 'A system has stopped checking in',
        'system.pending' => 'A system is waiting for approval',
        'system.refused' => 'An agent refused its manifest',
        'keycert.expiring' => 'A tenant\'s signing key certificate is near expiry',
        'audit.chain_broken' => 'The audit record has been altered',
        'backup.stale' => 'No recent backup',
        'drill.failed' => 'The latest restore drill failed',
        'drill.stale' => 'No recent successful restore drill',
        'identity.foreign_privilege' => 'A system has privilege that LinTune did not grant',
        'identity.unmanaged_accounts' => 'A system has login accounts that LinTune does not manage',
        'identity.no_admin' => 'Root and SSH are still open on a system, as nobody can administer it yet',
        'breakglass.retrieved' => 'A break-glass password was released',
        'breakglass.used' => 'The break-glass account was used',
        'login_bypass.granted' => 'Someone may sign in without their security key',
        'security_key.vulnerable' => 'Issued security keys have firmware with a published flaw',
        'security_key.unattested' => 'Issued security keys have not proved they are genuine',
        'security_key.enrolment_rejected' => 'A security key enrolled on a computer was not confirmed by its person',
        'help.requested' => 'Someone has asked for help from their computer',
        'patching.halted' => 'A snapshot did not pass the health gate',
        'patching.failing' => 'A system has failed to patch on consecutive days',
        'patching.restart_overdue' => 'A system is overdue a restart for its updates',
        'application.rollout_halted' => 'A staged application rollout was halted',
        'config.failed' => 'Settings could not be applied on a system',
        'config.drift' => 'The configuration of a system was changed by hand',
        'config.reverted' => 'A configuration change was reversed because the system could not check in',
        'config.exception_expiring' => 'An exception to a standard configuration ends within a week',
        'disk.unencrypted' => 'A filesystem that policy says must be encrypted is not',
        'disk.no_escrow' => 'An encrypted volume has no recovery key in escrow',
        'disk.failed' => 'Disk encryption could not be managed on a volume',
        'disk.recovery_broken' => 'A recovery key in escrow stopped opening its volume',
        'disk.tpm_withdrawn' => 'TPM unlocking was withdrawn from a system out of contact',
        'disk.recovery_retrieved' => 'A disk recovery key was released for retrieval',
        'appconfig.failed' => 'An application\'s configuration could not be applied on a system',
        'appconfig.drift' => 'An application\'s configuration was changed by hand',
        'manifest.refused' => 'The signing service refused a system\'s manifest',
        'vulnerability.overdue' => 'A system has fixes outstanding beyond the time allowed',
        'vulnerability.advisory' => 'A new advisory of high severity, or newly known to be exploited, affects systems',
        'support.ending' => 'A system runs software whose support ends within 90 days',
        'support.ended' => 'A system runs software that is no longer supported',
        'test' => 'Test notification',
    ];
    public const SEVERITIES = ['info' => 0, 'warning' => 1, 'critical' => 2];

    public function __construct(private PDO $db)
    {
    }

    private static function openKey(string $tenant, string $type, string $subjectType, string $subjectId): string
    {
        return substr($tenant . '|' . $type . '|' . $subjectType . '|' . $subjectId, 0, 200);
    }

    /** Opens the event, or counts another occurrence of it while it stays open. */
    public function raise(string $tenant, string $type, string $severity, string $subjectType, string $subjectId, string $summary, array $detail = []): void
    {
        $now = Util::sql();
        $this->db->prepare('INSERT INTO events (tenant_id, type, severity, subject_type, subject_id, summary, detail, first_at, last_at, open_key)
                            VALUES (?,?,?,?,?,?,?,?,?,?)
                            ON DUPLICATE KEY UPDATE occurrences = occurrences + 1, last_at = VALUES(last_at), severity = VALUES(severity),
                                                    summary = VALUES(summary), detail = VALUES(detail)')
            ->execute([$tenant, $type, $severity, $subjectType, $subjectId, mb_substr($summary, 0, 500), Util::json((object) $detail), $now, $now,
                       self::openKey($tenant, $type, $subjectType, $subjectId)]);
    }

    /**
     * Clears every open event of a type in a tenant whose subject is not in
     * the list of subjects still in that condition.
     */
    public function clearExcept(string $tenant, string $type, array $stillOpen): int
    {
        $sql = "UPDATE events SET state = 'cleared', cleared_at = ?, open_key = NULL WHERE tenant_id = ? AND type = ? AND state = 'open'";
        $args = [Util::sql(), $tenant, $type];
        if ($stillOpen !== []) {
            $sql .= ' AND subject_id NOT IN (' . implode(',', array_fill(0, count($stillOpen), '?')) . ')';
            array_push($args, ...array_values($stillOpen));
        }
        $st = $this->db->prepare($sql);
        $st->execute($args);
        return $st->rowCount();
    }

    public function list(string $tenant, string $state = 'open', int $limit = 200): array
    {
        $st = $this->db->prepare('SELECT e.*, a.username AS ack_by FROM events e LEFT JOIN admins a ON a.id = e.acknowledged_by
                                  WHERE e.tenant_id = ? AND e.state = ? ORDER BY FIELD(e.severity, \'critical\', \'warning\', \'info\'), e.last_at DESC LIMIT ' . max(1, min($limit, 1000)));
        $st->execute([$tenant, $state === 'cleared' ? 'cleared' : 'open']);
        return $st->fetchAll();
    }

    public function openCounts(string $tenant): array
    {
        $st = $this->db->prepare("SELECT severity, COUNT(*) FROM events WHERE tenant_id = ? AND state = 'open' AND acknowledged_at IS NULL GROUP BY severity");
        $st->execute([$tenant]);
        return $st->fetchAll(PDO::FETCH_KEY_PAIR) + ['info' => 0, 'warning' => 0, 'critical' => 0];
    }

    public function acknowledge(array $actor, int $id, string $ip): void
    {
        $this->db->beginTransaction();
        $st = $this->db->prepare("UPDATE events SET acknowledged_at = ?, acknowledged_by = ? WHERE id = ? AND tenant_id = ? AND acknowledged_at IS NULL");
        $st->execute([Util::sql(), $actor['id'], $id, $actor['tenant_id']]);
        if ($st->rowCount() === 0) {
            $this->db->rollBack();
            throw new HttpError(404, 'No such unacknowledged alert.');
        }
        Audit::record($this->db, $actor['tenant_id'], 'admin', $actor['id'], $actor['username'], 'event.acknowledged', 'event', (string) $id, [], $ip);
        $this->db->commit();
    }
}
