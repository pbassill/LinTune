<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\HttpError;
use LinTune\Core\SecretBox;
use LinTune\Core\Signer;
use LinTune\Core\Util;
use PDO;

/**
 * The break-glass account and its escrow, LinTune's equivalent of Windows
 * LAPS.
 *
 * Each system makes its own break-glass password and seals it to the
 * tenant's escrow key, whose private half only the signing service holds;
 * neither the console, the database nor the worker can open a deposit.
 * Retrieving one takes a reason, a second global administrator's approval,
 * and a one-time key made for the retrieval: the worker asks the signer to
 * open the deposit and seal it again to that key, and the console shows the
 * password once, to the administrator who asked. Every retrieval raises an
 * alert, and the password is changed a few hours later; so is it after any
 * login with the account.
 */
final class Breakglass
{
    public const NAME = 'breakglass';

    public function __construct(private PDO $db, private string $tenantId)
    {
    }

    /** Stores a deposit from an agent. Called by the agent API. */
    public static function deposit(PDO $db, array $system, array $in): void
    {
        $sealed = (string) ($in['sealed'] ?? '');
        $raw = base64_decode($sealed, true);
        $rotation = $in['rotation'] ?? null;
        $at = (string) ($in['created_at'] ?? '');
        $made = false;
        if (preg_match('/^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d{1,9})?(Z|[+-]\d\d:\d\d)$/', $at, $m)) {
            $made = new \DateTimeImmutable($m[1] . substr($m[2] ?? '', 0, 7) . $m[3]);
        }
        if (($in['kind'] ?? '') !== 'breakglass' || $raw === false || strlen($raw) < 48 || strlen($raw) > 512 || !is_int($rotation) || $rotation < 1 || $made === false) {
            throw new HttpError(400, 'Malformed escrow deposit.');
        }
        // An agent that did not hear the answer sends the same deposit again; keep it once.
        $madeAt = Util::sql($made->setTimezone(new \DateTimeZone('UTC')));
        $seen = $db->prepare('SELECT 1 FROM breakglass_escrow WHERE system_id = ? AND rotation = ? AND made_at = ?');
        $seen->execute([$system['id'], $rotation, $madeAt]);
        if ($seen->fetchColumn()) {
            return;
        }
        $db->prepare('INSERT INTO breakglass_escrow (system_id, rotation, sealed, made_at, deposited_at) VALUES (?,?,?,?,?)')
            ->execute([$system['id'], $rotation, $sealed, $madeAt, Util::sql()]);
        Audit::record($db, $system['tenant_id'], 'system', $system['id'], $system['hostname'] ?: $system['id'], 'breakglass.deposited', 'system', $system['id'],
            ['rotation' => $rotation]);
    }

    public function latest(string $systemId): ?array
    {
        $st = $this->db->prepare('SELECT e.* FROM breakglass_escrow e JOIN systems s ON s.id = e.system_id WHERE e.system_id = ? AND s.tenant_id = ? ORDER BY e.id DESC LIMIT 1');
        $st->execute([$systemId, $this->tenantId]);
        return $st->fetch() ?: null;
    }

    public function retrievals(?string $systemId = null, int $limit = 20): array
    {
        $sql = 'SELECT r.*, a.username AS requested_by_name, s.hostname FROM breakglass_retrievals r JOIN admins a ON a.id = r.requested_by
                JOIN systems s ON s.id = r.system_id WHERE r.tenant_id = ?';
        $args = [$this->tenantId];
        if ($systemId !== null) {
            $sql .= ' AND r.system_id = ?';
            $args[] = $systemId;
        }
        $st = $this->db->prepare($sql . ' ORDER BY r.requested_at DESC LIMIT ' . max(1, min($limit, 200)));
        $st->execute($args);
        return $st->fetchAll();
    }

    public function retrieval(string $id): array
    {
        if (!Util::isUuid($id)) {
            throw new HttpError(404, 'No such retrieval.');
        }
        $st = $this->db->prepare('SELECT r.*, s.hostname FROM breakglass_retrievals r JOIN systems s ON s.id = r.system_id WHERE r.id = ? AND r.tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        return $st->fetch() ?: throw new HttpError(404, 'No such retrieval.');
    }

    /**
     * Asks for a system's break-glass password. A one-time key is made for the
     * retrieval; its secret is kept encrypted for the console, and its public
     * half is what the signer will seal the password to.
     */
    public function request(array $actor, string $systemId, string $reason, string $ip): string
    {
        $reason = trim($reason);
        if (mb_strlen($reason) < 10 || mb_strlen($reason) > 300) {
            throw new HttpError(400, 'Say why the break-glass password is needed, in 10 to 300 characters. The reason is kept with the audit record.');
        }
        $e = $this->latest($systemId) ?? throw new HttpError(409, 'This system has not deposited a break-glass password yet.');
        $pending = $this->db->prepare("SELECT COUNT(*) FROM breakglass_retrievals WHERE system_id = ? AND state IN ('pending','approved','ready')");
        $pending->execute([$systemId]);
        if ((int) $pending->fetchColumn() > 0) {
            throw new HttpError(409, 'A retrieval for this system is already under way.');
        }
        $pair = sodium_crypto_box_keypair();
        $id = Util::uuid();
        $this->db->beginTransaction(); // Access::request joins it
        $this->db->prepare("INSERT INTO breakglass_retrievals (id, tenant_id, system_id, escrow_id, reason, state, requested_by, recipient_public, recipient_secret_enc, requested_at)
                            VALUES (?,?,?,?,?, 'pending', ?,?,?,?)")
            ->execute([$id, $this->tenantId, $systemId, $e['id'], $reason, $actor['id'], base64_encode(sodium_crypto_box_publickey($pair)),
                       SecretBox::seal(sodium_crypto_box_secretkey($pair)), Util::sql()]);
        sodium_memzero($pair);
        $s = (new Estate($this->db, $this->tenantId))->system($systemId);
        (new Access($this->db, $this->tenantId))->request($actor, 'breakglass_retrieval', ['retrieval_id' => $id],
            'Retrieve the break-glass password of ' . ($s['hostname'] ?: $systemId) . ': ' . $reason, $ip);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'breakglass.requested', 'system', $systemId, ['reason' => $reason], $ip);
        $this->db->commit();
        return $id;
    }

    /** Called on approval: the worker takes it from here. */
    public function approve(string $retrievalId): void
    {
        $this->db->prepare("UPDATE breakglass_retrievals SET state = 'approved', approved_at = ? WHERE id = ? AND tenant_id = ? AND state = 'pending'")
            ->execute([Util::sql(), $retrievalId, $this->tenantId]);
    }

    public function reject(string $retrievalId): void
    {
        $this->db->prepare("UPDATE breakglass_retrievals SET state = 'rejected', recipient_secret_enc = NULL WHERE id = ? AND tenant_id = ? AND state = 'pending'")
            ->execute([$retrievalId, $this->tenantId]);
    }

    /** Has the signer open approved retrievals for their one-time keys. Run by the worker. */
    public static function process(PDO $db, Signer $signer): int
    {
        $st = $db->query("SELECT r.id, r.tenant_id, r.recipient_public, r.system_id, e.sealed, t.slug FROM breakglass_retrievals r JOIN breakglass_escrow e ON e.id = r.escrow_id
                          JOIN tenants t ON t.id = r.tenant_id WHERE r.state = 'approved' LIMIT 20");
        $n = 0;
        foreach ($st->fetchAll() as $r) {
            try {
                $out = $signer->escrowOpen($r['slug'], $r['sealed'], $r['recipient_public'], 'retrieval-' . $r['id']);
                $db->prepare("UPDATE breakglass_retrievals SET state = 'ready', sealed_result = ? WHERE id = ? AND state = 'approved'")
                    ->execute([(string) $out['sealed'], $r['id']]);
                (new Events($db))->raise($r['tenant_id'], 'breakglass.retrieved', 'critical', 'system', $r['system_id'],
                    'A break-glass password was released for retrieval; it will be changed after use');
                $n++;
            } catch (\Throwable $t) {
                $db->prepare("UPDATE breakglass_retrievals SET state = 'failed', detail = ?, recipient_secret_enc = NULL WHERE id = ?")
                    ->execute([mb_substr($t->getMessage(), 0, 300), $r['id']]);
            }
        }
        return $n;
    }

    /**
     * Shows the password once, to the administrator who asked, and schedules
     * its rotation.
     */
    public function collect(array $actor, string $retrievalId, string $ip): array
    {
        $this->db->beginTransaction();
        $st = $this->db->prepare("SELECT r.*, s.hostname FROM breakglass_retrievals r JOIN systems s ON s.id = r.system_id WHERE r.id = ? AND r.tenant_id = ? FOR UPDATE");
        $st->execute([$retrievalId, $this->tenantId]);
        $r = $st->fetch() ?: throw new HttpError(404, 'No such retrieval.');
        if ($r['requested_by'] !== $actor['id']) {
            $this->db->rollBack();
            throw new HttpError(403, 'Only the administrator who asked can collect this password.');
        }
        if ($r['state'] !== 'ready') {
            $this->db->rollBack();
            throw new HttpError(409, match ($r['state']) {
                'pending' => 'This retrieval is waiting for a second administrator’s approval.',
                'approved' => 'The signing service is opening it. Reload this page in a few seconds.',
                'collected' => 'This password has already been shown, once, and cannot be shown again.',
                default => 'This retrieval did not go ahead.',
            });
        }
        $secret = SecretBox::open((string) $r['recipient_secret_enc']);
        $pair = sodium_crypto_box_keypair_from_secretkey_and_publickey($secret, base64_decode($r['recipient_public']));
        $password = sodium_crypto_box_seal_open(base64_decode((string) $r['sealed_result']), $pair);
        sodium_memzero($secret);
        sodium_memzero($pair);
        if ($password === false) {
            $this->db->rollBack();
            throw new HttpError(500, 'The password could not be opened.');
        }
        $hours = (int) $this->db->query('SELECT breakglass_rotate_hours FROM tenants WHERE id = ' . $this->db->quote($this->tenantId))->fetchColumn();
        $this->db->prepare("UPDATE breakglass_retrievals SET state = 'collected', collected_at = ?, recipient_secret_enc = NULL, sealed_result = NULL, rotate_at = ? WHERE id = ?")
            ->execute([Util::sql(), Util::sql(Util::now()->modify('+' . max(1, $hours) . ' hours')), $retrievalId]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'breakglass.collected', 'system', $r['system_id'],
            ['retrieval' => $retrievalId, 'rotates_in_hours' => $hours], $ip);
        $this->db->commit();
        return ['password' => $password, 'hostname' => $r['hostname'], 'hours' => $hours];
    }

    /**
     * Rotates passwords whose retrieval's grace has passed, and those of
     * systems where the account has been used since it was last rotated.
     * Run by the worker; returns the systems rotated.
     */
    public static function rotateDue(PDO $db, string $tenantId): int
    {
        $due = $db->prepare('SELECT id, system_id FROM breakglass_retrievals WHERE tenant_id = ? AND rotate_at IS NOT NULL AND rotate_at <= ? AND rotated_at IS NULL');
        $due->execute([$tenantId, Util::sql()]);
        $n = 0;
        foreach ($due->fetchAll() as $r) {
            $db->beginTransaction();
            $db->prepare("UPDATE systems SET breakglass_rotation = breakglass_rotation + 1, desired_generation = desired_generation + 1 WHERE id = ? AND status = 'active'")
                ->execute([$r['system_id']]);
            $db->prepare('UPDATE breakglass_retrievals SET rotated_at = ? WHERE id = ?')->execute([Util::sql(), $r['id']]);
            Audit::record($db, $tenantId, 'system', 'lintune-worker', 'lintune-worker', 'breakglass.rotation_ordered', 'system', $r['system_id'], ['after' => 'retrieval']);
            $db->commit();
            $n++;
        }
        return $n;
    }

    /** Called when the agents report a login with the account: alert, and rotate. */
    public static function used(PDO $db, array $system, string $at): void
    {
        $db->beginTransaction();
        $db->prepare("UPDATE systems SET breakglass_last_login = ?, breakglass_rotation = breakglass_rotation + 1, desired_generation = desired_generation + 1 WHERE id = ?")
            ->execute([$at, $system['id']]);
        Audit::record($db, $system['tenant_id'], 'system', 'lintune-worker', 'lintune-worker', 'breakglass.used', 'system', $system['id'], ['at' => $at]);
        $db->commit();
        (new Events($db))->raise($system['tenant_id'], 'breakglass.used', 'critical', 'system', $system['id'],
            ($system['hostname'] ?: $system['id']) . ': the break-glass account was used at ' . substr($at, 0, 16) . ' UTC; its password is being changed');
    }
}
