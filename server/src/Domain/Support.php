<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\Config;
use LinTune\Core\HttpError;
use LinTune\Core\Signer;
use LinTune\Core\Util;
use PDO;

/**
 * Remote support at the command line. An administrator opens a session on
 * a system, with a reason, for a limited time. The worker has the signing
 * service sign a grant for it; the system's agent takes the grant up at its
 * next check-in and connects out to the support relay; the sysadmin connects
 * to the relay from the other side with the code shown once, and their own
 * SSH connection, made with their security key and LinTune certificate,
 * passes through it to the system's SSH server. Every session is recorded:
 * who opened it, on which system, for whom, why, and when it was joined and
 * ended.
 */
final class Support
{
    public const AGENT_MIN = '0.13.0';
    public const MINUTES = [15, 30, 60, 120, 240];
    public const STATES = ['requested' => 'Being authorised', 'granted' => 'Waiting for the sysadmin', 'connected' => 'In progress',
        'ended' => 'Ended', 'expired' => 'Expired', 'failed' => 'Failed'];

    public function __construct(private PDO $db, private string $tenantId)
    {
    }

    public static function agentSupports(?string $v): bool
    {
        return $v !== null && $v !== '' && version_compare($v, self::AGENT_MIN, '>=');
    }

    /** The relay's public address, from common.php. */
    public static function relay(): ?string
    {
        $r = (string) Config::get('support_relay', '');
        return preg_match('/^[A-Za-z0-9.-]{1,253}:[0-9]{1,5}$/', $r) ? $r : null;
    }

    private function system(string $id): array
    {
        $st = $this->db->prepare('SELECT * FROM systems WHERE id = ? AND tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        $s = $st->fetch();
        if (!$s) {
            throw new HttpError(404, 'No such system.');
        }
        return $s;
    }

    /**
     * Opens a session. Returns its identifier and the code the sysadmin
     * connects with, which is shown once and kept only as a hash.
     */
    public function open(array $actor, string $systemId, array $in, string $ip): array
    {
        $s = $this->system($systemId);
        if ($s['status'] !== 'active') {
            throw new HttpError(409, 'Support sessions are opened on active systems.');
        }
        if (!self::agentSupports($s['agent_version'])) {
            throw new HttpError(409, 'This system\'s agent is older than ' . self::AGENT_MIN . ', which first offers remote support.');
        }
        $relay = self::relay();
        if ($relay === null) {
            throw new HttpError(409, 'The support relay is not configured: set support_relay in common.php to its public name and port.');
        }
        $reason = trim((string) ($in['reason'] ?? ''));
        if (mb_strlen($reason) < 3 || mb_strlen($reason) > 500 || preg_match('/[\x00-\x1f\x7f]/', $reason)) {
            throw new HttpError(400, 'Give the reason for the session, in a line of 3 to 500 characters.');
        }
        $person = trim((string) ($in['person'] ?? ''));
        if (mb_strlen($person) > 200 || preg_match('/[\x00-\x1f\x7f]/', $person)) {
            throw new HttpError(400, 'Whom the session is for is a line of up to 200 characters.');
        }
        $minutes = (int) ($in['minutes'] ?? 60);
        if (!in_array($minutes, self::MINUTES, true)) {
            throw new HttpError(400, 'Choose how long the session may last.');
        }
        $st = $this->db->prepare("SELECT 1 FROM support_sessions WHERE system_id = ? AND state IN ('requested','granted','connected') AND (not_after IS NULL OR not_after > ?)");
        $st->execute([$systemId, Util::sql()]);
        if ($st->fetchColumn() !== false) {
            throw new HttpError(409, 'A session is already open on this system. End it first.');
        }
        $id = Util::uuid();
        $agent = bin2hex(random_bytes(32));
        $client = bin2hex(random_bytes(32));
        $this->db->prepare('INSERT INTO support_sessions (id, tenant_id, system_id, kind, reason, person, opened_by, opened_by_name, minutes, relay, state,
                                agent_token, agent_token_sha256, client_token_sha256, requested_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
            ->execute([$id, $this->tenantId, $systemId, 'ssh', $reason, $person, $actor['id'], $actor['username'], $minutes, $relay, 'requested',
                       $agent, hash('sha256', $agent), hash('sha256', $client), Util::sql()]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'support.opened', 'system', $systemId,
            ['session' => $id, 'kind' => 'ssh', 'reason' => $reason, 'person' => $person, 'minutes' => $minutes], $ip);
        return [$id, $id . '.' . $client];
    }

    public function end(array $actor, string $id, string $ip): string
    {
        $r = $this->session($id);
        if (in_array($r['state'], ['requested', 'granted', 'connected'], true)) {
            $this->db->prepare("UPDATE support_sessions SET state = 'ended', ended_at = ?, ended_by = ?, agent_token = NULL WHERE id = ?")
                ->execute([Util::sql(), $actor['username'], $id]);
            Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'support.ended', 'system', $r['system_id'],
                ['session' => $id, 'by' => 'administrator'], $ip);
        }
        return $r['system_id'];
    }

    public function session(string $id): array
    {
        $st = $this->db->prepare('SELECT x.*, s.hostname FROM support_sessions x JOIN systems s ON s.id = x.system_id WHERE x.id = ? AND x.tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        $r = $st->fetch();
        if (!$r) {
            throw new HttpError(404, 'No such session.');
        }
        unset($r['agent_token']);
        return $r;
    }

    public function sessions(?string $systemId = null, int $limit = 50): array
    {
        $st = $this->db->prepare('SELECT x.id, x.system_id, x.kind, x.reason, x.person, x.opened_by_name, x.minutes, x.relay, x.state, x.requested_at, x.granted_at,
                                         x.connected_at, x.ended_at, x.not_after, x.ended_by, x.bytes_to_system, x.bytes_from_system, x.detail, s.hostname
                                    FROM support_sessions x JOIN systems s ON s.id = x.system_id
                                   WHERE x.tenant_id = ?' . ($systemId !== null ? ' AND x.system_id = ?' : '') . ' ORDER BY x.requested_at DESC LIMIT ' . max(1, min($limit, 500)));
        $st->execute($systemId !== null ? [$this->tenantId, $systemId] : [$this->tenantId]);
        return $st->fetchAll();
    }

    /** How long a session lasted, in words. */
    public static function duration(array $r): string
    {
        if ($r['connected_at'] === null) {
            return '';
        }
        $end = $r['ended_at'] ?? ($r['state'] === 'connected' ? Util::sql() : $r['not_after']);
        $secs = max(0, Util::fromSql((string) $end)->getTimestamp() - Util::fromSql((string) $r['connected_at'])->getTimestamp());
        return $secs < 60 ? $secs . ' s' : intdiv($secs, 60) . ' min';
    }

    // ------------------------------------------------------------- worker

    /**
     * Has the signing service sign a grant for each session asked for, and
     * closes those past their time. Returns the number granted.
     */
    public static function process(PDO $db, Signer $signer): int
    {
        $now = Util::now();
        $db->prepare("UPDATE support_sessions SET state = 'expired', agent_token = NULL, ended_at = COALESCE(ended_at, not_after)
                       WHERE state IN ('granted','connected') AND not_after <= ?")->execute([Util::sql()]);
        $db->prepare("UPDATE support_sessions SET state = 'failed', agent_token = NULL, detail = 'not authorised in time'
                       WHERE state = 'requested' AND requested_at < ?")->execute([Util::sql($now->modify('-15 minutes'))]);
        $st = $db->query("SELECT x.*, t.slug FROM support_sessions x JOIN tenants t ON t.id = x.tenant_id WHERE x.state = 'requested' LIMIT 50");
        $n = 0;
        foreach ($st->fetchAll() as $r) {
            $from = Util::now();
            $grant = ['tenant' => $r['slug'], 'system_id' => $r['system_id'], 'session_id' => $r['id'], 'kind' => $r['kind'], 'admin' => $r['opened_by_name'],
                'reason' => $r['reason'], 'relay' => $r['relay'], 'agent_token_sha256' => $r['agent_token_sha256'], 'client_token_sha256' => $r['client_token_sha256'],
                'not_before' => $from->format('Y-m-d\TH:i:s\Z'), 'not_after' => $from->modify('+' . (int) $r['minutes'] . ' minutes')->format('Y-m-d\TH:i:s\Z')];
            if ($r['person'] !== '') {
                $grant['person'] = $r['person'];
            }
            try {
                $signed = $signer->supportGrant($grant);
            } catch (\RuntimeException $e) {
                $db->prepare("UPDATE support_sessions SET state = 'failed', agent_token = NULL, detail = ? WHERE id = ?")
                    ->execute([mb_substr($e->getMessage(), 0, 500), $r['id']]);
                continue;
            }
            $db->prepare("UPDATE support_sessions SET state = 'granted', grant_json = ?, granted_at = ?, not_after = ? WHERE id = ? AND state = 'requested'")
                ->execute([Util::json($signed), Util::sql($from), Util::sql($from->modify('+' . (int) $r['minutes'] . ' minutes')), $r['id']]);
            $n++;
        }
        return $n;
    }

    // -------------------------------------------------------------- agents

    /** The sessions waiting for a system, for its heartbeat. */
    public static function waiting(PDO $db, string $systemId): array
    {
        $st = $db->prepare("SELECT id FROM support_sessions WHERE system_id = ? AND state = 'granted' AND accepted_at IS NULL AND not_after > ?");
        $st->execute([$systemId, Util::sql()]);
        return $st->fetchAll(PDO::FETCH_COLUMN);
    }

    /** What an agent reports about a session, and asks of it. */
    public static function agentEvent(PDO $db, array $system, string $id, array $in): array
    {
        $st = $db->prepare('SELECT * FROM support_sessions WHERE id = ? AND system_id = ?');
        $st->execute([$id, $system['id']]);
        $r = $st->fetch();
        if (!$r) {
            throw new HttpError(404, 'no such session for this system');
        }
        $now = Util::sql();
        $audit = fn(string $what, array $detail) => Audit::record($db, $r['tenant_id'], 'system', $system['id'], (string) ($system['hostname'] ?? ''), $what, 'system', $system['id'],
            ['session' => $id] + $detail, '');
        switch ((string) ($in['event'] ?? '')) {
            case 'accept':
                if ($r['state'] !== 'granted' || $r['agent_token'] === null || $r['grant_json'] === null) {
                    throw new HttpError(409, 'this session cannot be taken up');
                }
                $db->prepare('UPDATE support_sessions SET agent_token = NULL, accepted_at = ? WHERE id = ? AND agent_token IS NOT NULL')->execute([$now, $id]);
                return ['grant' => json_decode((string) $r['grant_json'], true), 'token' => $r['agent_token']];
            case 'connected':
                if ($r['state'] === 'granted') {
                    $db->prepare("UPDATE support_sessions SET state = 'connected', connected_at = ? WHERE id = ?")->execute([$now, $id]);
                    $audit('support.connected', []);
                }
                return ['state' => 'connected'];
            case 'ended':
                $in2 = fn(string $k) => is_int($in[$k] ?? null) && $in[$k] >= 0 ? $in[$k] : null;
                if (in_array($r['state'], ['granted', 'connected', 'ended', 'expired'], true)) {
                    $db->prepare("UPDATE support_sessions SET state = IF(state IN ('granted','connected'), 'ended', state), ended_at = COALESCE(ended_at, ?),
                                  ended_by = COALESCE(ended_by, 'a side closing'), bytes_to_system = ?, bytes_from_system = ? WHERE id = ?")
                        ->execute([$now, $in2('bytes_to_system'), $in2('bytes_from_system'), $id]);
                    $audit('support.closed', ['bytes_to_system' => $in2('bytes_to_system'), 'bytes_from_system' => $in2('bytes_from_system')]);
                }
                return ['state' => 'ended'];
            case 'failed':
                if (in_array($r['state'], ['granted', 'connected'], true)) {
                    $db->prepare("UPDATE support_sessions SET state = 'failed', ended_at = ?, detail = ? WHERE id = ?")
                        ->execute([$now, mb_substr((string) ($in['detail'] ?? ''), 0, 500), $id]);
                    $audit('support.failed', ['detail' => mb_substr((string) ($in['detail'] ?? ''), 0, 200)]);
                }
                return ['state' => 'failed'];
            case 'status':
                $state = $r['state'];
                if ($r['not_after'] !== null && Util::fromSql($r['not_after']) <= Util::now()) {
                    $state = 'expired';
                }
                return ['state' => $state];
        }
        throw new HttpError(400, 'unknown event');
    }
}
