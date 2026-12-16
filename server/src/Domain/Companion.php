<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\HttpError;
use LinTune\Core\Util;
use PDO;

/**
 * The desktop companion's exchange with the server, through the system's
 * fetcher. People ask on their own computer to install or remove an
 * application they are offered there, exactly as they can in the portal;
 * the server answers each request and sends back what each person on that
 * computer is offered.
 *
 * The system vouches for who asked: the companion's service learns the
 * person from the kernel. So a request is honoured only for a person with
 * an account on that system who is offered that application there, which
 * a system that lied could only use to install on itself what it may
 * already be given.
 */
final class Companion
{
    public const MAX_REQUESTS = 50;
    public const HELP_TOPICS = ['working' => 'Something is not working', 'software' => 'Software', 'access' => 'Access or passwords',
                                'device' => 'A device or accessory', 'other' => 'Something else'];
    public const HELP_MAX = 2000;
    /** How long a key enrolled from a computer waits for the portal. */
    public const ENROLMENT_HOURS = 2;
    public const ENROLMENTS_PENDING = 3;

    /** Answers a system's requests and returns its people's offers. */
    public static function sync(PDO $db, array $system, array $body, string $portal = ''): array
    {
        $requests = $body['requests'] ?? [];
        if (!is_array($requests) || !array_is_list($requests) || count($requests) > self::MAX_REQUESTS) {
            throw new HttpError(400, 'requests must be a list of at most ' . self::MAX_REQUESTS);
        }
        $results = [];
        foreach ($requests as $r) {
            if (!is_array($r) || !is_string($r['id'] ?? null) || !preg_match('/^[0-9a-f]{24}$/', $r['id'])) {
                continue; // nothing to answer it by
            }
            $results[$r['id']] = self::answer($db, $system, $r);
        }
        return ['results' => (object) $results, 'offers' => (object) self::offers($db, $system),
                'help' => (object) self::help($db, $system), 'keys' => (object) self::enrolments($db, $system),
                'portal' => str_starts_with($portal, 'https://') ? $portal : ''];
    }

    private static function answer(PDO $db, array $system, array $r): array
    {
        $refuse = fn(string $why) => ['outcome' => 'refused', 'detail' => $why, 'at' => gmdate('Y-m-d\TH:i:s\Z')];
        $user = $r['user'] ?? null;
        $kind = $r['kind'] ?? null;
        if (!is_string($user) || !preg_match('/^[a-z_][a-z0-9_-]{0,31}$/', $user) || !in_array($kind, ['install', 'remove', 'help', 'key', 'session'], true)) {
            return $refuse('The request could not be read.');
        }
        if ($system['status'] !== 'active') {
            return $refuse('This computer is not active in LinTune.');
        }
        if ($kind === 'help' || $kind === 'key' || $kind === 'session') {
            $person = self::personHere($db, $system, $user);
            if ($person === null) {
                return $refuse('LinTune does not know you as a person with an account on this computer.');
            }
            try {
                match ($kind) {
                    'help' => self::help_request($db, $system, $person, $r),
                    'key' => self::enrol($db, $system, $person, $r),
                    'session' => Sessions::record($db, $system, $person, $r['id'], $r['report'] ?? null),
                };
            } catch (HttpError $e) {
                return $refuse($e->getMessage());
            }
            return ['outcome' => 'accepted', 'at' => gmdate('Y-m-d\TH:i:s\Z')];
        }
        $app = $r['application_id'] ?? null;
        if (!is_string($app) || !preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/', $app)) {
            return $refuse('The request could not be read.');
        }
        $st = $db->prepare("SELECT id, tenant_id, username FROM users WHERE tenant_id = ? AND username = ? AND status = 'active' AND deleted_at IS NULL");
        $st->execute([$system['tenant_id'], $user]);
        $person = $st->fetch();
        if (!$person) {
            return $refuse('LinTune does not know you as a person with an account here.');
        }
        try {
            Applications::choose($db, $person, $system['id'], $app, $kind === 'install', '', 'companion');
        } catch (HttpError $e) {
            if ($db->inTransaction()) {
                $db->rollBack();
            }
            return $refuse($e->getMessage());
        }
        return ['outcome' => 'accepted', 'at' => gmdate('Y-m-d\TH:i:s\Z')];
    }

    /**
     * The person of that username with an account on the system: an active
     * person in a user group granted one of the system's groups.
     */
    public static function personHere(PDO $db, array $system, string $username): ?array
    {
        $groups = Identity::systemGroupsOf($db, $system['tenant_id'], $system['id'], (string) ($system['class'] ?? 'workstation'));
        if ($groups === []) {
            return null;
        }
        $st = $db->prepare("SELECT DISTINCT u.id, u.tenant_id, u.username FROM users u
                            JOIN user_group_members m ON m.user_id = u.id
                            JOIN grants g ON g.user_group_id = m.group_id AND g.tenant_id = u.tenant_id
                            WHERE u.tenant_id = ? AND u.username = ? AND u.kind = 'person' AND u.status = 'active' AND u.deleted_at IS NULL
                              AND g.system_group_id IN (" . implode(',', array_fill(0, count($groups), '?')) . ')');
        $st->execute([$system['tenant_id'], $username, ...$groups]);
        return $st->fetch() ?: null;
    }

    /** Records a request for help; sent twice, it is recorded once. */
    private static function help_request(PDO $db, array $system, array $person, array $r): void
    {
        $topic = $r['topic'] ?? null;
        $message = is_string($r['message'] ?? null) ? trim($r['message']) : '';
        if (!is_string($topic) || !isset(self::HELP_TOPICS[$topic])) {
            throw new HttpError(400, 'Choose what the request is about.');
        }
        if ($message === '' || !mb_check_encoding($message, 'UTF-8') || mb_strlen($message) > self::HELP_MAX
            || preg_match('/[\x00-\x08\x0B-\x1F\x7F]/', $message)) {
            throw new HttpError(400, 'The message could not be taken: say what you need in up to 2,000 characters.');
        }
        $now = Util::sql();
        $id = Util::uuid();
        $st = $db->prepare('INSERT IGNORE INTO help_requests (id, tenant_id, system_id, user_id, agent_ref, topic, message, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)');
        $st->execute([$id, $system['tenant_id'], $system['id'], $person['id'], $r['id'], $topic, $message, $now, $now]);
        if ($st->rowCount() === 1) {
            Audit::record($db, $system['tenant_id'], 'user', $person['id'], $person['username'], 'help.requested', 'help_request', $id,
                ['system' => $system['id'], 'topic' => $topic], '');
        }
    }

    /**
     * Keeps a security key's sign-in credential, enrolled on the computer,
     * until the person confirms it in the portal with the code the companion
     * showed them. Until then it counts nowhere.
     */
    private static function enrol(PDO $db, array $system, array $person, array $r): void
    {
        $code = $r['code'] ?? null;
        if (!is_string($code) || !preg_match('/^[ACDEFHJKMNPQRTUVWXY34679]{6}$/', $code) || !is_string($r['credential'] ?? null)) {
            throw new HttpError(400, 'The key’s enrolment could not be read.');
        }
        $creds = SecurityKeys::parseU2f($r['credential']);
        $line = implode(':', $creds);
        $hash = hash('sha256', $line);
        $known = $db->prepare('SELECT 1 FROM u2f_credentials WHERE credential_hash IN (' . implode(',', array_fill(0, count($creds), '?')) . ')');
        $known->execute(array_map(fn($c) => hash('sha256', $c), $creds));
        if ($known->fetchColumn()) {
            throw new HttpError(409, 'That key is already enrolled for signing in.');
        }
        $pending = $db->prepare("SELECT COUNT(*) FROM u2f_enrolments WHERE user_id = ? AND state = 'pending' AND expires_at > ?");
        $pending->execute([$person['id'], Util::sql()]);
        if ((int) $pending->fetchColumn() >= self::ENROLMENTS_PENDING) {
            throw new HttpError(429, 'You have enough keys waiting to be confirmed: confirm them in the portal first.');
        }
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        $id = Util::uuid();
        $st = $db->prepare('INSERT IGNORE INTO u2f_enrolments (id, tenant_id, user_id, system_id, hostname, agent_ref, credential, credential_hash, code, created_at, expires_at)
                            VALUES (?,?,?,?,?,?,?,?,?,?,?)');
        $st->execute([$id, $system['tenant_id'], $person['id'], $system['id'], mb_substr((string) ($system['hostname'] ?? ''), 0, 255), $r['id'], $line, $hash, $code,
                      $now->format('Y-m-d H:i:s.u'), $now->modify('+' . self::ENROLMENT_HOURS . ' hours')->format('Y-m-d H:i:s.u')]);
        if ($st->rowCount() === 1) {
            Audit::record($db, $system['tenant_id'], 'user', $person['id'], $person['username'], 'u2f.enrolment_started', 'user', $person['id'],
                ['system' => $system['id']], '');
        }
    }

    /** Each person's requests for help from this computer, in the last 30 days. */
    public static function help(PDO $db, array $system): array
    {
        $st = $db->prepare('SELECT h.agent_ref, h.topic, h.message, h.status, h.reply, h.replied_by_name, h.created_at, h.replied_at, u.username
                            FROM help_requests h JOIN users u ON u.id = h.user_id
                            WHERE h.system_id = ? AND h.created_at > ? ORDER BY h.created_at DESC');
        $st->execute([$system['id'], gmdate('Y-m-d H:i:s', time() - 30 * 86400)]);
        $out = [];
        foreach ($st->fetchAll() as $h) {
            if (count($out[$h['username']] ?? []) >= 20) {
                continue;
            }
            $item = ['id' => $h['agent_ref'], 'topic' => $h['topic'], 'message' => $h['message'], 'status' => $h['status'],
                     'created_at' => Util::iso($h['created_at'])];
            if ($h['reply'] !== null) {
                $item += ['reply' => $h['reply'], 'replied_by' => (string) $h['replied_by_name'], 'replied_at' => Util::iso($h['replied_at'])];
            }
            $out[$h['username']][] = $item;
        }
        return $out;
    }

    /** Keys enrolled from this computer in the last week, and their state. */
    public static function enrolments(PDO $db, array $system): array
    {
        $st = $db->prepare('SELECT e.agent_ref, e.code, e.state, e.created_at, e.expires_at, u.username FROM u2f_enrolments e JOIN users u ON u.id = e.user_id
                            WHERE e.system_id = ? AND e.created_at > ? ORDER BY e.created_at DESC');
        $st->execute([$system['id'], gmdate('Y-m-d H:i:s', time() - 7 * 86400)]);
        $out = [];
        foreach ($st->fetchAll() as $e) {
            $state = $e['state'] === 'pending' && $e['expires_at'] <= Util::sql() ? 'expired' : $e['state'];
            $out[$e['username']][] = ['id' => $e['agent_ref'], 'code' => $e['code'], 'state' => $state,
                                      'created_at' => Util::iso($e['created_at']), 'expires_at' => Util::iso($e['expires_at'])];
        }
        return $out;
    }

    /** What each person with an account on the system is offered there. */
    public static function offers(PDO $db, array $system): array
    {
        $st = $db->prepare('SELECT u.username, a.id, a.name, a.publisher, a.description, a.kind, i.state
                            FROM self_service o JOIN users u ON u.id = o.user_id JOIN applications a ON a.id = o.application_id
                            LEFT JOIN app_self_installs i ON i.user_id = o.user_id AND i.system_id = o.system_id AND i.application_id = o.application_id
                            WHERE o.system_id = ? AND o.tenant_id = ? ORDER BY u.username, a.name');
        $st->execute([$system['id'], $system['tenant_id']]);
        $out = [];
        foreach ($st->fetchAll() as $row) {
            $offer = ['id' => $row['id'], 'name' => $row['name']];
            foreach (['publisher', 'description', 'kind', 'state'] as $k) {
                if ((string) $row[$k] !== '') {
                    $offer[$k] = (string) $row[$k];
                }
            }
            $out[$row['username']][] = $offer;
        }
        return $out;
    }
}
