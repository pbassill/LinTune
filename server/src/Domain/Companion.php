<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\HttpError;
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

    /** Answers a system's requests and returns its people's offers. */
    public static function sync(PDO $db, array $system, array $body): array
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
        return ['results' => (object) $results, 'offers' => (object) self::offers($db, $system)];
    }

    private static function answer(PDO $db, array $system, array $r): array
    {
        $refuse = fn(string $why) => ['outcome' => 'refused', 'detail' => $why, 'at' => gmdate('Y-m-d\TH:i:s\Z')];
        $user = $r['user'] ?? null;
        $kind = $r['kind'] ?? null;
        $app = $r['application_id'] ?? null;
        if (!is_string($user) || !preg_match('/^[a-z_][a-z0-9_-]{0,31}$/', $user) || !in_array($kind, ['install', 'remove'], true)
            || !is_string($app) || !preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/', $app)) {
            return $refuse('The request could not be read.');
        }
        if ($system['status'] !== 'active') {
            return $refuse('This computer is not active in LinTune.');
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
