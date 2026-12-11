<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Core;

use PDO;

/**
 * The append-only audit record. Each entry carries the SHA-256 of the entry
 * before it, so that removal or alteration of any entry is evident. The
 * application accounts hold INSERT and SELECT on audit_log and nothing more.
 */
final class Audit
{
    public const GENESIS = '0000000000000000000000000000000000000000000000000000000000000000';

    /**
     * The detail column is JSON, which MySQL stores in its own key order, so
     * the hash is taken over a canonical form: keys sorted at every level and
     * an empty detail written as an object.
     */
    public static function canonicalDetail(mixed $d): object|array
    {
        if (is_string($d)) {
            $d = json_decode($d, true, 32, JSON_THROW_ON_ERROR);
        }
        $sort = function (mixed $v) use (&$sort): mixed {
            if (!is_array($v)) {
                return $v;
            }
            if (array_is_list($v)) {
                return array_map($sort, $v);
            }
            ksort($v, SORT_STRING);
            return array_map($sort, $v);
        };
        $d = $sort(is_array($d) ? $d : []);
        return $d === [] ? new \stdClass() : $d;
    }

    public static function canonical(array $e): string
    {
        return Util::json([
            'seq' => (int) $e['seq'], 'tenant_id' => $e['tenant_id'], 'at' => $e['at'],
            'actor_type' => $e['actor_type'], 'actor_id' => $e['actor_id'], 'actor_name' => $e['actor_name'],
            'action' => $e['action'], 'target_type' => $e['target_type'], 'target_id' => $e['target_id'],
            'detail' => self::canonicalDetail($e['detail']),
            'ip' => $e['ip'], 'prev_hash' => $e['prev_hash'],
        ]);
    }

    /**
     * Appends an entry. Must be called inside the caller's transaction, if
     * any, so that the entry is written together with the change it records.
     */
    public static function record(PDO $db, ?string $tenantId, string $actorType, string $actorId, string $actorName,
        string $action, string $targetType, string $targetId, array $detail = [], string $ip = ''): void
    {
        $own = !$db->inTransaction();
        if ($own) {
            $db->beginTransaction();
        }
        try {
            $head = $db->query('SELECT seq, hash FROM audit_head WHERE id = 1 FOR UPDATE')->fetch();
            $e = [
                'seq' => (int) $head['seq'] + 1, 'tenant_id' => $tenantId, 'at' => Util::sql(),
                'actor_type' => $actorType, 'actor_id' => $actorId, 'actor_name' => $actorName,
                'action' => $action, 'target_type' => $targetType, 'target_id' => $targetId,
                'detail' => $detail, 'ip' => $ip, 'prev_hash' => $head['hash'],
            ];
            $hash = hash('sha256', self::canonical($e));
            $db->prepare('INSERT INTO audit_log (seq, tenant_id, at, actor_type, actor_id, actor_name, action, target_type, target_id, detail, ip, prev_hash, hash)
                          VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)')
               ->execute([$e['seq'], $tenantId, $e['at'], $actorType, $actorId, $actorName, $action, $targetType, $targetId,
                          Util::json(self::canonicalDetail($detail)), $ip, $e['prev_hash'], $hash]);
            $db->prepare('UPDATE audit_head SET seq = ?, hash = ? WHERE id = 1')->execute([$e['seq'], $hash]);
            if ($own) {
                $db->commit();
            }
        } catch (\Throwable $t) {
            if ($own && $db->inTransaction()) {
                $db->rollBack();
            }
            throw $t;
        }
    }

    /**
     * Walks the whole chain. Returns [true, count] or [false, seq of the first
     * entry that does not fit].
     */
    public static function verify(PDO $db): array
    {
        $prev = self::GENESIS;
        $expect = 1;
        $stmt = $db->query('SELECT * FROM audit_log ORDER BY seq');
        while ($row = $stmt->fetch()) {
            if ((int) $row['seq'] !== $expect || $row['prev_hash'] !== $prev
                || !hash_equals($row['hash'], hash('sha256', self::canonical($row)))) {
                return [false, (int) $row['seq']];
            }
            $prev = $row['hash'];
            $expect++;
        }
        $head = $db->query('SELECT seq, hash FROM audit_head WHERE id = 1')->fetch();
        if ((int) $head['seq'] !== $expect - 1 || $head['hash'] !== $prev) {
            return [false, $expect];
        }
        return [true, $expect - 1];
    }
}
