<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\HttpError;
use LinTune\Core\Util;
use PDO;

/**
 * Asset records and labels. An asset record registers a machine in advance by
 * its serial number, with the role group it belongs in and its primary user.
 * When a machine with that serial enrols, it is linked to the record and
 * placed in the role group without anyone acting.
 */
final class Assets
{
    public const LABEL_KEY = '/^[a-z][a-z0-9_.-]{0,62}$/';

    public function __construct(private PDO $db, private string $tenantId)
    {
    }

    public function all(): array
    {
        $st = $this->db->prepare('SELECT a.*, g.name AS group_name, s.hostname AS system_hostname, s.status AS system_status
                                  FROM assets a LEFT JOIN system_groups g ON g.id = a.role_group_id LEFT JOIN systems s ON s.id = a.system_id
                                  WHERE a.tenant_id = ? ORDER BY a.serial LIMIT 5000');
        $st->execute([$this->tenantId]);
        return $st->fetchAll();
    }

    public function forSystem(string $systemId): ?array
    {
        $st = $this->db->prepare('SELECT a.*, g.name AS group_name FROM assets a LEFT JOIN system_groups g ON g.id = a.role_group_id
                                  WHERE a.tenant_id = ? AND a.system_id = ?');
        $st->execute([$this->tenantId, $systemId]);
        return $st->fetch() ?: null;
    }

    private function staticGroupId(string $groupId): ?string
    {
        if ($groupId === '') {
            return null;
        }
        $st = $this->db->prepare("SELECT id FROM system_groups WHERE id = ? AND tenant_id = ? AND kind = 'static'");
        $st->execute([$groupId, $this->tenantId]);
        $id = $st->fetchColumn();
        if ($id === false) {
            throw new HttpError(400, 'A role must be one of your own groups.');
        }
        return $id;
    }

    private static function cleanSerial(string $serial): string
    {
        $serial = trim($serial);
        if ($serial === '' || mb_strlen($serial) > 128 || preg_match('/[\x00-\x1f]/', $serial)) {
            throw new HttpError(400, 'A serial number is required, up to 128 characters.');
        }
        return $serial;
    }

    public function create(array $actor, string $serial, string $groupId, string $hostname, string $user, string $notes, string $ip): string
    {
        $serial = self::cleanSerial($serial);
        $gid = $this->staticGroupId($groupId);
        $id = Util::uuid();
        $this->db->beginTransaction();
        try {
            $this->db->prepare('INSERT INTO assets (id, tenant_id, serial, hostname_hint, role_group_id, primary_user, notes, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?)')
                ->execute([$id, $this->tenantId, $serial, mb_substr(trim($hostname), 0, 255), $gid, mb_substr(trim($user), 0, 200), mb_substr(trim($notes), 0, 1000), $actor['id'], Util::sql()]);
        } catch (\PDOException) {
            $this->db->rollBack();
            throw new HttpError(409, 'An asset with serial ' . $serial . ' is already registered.');
        }
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'asset.created', 'asset', $id, ['serial' => $serial], $ip);
        $this->db->commit();
        return $id;
    }

    /**
     * Imports lines of "serial,role group name,primary user,hostname,notes".
     * Returns [created, list of problems by line]. Lines that fail are skipped;
     * the rest are imported.
     */
    public function import(array $actor, string $csv, string $ip): array
    {
        $groups = [];
        $st = $this->db->prepare("SELECT id, name FROM system_groups WHERE tenant_id = ? AND kind = 'static'");
        $st->execute([$this->tenantId]);
        foreach ($st as $g) {
            $groups[mb_strtolower($g['name'])] = $g['id'];
        }
        $created = 0;
        $problems = [];
        $lines = preg_split('/\r\n|\r|\n/', $csv);
        if (count($lines) > 5000) {
            throw new HttpError(413, 'Import at most 5,000 lines at a time.');
        }
        foreach ($lines as $n => $line) {
            if (trim($line) === '' || str_starts_with(ltrim($line), '#')) {
                continue;
            }
            $f = str_getcsv($line, ',', '"', '');
            if ($n === 0 && strtolower(trim($f[0] ?? '')) === 'serial') {
                continue;
            }
            $group = mb_strtolower(trim($f[1] ?? ''));
            if ($group !== '' && !isset($groups[$group])) {
                $problems[] = 'Line ' . ($n + 1) . ': no group called “' . trim($f[1]) . '”.';
                continue;
            }
            try {
                $this->create($actor, $f[0] ?? '', $group === '' ? '' : $groups[$group], $f[3] ?? '', $f[2] ?? '', $f[4] ?? '', $ip);
                $created++;
            } catch (HttpError $e) {
                $problems[] = 'Line ' . ($n + 1) . ': ' . $e->getMessage();
            }
        }
        return [$created, $problems];
    }

    public function delete(array $actor, string $id, string $ip): void
    {
        if (!Util::isUuid($id)) {
            throw new HttpError(404, 'No such asset.');
        }
        $st = $this->db->prepare('SELECT serial FROM assets WHERE id = ? AND tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        $serial = $st->fetchColumn();
        if ($serial === false) {
            throw new HttpError(404, 'No such asset.');
        }
        $this->db->beginTransaction();
        $this->db->prepare('DELETE FROM assets WHERE id = ?')->execute([$id]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'asset.deleted', 'asset', $id, ['serial' => $serial], $ip);
        $this->db->commit();
    }

    /**
     * Called at enrolment, inside the enrolment transaction. Links the system
     * to an unlinked asset record with the same serial, and places it in the
     * record's role group. Returns the asset row, or null.
     */
    public static function linkAtEnrolment(PDO $db, string $tenantId, string $systemId, string $serial): ?array
    {
        $serial = trim($serial);
        // Firmware placeholders are not serial numbers.
        if ($serial === '' || preg_match('/^(to be filled|default string|system serial number|0+|none|n\/a|not specified)/i', $serial)) {
            return null;
        }
        $st = $db->prepare('SELECT * FROM assets WHERE tenant_id = ? AND serial = ? AND system_id IS NULL FOR UPDATE');
        $st->execute([$tenantId, $serial]);
        $a = $st->fetch();
        if (!$a) {
            return null;
        }
        $db->prepare('UPDATE assets SET system_id = ?, linked_at = ? WHERE id = ?')->execute([$systemId, Util::sql(), $a['id']]);
        if ($a['role_group_id'] !== null) {
            $db->prepare('INSERT IGNORE INTO group_members (group_id, system_id, added_at) VALUES (?,?,?)')->execute([$a['role_group_id'], $systemId, Util::sql()]);
        }
        return $a;
    }

    // --- labels ---

    public function labels(string $systemId): array
    {
        $st = $this->db->prepare('SELECT label_key, label_value FROM system_labels WHERE system_id = ? ORDER BY label_key');
        $st->execute([$systemId]);
        return $st->fetchAll(PDO::FETCH_KEY_PAIR);
    }

    public function setLabel(array $actor, array $system, string $key, string $value, string $ip): void
    {
        $key = strtolower(trim($key));
        $value = trim($value);
        if (!preg_match(self::LABEL_KEY, $key)) {
            throw new HttpError(400, 'A label name is lower-case letters, digits, dots, hyphens and underscores, starting with a letter.');
        }
        if ($value === '' || mb_strlen($value) > 200 || preg_match('/[\x00-\x1f]/', $value)) {
            throw new HttpError(400, 'A label value is up to 200 characters.');
        }
        $this->db->beginTransaction();
        $this->db->prepare('INSERT INTO system_labels (system_id, label_key, label_value, set_at) VALUES (?,?,?,?)
                            ON DUPLICATE KEY UPDATE label_value = VALUES(label_value), set_at = VALUES(set_at)')
            ->execute([$system['id'], $key, $value, Util::sql()]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'system.label_set', 'system', $system['id'], [$key => $value], $ip);
        $this->db->commit();
    }

    public function removeLabel(array $actor, array $system, string $key, string $ip): void
    {
        $this->db->beginTransaction();
        $st = $this->db->prepare('DELETE FROM system_labels WHERE system_id = ? AND label_key = ?');
        $st->execute([$system['id'], $key]);
        if ($st->rowCount() > 0) {
            Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'system.label_removed', 'system', $system['id'], ['key' => $key], $ip);
        }
        $this->db->commit();
    }
}
