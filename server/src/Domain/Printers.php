<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\HttpError;
use LinTune\Core\Util;
use PDO;

/**
 * Print queues: defined once for the tenant and offered to every system, a
 * group or one system, with a default printer chosen by the nearest
 * assignment that names one. The agent keeps them in CUPS, and touches only
 * the queues it made, so a printer someone added by hand is left alone.
 */
final class Printers
{
    public const AGENT_MIN = '0.16.0';
    public const MAX = 50;
    public const NAME = '/^[A-Za-z0-9][A-Za-z0-9_.-]{0,39}$/';
    public const URI = '~^(ipps?|socket|lpd)://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?(/[A-Za-z0-9._\~%/:@=+-]{0,200})?$~';
    public const DRIVER = '~^[A-Za-z0-9][A-Za-z0-9:/._+,() -]{0,199}$~';
    private const RANK = ['tenant' => 0, 'group' => 1, 'system' => 2];

    public function __construct(private PDO $db, private string $tenantId)
    {
    }

    public static function agentSupports(?string $v): bool
    {
        return $v !== null && $v !== '' && version_compare($v, self::AGENT_MIN, '>=');
    }

    /** Checks a queue as the agent will, and returns it tidied, or the complaint. */
    public static function check(array $in): array
    {
        $q = [
            'name' => trim((string) ($in['name'] ?? '')),
            'description' => trim((string) ($in['description'] ?? '')),
            'location' => trim((string) ($in['location'] ?? '')),
            'uri' => trim((string) ($in['uri'] ?? '')),
            'driver' => trim((string) ($in['driver'] ?? '')) ?: 'everywhere',
        ];
        $line = fn(string $s) => mb_strlen($s) <= 127 && !preg_match('/[\x00-\x1f\x7f]/', $s);
        $error = match (true) {
            !preg_match(self::NAME, $q['name']) => 'The name is letters, digits, dot, dash and underscore, at most 40, starting with a letter or digit.',
            !$line($q['description']) || !$line($q['location']) => 'The description and the location are single lines of at most 127 characters.',
            !preg_match(self::URI, $q['uri']) || str_contains($q['uri'], '..') => 'The address is ipp://, ipps://, socket:// or lpd://, with the printer\'s host name or address.',
            $q['driver'] === 'everywhere' && !preg_match('~^ipps?://~', $q['uri']) => 'A driverless printer is reached by ipp:// or ipps://.',
            $q['driver'] !== 'everywhere' && (!preg_match(self::DRIVER, $q['driver']) || str_contains($q['driver'], '..')) => 'The driver is everywhere, or a model name as lpinfo -m lists it on a system with the driver.',
            default => null,
        };
        return [$q, $error];
    }

    // ---------------------------------------------------------------- read

    public function all(): array
    {
        $st = $this->db->prepare('SELECT p.*, (SELECT COUNT(*) FROM printer_assignments a WHERE a.printer_id = p.id) AS assigned
                                  FROM printers p WHERE p.tenant_id = ? ORDER BY p.name');
        $st->execute([$this->tenantId]);
        return $st->fetchAll();
    }

    public function printer(string $id): array
    {
        $st = $this->db->prepare('SELECT * FROM printers WHERE id = ? AND tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        return $st->fetch() ?: throw new HttpError(404, 'No such printer.');
    }

    public function assignments(string $printerId): array
    {
        $st = $this->db->prepare("SELECT a.*, COALESCE(g.name, s.hostname) AS target_name FROM printer_assignments a
                                  LEFT JOIN system_groups g ON a.target_type = 'group' AND g.id = a.target_id
                                  LEFT JOIN systems s ON a.target_type = 'system' AND s.id = a.target_id
                                  WHERE a.printer_id = ? ORDER BY FIELD(a.target_type, 'tenant', 'group', 'system'), target_name");
        $st->execute([$printerId]);
        return $st->fetchAll();
    }

    // --------------------------------------------------------------- write

    public function save(array $actor, ?string $id, array $in, string $ip): string
    {
        [$q, $error] = self::check($in);
        if ($error !== null) {
            throw new HttpError(400, $error);
        }
        $dup = $this->db->prepare('SELECT id FROM printers WHERE tenant_id = ? AND LOWER(name) = LOWER(?) AND id <> ?');
        $dup->execute([$this->tenantId, $q['name'], $id ?? '']);
        if ($dup->fetchColumn() !== false) {
            throw new HttpError(409, 'Another printer already has that name.');
        }
        if ($id === null) {
            $count = $this->db->prepare('SELECT COUNT(*) FROM printers WHERE tenant_id = ?');
            $count->execute([$this->tenantId]);
            if ((int) $count->fetchColumn() >= self::MAX * 4) {
                throw new HttpError(409, 'There are as many printers as LinTune keeps for one organisation.');
            }
            $id = Util::uuid();
            $this->db->prepare('INSERT INTO printers (id, tenant_id, name, description, location, uri, driver, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)')
                ->execute([$id, $this->tenantId, $q['name'], $q['description'], $q['location'], $q['uri'], $q['driver'], $actor['id'], Util::sql(), Util::sql()]);
            $this->audit($actor, 'printer.created', $id, $q, $ip);
        } else {
            $this->printer($id);
            $this->db->prepare('UPDATE printers SET name = ?, description = ?, location = ?, uri = ?, driver = ?, updated_at = ? WHERE id = ?')
                ->execute([$q['name'], $q['description'], $q['location'], $q['uri'], $q['driver'], Util::sql(), $id]);
            $this->audit($actor, 'printer.changed', $id, $q, $ip);
        }
        Identity::touch($this->db, $this->tenantId);
        return $id;
    }

    public function delete(array $actor, string $id, string $ip): void
    {
        $p = $this->printer($id);
        $this->db->prepare('DELETE FROM printers WHERE id = ?')->execute([$id]);
        $this->audit($actor, 'printer.deleted', $id, ['name' => $p['name']], $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    public function assign(array $actor, string $printerId, array $in, string $ip): void
    {
        $p = $this->printer($printerId);
        $type = (string) ($in['target_type'] ?? '');
        if (!isset(self::RANK[$type])) {
            throw new HttpError(400, 'Choose where the printer is offered.');
        }
        $target = null;
        if ($type === 'system') {
            $target = (new Estate($this->db, $this->tenantId))->system((string) ($in['system_id'] ?? ''))['id'];
        } elseif ($type === 'group') {
            $target = (string) ($in['group_id'] ?? '');
            $st = $this->db->prepare('SELECT COUNT(*) FROM system_groups WHERE id = ? AND tenant_id = ?');
            $st->execute([$target, $this->tenantId]);
            if ((int) $st->fetchColumn() === 0) {
                throw new HttpError(400, 'Choose a system group.');
            }
        }
        $dup = $this->db->prepare('SELECT COUNT(*) FROM printer_assignments WHERE printer_id = ? AND target_type = ? AND target_id <=> ?');
        $dup->execute([$printerId, $type, $target]);
        if ((int) $dup->fetchColumn() > 0) {
            throw new HttpError(409, 'The printer is already offered there.');
        }
        $default = !empty($in['is_default']);
        if ($default) {
            // One default for each place: choosing another replaces it.
            $this->db->prepare('UPDATE printer_assignments SET is_default = 0 WHERE tenant_id = ? AND target_type = ? AND target_id <=> ?')
                ->execute([$this->tenantId, $type, $target]);
        }
        $this->db->prepare('INSERT INTO printer_assignments (id, tenant_id, printer_id, target_type, target_id, is_default, created_by, created_at) VALUES (?,?,?,?,?,?,?,?)')
            ->execute([Util::uuid(), $this->tenantId, $printerId, $type, $target, $default ? 1 : 0, $actor['id'], Util::sql()]);
        $this->audit($actor, 'printer.assigned', $printerId, ['name' => $p['name'], 'target' => $type . ($target ? ':' . $target : ''), 'default' => $default], $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    public function unassign(array $actor, string $assignmentId, string $ip): string
    {
        $st = $this->db->prepare('SELECT a.*, p.name FROM printer_assignments a JOIN printers p ON p.id = a.printer_id WHERE a.id = ? AND a.tenant_id = ?');
        $st->execute([$assignmentId, $this->tenantId]);
        $a = $st->fetch() ?: throw new HttpError(404, 'No such assignment.');
        $this->db->prepare('DELETE FROM printer_assignments WHERE id = ?')->execute([$assignmentId]);
        $this->audit($actor, 'printer.unassigned', $a['printer_id'], ['name' => $a['name'], 'target' => $a['target_type'] . ($a['target_id'] ? ':' . $a['target_id'] : '')], $ip);
        Identity::touch($this->db, $this->tenantId);
        return $a['printer_id'];
    }

    // -------------------------------------------------------------- compile

    public static function load(PDO $db, string $tenantId): array
    {
        $st = $db->prepare('SELECT a.target_type, a.target_id, a.is_default, p.name, p.description, p.location, p.uri, p.driver
                            FROM printer_assignments a JOIN printers p ON p.id = a.printer_id WHERE a.tenant_id = ?');
        $st->execute([$tenantId]);
        return $st->fetchAll();
    }

    /**
     * The queues a system is given, and its default: every queue assigned to
     * the tenant, one of the system's groups or the system itself, and the
     * default named by the nearest assignment, alphabetically where two at
     * the same distance name one.
     */
    public static function resolve(array $rows, string $systemId, array $groupIds): array
    {
        $queues = [];
        $default = null;
        $defaultRank = -1;
        foreach ($rows as $r) {
            $applies = match ($r['target_type']) {
                'tenant' => true,
                'group' => in_array($r['target_id'], $groupIds, true),
                'system' => $r['target_id'] === $systemId,
                default => false,
            };
            if (!$applies) {
                continue;
            }
            $queues[$r['name']] = array_filter(['name' => $r['name'], 'description' => $r['description'], 'location' => $r['location'],
                'uri' => $r['uri'], 'driver' => $r['driver']], fn($v) => $v !== '');
            $rank = self::RANK[$r['target_type']];
            if ((int) $r['is_default'] === 1 && ($rank > $defaultRank || ($rank === $defaultRank && strcmp($r['name'], (string) $default) < 0))) {
                [$default, $defaultRank] = [$r['name'], $rank];
            }
        }
        ksort($queues, SORT_STRING | SORT_FLAG_CASE);
        return [array_slice(array_values($queues), 0, self::MAX), $default];
    }

    /** The printers resource for a system; none if nothing was ever assigned to the tenant. */
    public static function build(array $rows, string $systemId, array $groupIds): array
    {
        if ($rows === []) {
            return [];
        }
        [$queues, $default] = self::resolve($rows, $systemId, $groupIds);
        $spec = ['queues' => $queues];
        if ($default !== null) {
            $spec['default'] = $default;
        }
        return [['kind' => 'printers', 'id' => 'cups', 'spec' => $spec]];
    }

    /**
     * What the system last reported of each queue. The agent reports a queue
     * on every new manifest and otherwise only when something changed, so
     * each queue's latest word may be a few reports back.
     */
    public function reported(string $systemId): array
    {
        $st = $this->db->prepare('SELECT result, received_at FROM reports WHERE system_id = ? ORDER BY id DESC LIMIT 50');
        $st->execute([$systemId]);
        $out = [];
        foreach ($st->fetchAll() as $row) {
            foreach ((json_decode((string) $row['result'], true)['resources'] ?? []) as $r) {
                $id = (string) ($r['id'] ?? '');
                if (($r['kind'] ?? '') === 'printer' && !isset($out[$id])) {
                    $out[$id] = ['outcome' => (string) ($r['outcome'] ?? ''), 'detail' => (string) ($r['detail'] ?? ''), 'at' => $row['received_at']];
                }
            }
        }
        return $out;
    }

    private function audit(array $actor, string $action, string $id, array $detail, string $ip): void
    {
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], $action, 'printer', $id, $detail, $ip);
    }
}
