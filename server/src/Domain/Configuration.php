<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\HttpError;
use LinTune\Core\Util;
use PDO;

/**
 * Operating system configuration. A profile is a named set of settings from
 * the catalogue, kept in revisions that are never changed: saving makes a new
 * revision, and reverting makes a new revision with an earlier one's
 * settings. Profiles are assigned to a system, a group or every system, in
 * enforce or audit mode, and resolved as everything else is: system before
 * group before tenant, a group's priority, an exclusion always winning, and
 * between equals the stricter value, as the catalogue defines it.
 */
final class Configuration
{
    public const RANK = ['system' => 3, 'group' => 2, 'tenant' => 1];
    public const AGENT_MIN = '0.9.0';
    public const STATES = ['compliant', 'changed', 'different', 'failed', 'not_applicable', 'provisional', 'reverted', 'pending_restart', 'unknown'];
    private const RULE_RE = '/^(tcp|udp)\s+(\d{1,5})(?:-(\d{1,5}))?(?:\s+from\s+(\S+))?\s*#\s*(.+)$/';

    private static ?array $catalogue = null;

    public function __construct(private PDO $db, private string $tenantId)
    {
    }

    public static function agentSupports(?string $v): bool
    {
        return $v !== null && $v !== '' && version_compare($v, self::AGENT_MIN, '>=');
    }

    // ----------------------------------------------------------- catalogue

    /** @return array<string, array> the catalogue, keyed by setting identifier, in catalogue order */
    public static function catalogue(): array
    {
        if (self::$catalogue !== null) {
            return self::$catalogue;
        }
        // Installed beside the server's code; in the source tree, in core.
        foreach ([dirname(__DIR__, 2) . '/data/settings.json', dirname(__DIR__, 3) . '/core/catalogue/settings.json'] as $path) {
            if (is_readable($path)) {
                $doc = json_decode((string) file_get_contents($path), true);
                break;
            }
        }
        if (!is_array($doc['settings'] ?? null)) {
            throw new \RuntimeException('the settings catalogue is missing');
        }
        self::$catalogue = [];
        foreach ($doc['settings'] as $s) {
            self::$catalogue[$s['id']] = $s;
        }
        return self::$catalogue;
    }

    public const DOMAINS = ['kernel' => 'Kernel', 'ssh' => 'SSH server', 'accounts' => 'Accounts and authentication', 'privilege' => 'Privilege', 'time' => 'Time',
        'dns' => 'Name resolution', 'firewall' => 'Host firewall', 'logging' => 'Logging and audit', 'filesystems' => 'Filesystems', 'updates' => 'Updates',
        'services' => 'Services', 'banners' => 'Banners', 'desktop' => 'Desktop session', 'language' => 'Language and keyboard', 'browser' => 'Web browsers',
        'mail' => 'Mail client', 'office' => 'Office suite', 'printing' => 'Printing', 'mac' => 'Mandatory access control', 'boot' => 'Boot'];

    /** The catalogue grouped by domain. */
    public static function byDomain(): array
    {
        $out = [];
        foreach (self::catalogue() as $id => $s) {
            $out[$s['domain']][$id] = $s;
        }
        return $out;
    }

    /** Checks a value against a setting, as the signing service and the agent will. */
    public static function check(array $s, mixed $v): ?string
    {
        $re = isset($s['pattern']) ? '~' . $s['pattern'] . '~D' : null;
        switch ($s['type']) {
            case 'bool':
                return is_bool($v) ? null : 'must be on or off';
            case 'int':
                if (!is_int($v)) {
                    return 'must be a whole number';
                }
                if ((isset($s['min']) && $v < $s['min']) || (isset($s['max']) && $v > $s['max'])) {
                    return "must be from {$s['min']} to {$s['max']}";
                }
                return null;
            case 'enum':
                return is_string($v) && in_array($v, $s['values'], true) ? null : 'must be one of ' . implode(', ', $s['values']);
            case 'string':
            case 'text':
                if (!is_string($v)) {
                    return 'must be text';
                }
                if (isset($s['max_length']) && strlen($v) > $s['max_length']) {
                    return "must be at most {$s['max_length']} characters";
                }
                if ($s['type'] === 'string' && (strlen($v) > 255 || preg_match('/[\r\n]/', $v))) {
                    return 'must be a single short line';
                }
                return $re !== null && !preg_match($re, $v) ? 'is not in the form required' : null;
            case 'list':
                if (!is_array($v) || !array_is_list($v)) {
                    return 'must be a list';
                }
                if (isset($s['max_items']) && count($v) > $s['max_items']) {
                    return "may have at most {$s['max_items']} entries";
                }
                if (count(array_unique($v)) !== count($v)) {
                    return 'lists an entry twice';
                }
                foreach ($v as $x) {
                    if (!is_string($x) || (isset($s['values']) ? !in_array($x, $s['values'], true) : ($re !== null && !preg_match($re, $x)))) {
                        return '"' . (is_string($x) ? $x : '?') . '" is not allowed';
                    }
                }
                return null;
            case 'rules':
                if (!is_array($v) || !array_is_list($v) || count($v) > ($s['max_items'] ?? 100)) {
                    return 'must be a list of at most ' . ($s['max_items'] ?? 100) . ' rules';
                }
                foreach ($v as $i => $r) {
                    $n = $i + 1;
                    if (!is_array($r) || !in_array($r['proto'] ?? '', ['tcp', 'udp'], true)) {
                        return "rule {$n}: the protocol must be tcp or udp";
                    }
                    $port = $r['port'] ?? 0;
                    $to = $r['to'] ?? 0;
                    if (!is_int($port) || $port < 1 || $port > 65535 || !is_int($to) || ($to !== 0 && ($to <= $port || $to > 65535))) {
                        return "rule {$n}: not a port or range of ports";
                    }
                    if (($r['from'] ?? '') !== '' && !self::addressOrNetwork((string) $r['from'])) {
                        return "rule {$n}: the source is not an address or network";
                    }
                    if (!preg_match('/^[^\x00-\x1f"\\\\]{3,120}$/', (string) ($r['reason'] ?? ''))) {
                        return "rule {$n}: every rule needs a reason of 3 to 120 characters, without quotation marks";
                    }
                    if (array_diff(array_keys($r), ['proto', 'port', 'to', 'from', 'reason']) !== []) {
                        return "rule {$n}: unexpected fields";
                    }
                }
                return null;
        }
        return 'unknown type';
    }

    private static function addressOrNetwork(string $a): bool
    {
        [$ip, $len] = array_pad(explode('/', $a, 2), 2, null);
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return false;
        }
        if ($len === null) {
            return true;
        }
        $max = str_contains($ip, ':') ? 128 : 32;
        return ctype_digit($len) && (int) $len <= $max;
    }

    /**
     * Reads a value from the profile form: a select for on and off, a number,
     * a line, lines for a list, and "tcp 22 from 10.0.0.0/8 # reason" for a
     * firewall rule. Returns the value, or throws with what is wrong.
     */
    public static function parse(array $s, mixed $raw): mixed
    {
        $raw = is_string($raw) ? str_replace("\r\n", "\n", $raw) : '';
        $lines = fn() => array_values(array_filter(array_map('trim', explode("\n", $raw)), fn($l) => $l !== ''));
        $v = match ($s['type']) {
            'bool' => $raw === 'true' ? true : ($raw === 'false' ? false : null),
            'int' => preg_match('/^-?\d{1,9}$/', trim($raw)) ? (int) trim($raw) : null,
            'enum', 'string' => trim($raw),
            'text' => $raw === '' || str_ends_with($raw, "\n") ? $raw : $raw . "\n",
            'list' => $lines(),
            'rules' => array_map(function ($l) {
                if (!preg_match(self::RULE_RE, $l, $m)) {
                    throw new HttpError(400, "\"{$l}\" is not a rule: write it as tcp 22 from 10.0.0.0/8 # reason.");
                }
                $r = ['proto' => $m[1], 'port' => (int) $m[2]];
                if (($m[3] ?? '') !== '') {
                    $r['to'] = (int) $m[3];
                }
                if (($m[4] ?? '') !== '') {
                    $r['from'] = $m[4];
                }
                $r['reason'] = trim($m[5]);
                return $r;
            }, $lines()),
            default => null,
        };
        $err = $v === null ? 'is missing or not in the form required' : self::check($s, $v);
        if ($err !== null) {
            throw new HttpError(400, "{$s['title']}: {$err}.");
        }
        return $v;
    }

    /** A value as the form shows it. */
    public static function display(array $s, mixed $v): string
    {
        return match ($s['type']) {
            'bool' => $v ? 'true' : 'false',
            'list' => implode("\n", (array) $v),
            'rules' => implode("\n", array_map(fn($r) => $r['proto'] . ' ' . $r['port'] . (isset($r['to']) && $r['to'] ? '-' . $r['to'] : '')
                                                       . (($r['from'] ?? '') !== '' ? ' from ' . $r['from'] : '') . ' # ' . $r['reason'], (array) $v)),
            default => (string) $v,
        };
    }

    /** A value as the agent reports it back ("desired"). */
    public static function text(mixed $v): string
    {
        return is_string($v) ? $v : json_encode($v, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }

    /** A value with every object's keys in order: MySQL's JSON type reorders them. */
    public static function canon(mixed $v): mixed
    {
        if (!is_array($v)) {
            return $v;
        }
        if (!array_is_list($v)) {
            ksort($v);
        }
        return array_map([self::class, 'canon'], $v);
    }

    /** Whether two values of a setting are the same. */
    public static function same(mixed $a, mixed $b): bool
    {
        return self::canon($a) === self::canon($b);
    }

    /** Whether the value an agent reported as desired is this one. */
    public static function reportedIs(string $reported, mixed $v): bool
    {
        if ($reported === self::text($v)) {
            return true;
        }
        $d = json_decode($reported, true);
        return !is_string($v) && $d !== null && self::same($d, $v);
    }

    /** Negative when $a is stricter than $b, positive when $b is, else zero. */
    public static function stricter(array $s, mixed $a, mixed $b): int
    {
        $dir = $s['stricter'];
        if (is_array($dir)) {
            $ia = array_search(self::text($a), $dir, true);
            $ib = array_search(self::text($b), $dir, true);
            return ($ia === false ? count($dir) : $ia) <=> ($ib === false ? count($dir) : $ib);
        }
        return match ($dir) {
            'true' => ($b === true ? 1 : 0) - ($a === true ? 1 : 0),
            'false' => ($b === false ? 1 : 0) - ($a === false ? 1 : 0),
            'higher' => (int) $b <=> (int) $a,
            'lower' => (int) $a <=> (int) $b,
            default => 0,
        };
    }

    // ------------------------------------------------------------ profiles

    public function profiles(): array
    {
        $st = $this->db->prepare('SELECT p.*, r.settings, (SELECT COUNT(*) FROM config_assignments a WHERE a.profile_id = p.id) AS assignments
                                    FROM config_profiles p JOIN config_revisions r ON r.profile_id = p.id AND r.revision = p.revision
                                   WHERE p.tenant_id = ? ORDER BY p.name');
        $st->execute([$this->tenantId]);
        return array_map(function ($p) {
            $p['settings'] = json_decode((string) $p['settings'], true) ?: [];
            return $p;
        }, $st->fetchAll());
    }

    public function profile(string $id): array
    {
        $st = $this->db->prepare('SELECT p.*, r.settings FROM config_profiles p JOIN config_revisions r ON r.profile_id = p.id AND r.revision = p.revision
                                   WHERE p.id = ? AND p.tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        $p = $st->fetch();
        if (!$p) {
            throw new HttpError(404, 'No such profile.');
        }
        $p['settings'] = json_decode((string) $p['settings'], true) ?: [];
        return $p;
    }

    public function revisions(string $id): array
    {
        $st = $this->db->prepare('SELECT profile_id, revision, note, author, reverted_from, created_at, JSON_LENGTH(settings) AS n FROM config_revisions WHERE profile_id = ? ORDER BY revision DESC');
        $st->execute([$id]);
        return $st->fetchAll();
    }

    private function fields(array $in): array
    {
        $name = trim((string) ($in['name'] ?? ''));
        if ($name === '' || mb_strlen($name) > 80 || preg_match('/[\x00-\x1f]/', $name)) {
            throw new HttpError(400, 'A profile needs a name of up to 80 characters.');
        }
        $desc = trim((string) ($in['description'] ?? ''));
        if (mb_strlen($desc) > 500) {
            throw new HttpError(400, 'The description is limited to 500 characters.');
        }
        return ['name' => $name, 'description' => $desc];
    }

    public function create(array $actor, array $in, string $ip): string
    {
        $f = $this->fields($in);
        $id = Util::uuid();
        $now = Util::sql();
        $this->db->beginTransaction();
        try {
            $this->db->prepare('INSERT INTO config_profiles (id, tenant_id, name, description, revision, created_by, created_at, updated_at) VALUES (?,?,?,?,1,?,?,?)')
                ->execute([$id, $this->tenantId, $f['name'], $f['description'], $actor['id'], $now, $now]);
            $this->db->prepare('INSERT INTO config_revisions (profile_id, revision, settings, note, author_id, author, created_at) VALUES (?,1,?,?,?,?,?)')
                ->execute([$id, '{}', 'Created', $actor['id'], $actor['username'], $now]);
            $this->db->commit();
        } catch (\PDOException $e) {
            $this->db->rollBack();
            throw new HttpError(409, 'A profile with that name already exists.');
        }
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'config.profile_created', 'config_profile', $id, $f, $ip);
        return $id;
    }

    /** Reads the settings from the profile form. */
    public static function settingsFrom(array $post): array
    {
        $cat = self::catalogue();
        $out = [];
        foreach ((array) ($post['inc'] ?? []) as $id => $on) {
            if ($on !== '1' || !isset($cat[$id])) {
                continue;
            }
            $out[$id] = self::parse($cat[$id], ($post['val'] ?? [])[$id] ?? null);
        }
        ksort($out);
        return $out;
    }

    /** Saves the settings as a new revision, which takes effect at once. */
    public function save(array $actor, string $id, array $in, array $settings, string $ip, ?int $revertedFrom = null): int
    {
        $p = $this->profile($id);
        $f = $this->fields($in + ['name' => $p['name'], 'description' => $p['description']]);
        $note = trim((string) ($in['note'] ?? ''));
        if (mb_strlen($note) > 500) {
            throw new HttpError(400, 'The note is limited to 500 characters.');
        }
        foreach ($settings as $sid => $v) {
            $def = self::catalogue()[$sid] ?? null;
            if ($def === null || ($err = self::check($def, $v)) !== null) {
                throw new HttpError(400, "{$sid}: " . ($err ?? 'not in the catalogue'));
            }
        }
        ksort($settings);
        $json = json_encode((object) $settings, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if (self::same($settings, $p['settings']) && $f['name'] === $p['name'] && $f['description'] === $p['description'] && $revertedFrom === null) {
            return (int) $p['revision']; // nothing changed
        }
        $rev = (int) $p['revision'] + 1;
        $now = Util::sql();
        $this->db->beginTransaction();
        try {
            $this->db->prepare('INSERT INTO config_revisions (profile_id, revision, settings, note, author_id, author, reverted_from, created_at) VALUES (?,?,?,?,?,?,?,?)')
                ->execute([$id, $rev, $json, $note !== '' ? $note : ($revertedFrom !== null ? "Reverted to revision {$revertedFrom}" : ''), $actor['id'], $actor['username'], $revertedFrom, $now]);
            $this->db->prepare('UPDATE config_profiles SET revision = ?, name = ?, description = ?, updated_at = ? WHERE id = ?')
                ->execute([$rev, $f['name'], $f['description'], $now, $id]);
            $this->db->commit();
        } catch (\PDOException $e) {
            $this->db->rollBack();
            throw new HttpError(409, 'A profile with that name already exists.');
        }
        $before = $p['settings'];
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], $revertedFrom !== null ? 'config.profile_reverted' : 'config.profile_changed',
            'config_profile', $id, ['revision' => $rev, 'reverted_from' => $revertedFrom,
                'added' => array_keys(array_diff_key($settings, $before)), 'removed' => array_keys(array_diff_key($before, $settings)),
                'changed' => array_keys(array_filter($settings, fn($v, $k) => array_key_exists($k, $before) && !self::same($before[$k], $v), ARRAY_FILTER_USE_BOTH))], $ip);
        Identity::touch($this->db, $this->tenantId);
        return $rev;
    }

    /** Returns a profile to an earlier revision, as a new revision. */
    public function revert(array $actor, string $id, int $revision, string $ip): int
    {
        $this->profile($id);
        $st = $this->db->prepare('SELECT settings FROM config_revisions WHERE profile_id = ? AND revision = ?');
        $st->execute([$id, $revision]);
        $json = $st->fetchColumn();
        if ($json === false) {
            throw new HttpError(404, 'No such revision.');
        }
        return $this->save($actor, $id, [], json_decode((string) $json, true) ?: [], $ip, $revision);
    }

    public function delete(array $actor, string $id, string $ip): void
    {
        $p = $this->profile($id);
        $this->db->prepare('DELETE FROM config_profiles WHERE id = ?')->execute([$id]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'config.profile_deleted', 'config_profile', $id, ['name' => $p['name']], $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    // --------------------------------------------------------- assignments

    public function assignments(?string $profileId = null): array
    {
        $sql = "SELECT a.*, p.name AS profile_name, COALESCE(g.name, s.hostname) AS target_name
                  FROM config_assignments a JOIN config_profiles p ON p.id = a.profile_id
                  LEFT JOIN system_groups g ON a.target_type = 'group' AND g.id = a.target_id
                  LEFT JOIN systems s ON a.target_type = 'system' AND s.id = a.target_id
                 WHERE a.tenant_id = ?" . ($profileId !== null ? ' AND a.profile_id = ?' : '') . ' ORDER BY p.name, a.target_type';
        $st = $this->db->prepare($sql);
        $st->execute($profileId !== null ? [$this->tenantId, $profileId] : [$this->tenantId]);
        return $st->fetchAll();
    }

    /** Validates an assignment from the form, without making it. */
    public function assignment(string $profileId, array $in): array
    {
        $this->profile($profileId);
        $type = (string) ($in['target_type'] ?? '');
        if (!isset(self::RANK[$type])) {
            throw new HttpError(400, 'Choose what the profile is assigned to.');
        }
        $target = match ($type) {
            'group' => (string) ($in['group_id'] ?? $in['target_id'] ?? ''),
            'system' => (string) ($in['system_id'] ?? $in['target_id'] ?? ''),
            default => null,
        };
        if ($type === 'group' || $type === 'system') {
            $table = $type === 'group' ? 'system_groups' : 'systems';
            $st = $this->db->prepare("SELECT 1 FROM {$table} WHERE id = ? AND tenant_id = ?");
            $st->execute([$target, $this->tenantId]);
            if ($st->fetchColumn() === false) {
                throw new HttpError(400, 'Choose a ' . $type . ' of this tenant.');
            }
        }
        $mode = ($in['mode'] ?? 'audit') === 'enforce' ? 'enforce' : 'audit';
        $excl = array_values(array_filter((array) ($in['exclusions'] ?? []), fn($g) => is_string($g) && $g !== ''));
        foreach ($excl as $g) {
            $st = $this->db->prepare('SELECT 1 FROM system_groups WHERE id = ? AND tenant_id = ?');
            $st->execute([$g, $this->tenantId]);
            if ($st->fetchColumn() === false) {
                throw new HttpError(400, 'An excluded group is not of this tenant.');
            }
        }
        $st = $this->db->prepare('SELECT 1 FROM config_assignments WHERE profile_id = ? AND target_type = ? AND target_id <=> ?');
        $st->execute([$profileId, $type, $target]);
        if ($st->fetchColumn() !== false) {
            throw new HttpError(409, 'The profile is already assigned there; remove that assignment first to change its mode.');
        }
        return ['id' => Util::uuid(), 'profile_id' => $profileId, 'target_type' => $type, 'target_id' => $target, 'mode' => $mode, 'exclusion_ids' => $excl];
    }

    public function assign(array $actor, string $profileId, array $in, string $ip): void
    {
        $a = $this->assignment($profileId, $in);
        $this->db->prepare('INSERT INTO config_assignments (id, tenant_id, profile_id, target_type, target_id, mode, exclusions, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?)')
            ->execute([$a['id'], $this->tenantId, $profileId, $a['target_type'], $a['target_id'], $a['mode'], json_encode($a['exclusion_ids']), $actor['id'], Util::sql()]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'config.assigned', 'config_profile', $profileId,
            ['target' => $a['target_type'] . ($a['target_id'] ? ':' . $a['target_id'] : ''), 'mode' => $a['mode'], 'exclusions' => $a['exclusion_ids']], $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    public function unassign(array $actor, string $assignmentId, string $ip): string
    {
        $st = $this->db->prepare('SELECT * FROM config_assignments WHERE id = ? AND tenant_id = ?');
        $st->execute([$assignmentId, $this->tenantId]);
        $a = $st->fetch();
        if (!$a) {
            throw new HttpError(404, 'No such assignment.');
        }
        $this->db->prepare('DELETE FROM config_assignments WHERE id = ?')->execute([$assignmentId]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'config.unassigned', 'config_profile', $a['profile_id'],
            ['target' => $a['target_type'] . ($a['target_id'] ? ':' . $a['target_id'] : '')], $ip);
        Identity::touch($this->db, $this->tenantId);
        return $a['profile_id'];
    }

    // ----------------------------------------------------------- resolving

    /** Everything resolution needs for one tenant. */
    public static function load(PDO $db, string $tenantId): array
    {
        $st = $db->prepare('SELECT p.id, p.name, r.settings FROM config_profiles p JOIN config_revisions r ON r.profile_id = p.id AND r.revision = p.revision WHERE p.tenant_id = ?');
        $st->execute([$tenantId]);
        $profiles = [];
        foreach ($st as $p) {
            $profiles[$p['id']] = ['name' => $p['name'], 'settings' => json_decode((string) $p['settings'], true) ?: []];
        }
        $st = $db->prepare('SELECT * FROM config_assignments WHERE tenant_id = ?');
        $st->execute([$tenantId]);
        $assign = [];
        foreach ($st as $a) {
            $a['exclusion_ids'] = json_decode((string) $a['exclusions'], true) ?: [];
            $assign[] = $a;
        }
        $st = $db->prepare('SELECT id, priority FROM system_groups WHERE tenant_id = ?');
        $st->execute([$tenantId]);
        $t = ['profiles' => $profiles, 'assignments' => $assign, 'priority' => array_map('intval', array_column($st->fetchAll(), 'priority', 'id'))];
        Standards::loadInto($db, $tenantId, $t);
        return $t;
    }

    /**
     * The settings in force on a system: for each, the winning value and
     * where it comes from, and every other value assigned, with whether it
     * conflicts. A standard configuration reaches only systems of its
     * variant's class, and none of its settings excepted for the system.
     */
    public static function resolve(array $t, string $systemId, array $groupIds, ?string $class = null): array
    {
        $cat = self::catalogue();
        $in = array_flip($groupIds);
        $excepted = [];
        foreach (Standards::exceptionsFor($t, $systemId, $groupIds) as $x) {
            $excepted[$x['standard'] . '|' . $x['setting_id']] = true;
        }
        $cands = [];
        foreach ($t['assignments'] as $a) {
            if (array_intersect_key(array_flip($a['exclusion_ids']), $in) !== [] || (isset($a['class']) && $a['class'] !== $class)) {
                continue;
            }
            $applies = match ($a['target_type']) {
                'system' => $a['target_id'] === $systemId,
                'group' => isset($in[$a['target_id']]),
                default => true,
            };
            $p = $t['profiles'][$a['profile_id']] ?? null;
            if (!$applies || $p === null) {
                continue;
            }
            foreach ($p['settings'] as $sid => $v) {
                if (!isset($cat[$sid]) || isset($a['standard'], $excepted[$a['standard'] . '|' . $sid])) {
                    continue;
                }
                $cands[$sid][] = ['standard' => $a['standard'] ?? null, 'assignment_id' => $a['id'] ?? null, 'value' => $v, 'mode' => !empty($cat[$sid]['check_only']) ? 'audit' : $a['mode'], 'profile' => $p['name'], 'profile_id' => $a['profile_id'],
                    'scope' => $a['target_type'], 'target_id' => $a['target_id'], 'rank' => self::RANK[$a['target_type']],
                    'priority' => $a['target_type'] === 'group' ? ($t['priority'][$a['target_id']] ?? 0) : 0];
            }
        }
        $out = [];
        foreach ($cands as $sid => $list) {
            $def = $cat[$sid];
            // Standards are floors: between two of them the stricter value
            // stands, whatever their scope, so that assigning Cyber Essentials
            // to a group cannot weaken Level 1 assigned to every system. The
            // strictest then takes its place among the profiles.
            $standards = array_values(array_filter($list, fn($c) => $c['standard'] !== null));
            $beaten = [];
            if (count($standards) > 1) {
                usort($standards, fn($x, $y) => self::stricter($def, $x['value'], $y['value'])
                    ?: [$y['mode'] === 'enforce', $y['rank'], $x['profile']] <=> [$x['mode'] === 'enforce', $x['rank'], $y['profile']]);
                $beaten = array_slice($standards, 1);
                $list = array_values(array_filter($list, fn($c) => $c['standard'] === null || $c === $standards[0]));
            }
            usort($list, fn($x, $y) => [$y['rank'], $y['priority']] <=> [$x['rank'], $x['priority']]
                ?: self::stricter($def, $x['value'], $y['value'])
                ?: [$y['mode'] === 'enforce', $x['profile']] <=> [$x['mode'] === 'enforce', $y['profile']]);
            $win = $list[0];
            $others = array_map(fn($o) => $o + ['conflict' => !self::same($o['value'], $win['value'])], [...array_slice($list, 1), ...$beaten]);
            $out[$sid] = ['winner' => $win, 'others' => $others];
        }
        ksort($out);
        return $out;
    }

    /** The os_settings resource for one system's manifest. */
    public static function build(array $t, string $systemId, array $groupIds, string $class, ?string $agentVersion = null): array
    {
        $settings = [];
        $catalogue = self::catalogue();
        foreach (self::resolve($t, $systemId, $groupIds, $class) as $sid => $r) {
            // A setting newer than the system's agent waits until it is updated:
            // the agent would refuse a manifest naming a setting it does not know.
            $since = $catalogue[$sid]['since'] ?? null;
            if ($since !== null && $agentVersion !== null && version_compare($agentVersion, $since, '<')) {
                continue;
            }
            $settings[$sid] = ['value' => $r['winner']['value'], 'mode' => $r['winner']['mode'], 'profile' => mb_substr($r['winner']['profile'], 0, 80)];
        }
        if ($settings === []) {
            return []; // the agent takes out whatever LinTune had set
        }
        return [['kind' => 'os_settings', 'id' => 'settings', 'spec' => ['settings' => $settings]]];
    }

    /** The effective policy of one system, with what the agent last reported. */
    public function effective(array $system): array
    {
        $t = self::load($this->db, $this->tenantId);
        $groups = Identity::systemGroupsOf($this->db, $this->tenantId, $system['id'], $system['class']);
        $resolved = self::resolve($t, $system['id'], $groups, $system['class']);
        $st = $this->db->prepare('SELECT * FROM system_settings WHERE system_id = ?');
        $st->execute([$system['id']]);
        $reported = [];
        foreach ($st as $r) {
            $reported[$r['setting_id']] = $r;
        }
        return ['resolved' => $resolved, 'reported' => $reported, 'exceptions' => Standards::exceptionsFor($t, $system['id'], $groups)];
    }

    /**
     * Simulation: what a proposed revision of a profile, or a proposed
     * assignment, would change on each system it reaches, against the state
     * each agent last reported. Nothing is sent.
     */
    public function simulate(string $profileId, ?array $settings = null, ?array $assignment = null): array
    {
        $before = self::load($this->db, $this->tenantId);
        $after = $before;
        if ($settings !== null) {
            $after['profiles'][$profileId]['settings'] = $settings;
        }
        if ($assignment !== null) {
            $after['assignments'][] = $assignment;
        }
        $st = $this->db->prepare("SELECT id, hostname, class FROM systems WHERE tenant_id = ? AND status = 'active' ORDER BY hostname");
        $st->execute([$this->tenantId]);
        $rows = [];
        $totals = ['systems' => 0, 'changes' => 0, 'conflicts' => 0, 'enforce' => 0];
        $rep = $this->db->prepare('SELECT setting_id, desired, state FROM system_settings WHERE system_id = ?');
        foreach ($st->fetchAll() as $s) {
            $groups = Identity::systemGroupsOf($this->db, $this->tenantId, $s['id'], $s['class']);
            $b = self::resolve($before, $s['id'], $groups, $s['class']);
            $a = self::resolve($after, $s['id'], $groups, $s['class']);
            $rep->execute([$s['id']]);
            $reported = array_column($rep->fetchAll(), null, 'setting_id');
            $changes = [];
            foreach (array_unique(array_merge(array_keys($a), array_keys($b))) as $sid) {
                $nw = $a[$sid]['winner'] ?? null;
                $old = $b[$sid]['winner'] ?? null;
                if ($nw === null) {
                    $changes[] = ['setting' => $sid, 'what' => 'withdrawn', 'value' => null, 'mode' => $old['mode']];
                    continue;
                }
                $conflict = array_filter($a[$sid]['others'], fn($o) => $o['conflict']) !== [];
                if ($old !== null && self::same($old['value'], $nw['value']) && $old['mode'] === $nw['mode']) {
                    continue;
                }
                $r = $reported[$sid] ?? null;
                $already = $r !== null && self::reportedIs((string) $r['desired'], $nw['value']) && in_array($r['state'], ['compliant', 'changed'], true);
                $changes[] = ['setting' => $sid, 'what' => $already ? 'already so' : ($nw['mode'] === 'enforce' ? 'would change' : 'would be checked'),
                    'value' => $nw['value'], 'mode' => $nw['mode'], 'profile' => $nw['profile'], 'conflict' => $conflict];
                $totals['conflicts'] += $conflict ? 1 : 0;
                $totals['enforce'] += $nw['mode'] === 'enforce' && !$already ? 1 : 0;
            }
            if ($changes !== []) {
                $rows[] = ['id' => $s['id'], 'hostname' => $s['hostname'], 'changes' => $changes];
                $totals['systems']++;
                $totals['changes'] += count($changes);
            }
        }
        return ['totals' => $totals, 'systems' => $rows];
    }

    // -------------------------------------------------------------- agents

    /** The settings report an agent sends. */
    public static function report(PDO $db, array $system, array $in): void
    {
        $cat = self::catalogue();
        $now = Util::sql();
        $db->beginTransaction();
        $seen = [];
        $up = $db->prepare('INSERT INTO system_settings (system_id, setting_id, mode, profile, desired, current, state, detail, updated_at) VALUES (?,?,?,?,?,?,?,?,?)
                            ON DUPLICATE KEY UPDATE mode = VALUES(mode), profile = VALUES(profile), desired = VALUES(desired), current = VALUES(current),
                              state = VALUES(state), detail = VALUES(detail), updated_at = VALUES(updated_at)');
        foreach (array_slice((array) ($in['settings'] ?? []), 0, 600) as $s) {
            $id = (string) ($s['id'] ?? '');
            if (!isset($cat[$id]) || !in_array($s['state'] ?? '', self::STATES, true)) {
                continue;
            }
            $seen[] = $id;
            $up->execute([$system['id'], $id, ($s['mode'] ?? '') === 'enforce' ? 'enforce' : 'audit', mb_substr((string) ($s['profile'] ?? ''), 0, 80),
                          mb_substr((string) ($s['desired'] ?? ''), 0, 8000), isset($s['current']) ? mb_substr((string) $s['current'], 0, 8000) : null,
                          $s['state'], mb_substr((string) ($s['detail'] ?? ''), 0, 500), $now]);
        }
        if ($seen === []) {
            $db->prepare('DELETE FROM system_settings WHERE system_id = ?')->execute([$system['id']]);
        } else {
            $db->prepare('DELETE FROM system_settings WHERE system_id = ? AND setting_id NOT IN (' . implode(',', array_fill(0, count($seen), '?')) . ')')
                ->execute([$system['id'], ...$seen]);
        }
        $ev = $db->prepare('INSERT IGNORE INTO config_events (system_id, seq, at, kind, settings, detail, received_at) VALUES (?,?,?,?,?,?,?)');
        foreach (array_slice((array) ($in['events'] ?? []), -100) as $e) {
            $seq = $e['seq'] ?? null;
            $at = is_string($e['at'] ?? null) ? strtotime($e['at']) : false;
            if (!is_int($seq) || $at === false || !in_array($e['kind'] ?? '', ['drift', 'corrected', 'reverted', 'confirmed', 'failed'], true)) {
                continue;
            }
            $ids = array_values(array_filter((array) ($e['settings'] ?? []), fn($x) => is_string($x) && isset($cat[$x])));
            $ev->execute([$system['id'], $seq, gmdate('Y-m-d H:i:s', min($at, time() + 300)), $e['kind'], json_encode(array_slice($ids, 0, 200)),
                          mb_substr((string) ($e['detail'] ?? ''), 0, 500), $now]);
        }
        $db->prepare('UPDATE systems SET settings_reported_at = ? WHERE id = ?')->execute([$now, $system['id']]);
        $db->commit();
    }

    /** Raises and clears this tenant's configuration alerts. */
    public static function watch(PDO $db, string $tenantId): void
    {
        $events = new Events($db);
        $q = function (string $sql, array $args) use ($db) {
            $st = $db->prepare($sql);
            $st->execute($args);
            return $st->fetchAll();
        };
        $open = [];
        foreach ($q("SELECT s.id, s.hostname, COUNT(*) AS n, GROUP_CONCAT(ss.setting_id ORDER BY ss.setting_id SEPARATOR ', ') AS ids
                       FROM system_settings ss JOIN systems s ON s.id = ss.system_id AND s.tenant_id = ? AND s.status = 'active'
                      WHERE ss.state = 'failed' GROUP BY s.id, s.hostname", [$tenantId]) as $r) {
            $events->raise($tenantId, 'config.failed', 'warning', 'system', $r['id'], "{$r['hostname']}: {$r['n']} " . ($r['n'] == 1 ? 'setting' : 'settings') . " could not be applied ({$r['ids']}).");
            $open[] = $r['id'];
        }
        $events->clearExcept($tenantId, 'config.failed', $open);
        foreach (['drift' => [1, 'warning', 'changed by hand in the last day'], 'reverted' => [7, 'critical', 'had a change reversed because it could not check in afterwards']] as $kind => [$days, $sev, $what]) {
            $open = [];
            foreach ($q("SELECT s.id, s.hostname, COUNT(*) AS n, MAX(e.detail) AS detail FROM config_events e JOIN systems s ON s.id = e.system_id AND s.tenant_id = ? AND s.status = 'active'
                          WHERE e.kind = ? AND e.at > ? GROUP BY s.id, s.hostname", [$tenantId, $kind, gmdate('Y-m-d H:i:s', time() - $days * 86400)]) as $r) {
                $events->raise($tenantId, 'config.' . $kind, $sev, 'system', $r['id'], "{$r['hostname']} {$what} ({$r['detail']}).");
                $open[] = $r['id'];
            }
            $events->clearExcept($tenantId, 'config.' . $kind, $open);
        }
    }
}
