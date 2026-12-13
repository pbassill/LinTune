<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\HttpError;
use LinTune\Core\Util;
use PDO;

/**
 * The standard configurations: Cyber Essentials, Level 1 and Level 2. Each
 * is data (standards.json), built only from the settings catalogue, in a
 * workstation and a server variant, and every setting carries the
 * requirement it serves. A standard is assigned like a profile, in audit
 * mode first; each system receives the variant for its class, and where a
 * standard and a profile set the same thing at the same standing the
 * stricter value wins. The readiness view shows what is met, what would
 * change and what that would affect. An exception disapplies one setting
 * for one system or group, with a reason, an owner and an expiry, once a
 * second administrator approves it.
 */
final class Standards
{
    public const VARIANTS = ['workstation', 'server'];
    public const EXCEPTION_MAX_DAYS = 365;
    public const NOTICE_DAYS = 7;
    public const CE_DAYS = 14;
    private const MET = ['met'];
    private const NOT_MET = ['not_met', 'overridden', 'failed', 'reverted'];
    private const WAITING = ['unknown', 'pending_restart', 'provisional'];

    private static ?array $data = null;

    public function __construct(private PDO $db, private string $tenantId)
    {
    }

    // ---------------------------------------------------------------- data

    /** @return array<string, array> the standards, keyed by identifier, in order */
    public static function all(): array
    {
        if (self::$data !== null) {
            return self::$data;
        }
        $doc = null;
        foreach ([dirname(__DIR__, 2) . '/data/standards.json', dirname(__DIR__, 3) . '/core/catalogue/standards.json'] as $path) {
            if (is_readable($path)) {
                $doc = json_decode((string) file_get_contents($path), true);
                break;
            }
        }
        if (!is_array($doc['standards'] ?? null)) {
            throw new \RuntimeException('the standard configurations are missing');
        }
        $out = [];
        foreach ($doc['standards'] as $s) {
            $out[$s['id']] = $s;
        }
        uasort($out, fn($a, $b) => $a['order'] <=> $b['order']);
        return self::$data = $out;
    }

    /** For tests: use these standards in place of the installed ones. */
    public static function useData(?array $standards): void
    {
        self::$data = $standards;
    }

    public static function get(string $id): array
    {
        return self::all()[$id] ?? throw new HttpError(404, 'No such standard configuration.');
    }

    public static function latest(array $std): array
    {
        return $std['versions'][count($std['versions']) - 1];
    }

    public static function version(array $std, string $version): ?array
    {
        foreach ($std['versions'] as $v) {
            if ($v['version'] === $version) {
                return $v;
            }
        }
        return null;
    }

    /**
     * One version of a standard for one variant, with the level it contains
     * folded in: its controls, its settings keyed by identifier (value,
     * control, reference, variable, what it affects, and the standard that
     * contributes it), and the requirements assessed by hand.
     */
    public static function expand(string $id, string $version, string $variant): array
    {
        $std = self::get($id);
        $v = self::version($std, $version) ?? throw new HttpError(404, 'No such version of ' . $std['name'] . '.');
        $out = ['controls' => [], 'settings' => [], 'manual' => []];
        if (isset($v['includes'])) {
            $out = self::expand($v['includes']['standard'], $v['includes']['version'], $variant);
        }
        foreach ($v['controls'] as $c) {
            $out['controls'][$c['id']] = $c['title'];
        }
        foreach ($v['settings'] as $s) {
            if (in_array($variant, $s['variants'] ?? self::VARIANTS, true)) {
                $out['settings'][$s['id']] = $s + ['from' => $id];
            }
        }
        foreach ($v['manual'] as $m) {
            if (in_array($variant, $m['variants'] ?? self::VARIANTS, true)) {
                $out['manual'][] = $m + ['from' => $id];
            }
        }
        return $out;
    }

    /** The values a standard sets, with an assignment's variables in place of its defaults. */
    public static function values(array $settings, array $variables): array
    {
        $out = [];
        foreach ($settings as $sid => $s) {
            $out[$sid] = isset($s['variable']) && array_key_exists($sid, $variables) ? $variables[$sid] : $s['value'];
        }
        return $out;
    }

    /** Null when a variable's value is acceptable, otherwise why not. */
    public static function checkVariable(array $s, mixed $value): ?string
    {
        $def = Configuration::catalogue()[$s['id']] ?? null;
        if ($def === null || !isset($s['variable'])) {
            return 'This setting cannot be varied.';
        }
        if (($err = Configuration::check($def, $value)) !== null) {
            return $def['title'] . ': ' . $err;
        }
        $var = $s['variable'];
        if (isset($var['min'], $var['max']) && ($value < $var['min'] || $value > $var['max'])) {
            return $def['title'] . ': this standard allows ' . $var['min'] . ' to ' . $var['max'] . '.';
        }
        if (isset($var['allowed']) && !in_array(Configuration::text($value), $var['allowed'], true)) {
            return $def['title'] . ': this standard allows ' . implode(', ', $var['allowed']) . '.';
        }
        return null;
    }

    /** What moving from one version to another would change, for each variant. */
    public static function diff(string $id, string $from, string $to): array
    {
        $out = [];
        foreach (self::VARIANTS as $variant) {
            $a = self::expand($id, $from, $variant)['settings'];
            $b = self::expand($id, $to, $variant)['settings'];
            $rows = [];
            foreach (array_unique(array_merge(array_keys($a), array_keys($b))) as $sid) {
                $what = match (true) {
                    !isset($a[$sid]) => 'added',
                    !isset($b[$sid]) => 'removed',
                    !Configuration::same($a[$sid]['value'], $b[$sid]['value']) => 'changed',
                    default => null,
                };
                if ($what !== null) {
                    $rows[] = ['setting' => $sid, 'what' => $what, 'from' => $a[$sid]['value'] ?? null, 'to' => $b[$sid]['value'] ?? null];
                }
            }
            usort($rows, fn($x, $y) => $x['setting'] <=> $y['setting']);
            $out[$variant] = $rows;
        }
        return $out;
    }

    // --------------------------------------------------------- assignments

    public function assignments(?string $standard = null): array
    {
        $sql = "SELECT a.*, COALESCE(g.name, s.hostname) AS target_name FROM standard_assignments a
                  LEFT JOIN system_groups g ON a.target_type = 'group' AND g.id = a.target_id
                  LEFT JOIN systems s ON a.target_type = 'system' AND s.id = a.target_id
                 WHERE a.tenant_id = ?" . ($standard !== null ? ' AND a.standard = ?' : '') . ' ORDER BY a.standard, a.target_type, target_name';
        $st = $this->db->prepare($sql);
        $st->execute($standard !== null ? [$this->tenantId, $standard] : [$this->tenantId]);
        return array_map([$this, 'decode'], $st->fetchAll());
    }

    public function assignment(string $id): array
    {
        if (!Util::isUuid($id)) {
            throw new HttpError(404, 'No such assignment.');
        }
        $st = $this->db->prepare("SELECT a.*, COALESCE(g.name, s.hostname) AS target_name FROM standard_assignments a
                  LEFT JOIN system_groups g ON a.target_type = 'group' AND g.id = a.target_id
                  LEFT JOIN systems s ON a.target_type = 'system' AND s.id = a.target_id
                 WHERE a.id = ? AND a.tenant_id = ?");
        $st->execute([$id, $this->tenantId]);
        return $this->decode($st->fetch() ?: throw new HttpError(404, 'No such assignment.'));
    }

    private function decode(array $a): array
    {
        $a['exclusion_ids'] = json_decode((string) $a['exclusions'], true) ?: [];
        $a['variable_values'] = json_decode((string) $a['variables'], true) ?: [];
        return $a;
    }

    /** Checks the target of an assignment or an exception; returns the target's identifier. */
    private function target(string $type, array $in, bool $tenantAllowed = true): ?string
    {
        if (!in_array($type, $tenantAllowed ? ['tenant', 'group', 'system'] : ['group', 'system'], true)) {
            throw new HttpError(400, 'Choose what this applies to.');
        }
        if ($type === 'tenant') {
            return null;
        }
        $id = (string) ($in[$type . '_id'] ?? $in['target_id'] ?? '');
        $st = $this->db->prepare('SELECT 1 FROM ' . ($type === 'group' ? 'system_groups' : 'systems') . ' WHERE id = ? AND tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        if (!Util::isUuid($id) || $st->fetchColumn() === false) {
            throw new HttpError(400, 'Choose a ' . $type . ' of this tenant.');
        }
        return $id;
    }

    /**
     * Assigns a standard, always in audit mode: enforcement is a deliberate
     * second step, taken from the readiness view.
     */
    public function assign(array $actor, string $standard, array $in, string $ip): string
    {
        $std = self::get($standard);
        $type = (string) ($in['target_type'] ?? '');
        $target = $this->target($type, $in);
        $excl = array_values(array_unique(array_filter((array) ($in['exclusions'] ?? []), fn($g) => is_string($g) && $g !== '')));
        foreach ($excl as $g) {
            $this->target('group', ['group_id' => $g]);
        }
        $st = $this->db->prepare('SELECT 1 FROM standard_assignments WHERE tenant_id = ? AND standard = ? AND target_type = ? AND target_id <=> ?');
        $st->execute([$this->tenantId, $standard, $type, $target]);
        if ($st->fetchColumn() !== false) {
            throw new HttpError(409, $std['name'] . ' is already assigned there.');
        }
        $id = Util::uuid();
        $version = self::latest($std)['version'];
        $now = Util::sql();
        $this->db->prepare("INSERT INTO standard_assignments (id, tenant_id, standard, version, target_type, target_id, mode, exclusions, variables, created_by, created_at, updated_at)
                            VALUES (?,?,?,?,?,?, 'audit', ?, '{}', ?,?,?)")
            ->execute([$id, $this->tenantId, $standard, $version, $type, $target, json_encode($excl), $actor['id'], $now, $now]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'standard.assigned', 'standard_assignment', $id,
            ['standard' => $standard, 'version' => $version, 'target' => $type . ($target ? ':' . $target : ''), 'exclusions' => $excl], $ip);
        Identity::touch($this->db, $this->tenantId);
        return $id;
    }

    public function setMode(array $actor, string $id, string $mode, string $ip): void
    {
        $a = $this->assignment($id);
        if (!in_array($mode, ['audit', 'enforce'], true)) {
            throw new HttpError(400, 'Choose audit or enforce.');
        }
        if ($mode === $a['mode']) {
            return;
        }
        $this->db->prepare('UPDATE standard_assignments SET mode = ?, updated_at = ? WHERE id = ?')->execute([$mode, Util::sql(), $id]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'standard.mode_changed', 'standard_assignment', $id,
            ['standard' => $a['standard'], 'from' => $a['mode'], 'to' => $mode], $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    /** The settings of an assignment that may be varied, for either variant. */
    public static function variables(string $standard, string $version): array
    {
        $out = [];
        foreach (self::VARIANTS as $variant) {
            foreach (self::expand($standard, $version, $variant)['settings'] as $sid => $s) {
                if (isset($s['variable'])) {
                    if (!isset($out[$sid])) {
                        $out[$sid] = $s;
                        $out[$sid]['variants'] = [];
                    }
                    $out[$sid]['variants'][] = $variant;
                }
            }
        }
        ksort($out);
        return $out;
    }

    /** Sets an assignment's variables from the form; an empty field returns a setting to the standard's value. */
    public function setVariables(array $actor, string $id, array $post, string $ip): void
    {
        $a = $this->assignment($id);
        $vars = [];
        $cat = Configuration::catalogue();
        foreach (self::variables($a['standard'], $a['version']) as $sid => $s) {
            $raw = $post['var'][$sid] ?? '';
            if (!is_string($raw) || trim($raw) === '') {
                continue;
            }
            $v = Configuration::parse($cat[$sid], $raw);
            if (($err = self::checkVariable($s, $v)) !== null) {
                throw new HttpError(400, $err);
            }
            if (!Configuration::same($v, $s['value'])) {
                $vars[$sid] = $v;
            }
        }
        if (Configuration::same($vars, $a['variable_values'])) {
            return;
        }
        $this->db->prepare('UPDATE standard_assignments SET variables = ?, updated_at = ? WHERE id = ?')->execute([json_encode((object) $vars), Util::sql(), $id]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'standard.variables_changed', 'standard_assignment', $id,
            ['standard' => $a['standard'], 'variables' => $vars], $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    /** Moves an assignment to the newest version of its standard, keeping the variables that remain. */
    public function upgrade(array $actor, string $id, string $ip): string
    {
        $a = $this->assignment($id);
        $to = self::latest(self::get($a['standard']))['version'];
        if ($to === $a['version']) {
            throw new HttpError(409, 'This assignment already follows the newest version.');
        }
        $keep = array_intersect_key($a['variable_values'], self::variables($a['standard'], $to));
        $this->db->prepare('UPDATE standard_assignments SET version = ?, variables = ?, updated_at = ? WHERE id = ?')
            ->execute([$to, json_encode((object) $keep), Util::sql(), $id]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'standard.upgraded', 'standard_assignment', $id,
            ['standard' => $a['standard'], 'from' => $a['version'], 'to' => $to], $ip);
        Identity::touch($this->db, $this->tenantId);
        return $to;
    }

    public function unassign(array $actor, string $id, string $ip): string
    {
        $a = $this->assignment($id);
        $this->db->prepare('DELETE FROM standard_assignments WHERE id = ?')->execute([$id]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'standard.unassigned', 'standard_assignment', $id,
            ['standard' => $a['standard'], 'target' => $a['target_type'] . ($a['target_id'] ? ':' . $a['target_id'] : '')], $ip);
        Identity::touch($this->db, $this->tenantId);
        return $a['standard'];
    }

    // ----------------------------------------------------------- resolving

    /**
     * Adds a tenant's standards to what Configuration::load gathered: each
     * assignment becomes one candidate profile for each variant, reaching
     * only systems of that class, and the exceptions in force are listed.
     */
    public static function loadInto(PDO $db, string $tenantId, array &$t): void
    {
        $st = $db->prepare('SELECT * FROM standard_assignments WHERE tenant_id = ?');
        $st->execute([$tenantId]);
        $rows = $st->fetchAll();
        $st = $db->prepare("SELECT x.id, x.standard, x.setting_id, x.target_type, x.target_id, x.expires_at, x.reason, o.display_name AS owner
                              FROM config_exceptions x JOIN admins o ON o.id = x.owner_id
                             WHERE x.tenant_id = ? AND x.state = 'approved' AND x.expires_at > ?");
        $st->execute([$tenantId, Util::sql()]);
        self::add($t, $rows, $st->fetchAll());
    }

    /** The part of loadInto that needs no database: assignment rows and exceptions in force. */
    public static function add(array &$t, array $rows, array $exceptions): void
    {
        $all = self::all();
        foreach ($rows as $a) {
            $std = $all[$a['standard']] ?? null;
            if ($std === null || self::version($std, $a['version']) === null) {
                continue; // a standard withdrawn from this release is not applied
            }
            $vars = json_decode((string) $a['variables'], true) ?: [];
            foreach (self::VARIANTS as $variant) {
                $pid = 'std:' . $a['id'] . ':' . $variant;
                $t['profiles'][$pid] = ['name' => $std['name'] . ' (' . $variant . ')',
                    'settings' => self::values(self::expand($a['standard'], $a['version'], $variant)['settings'], $vars)];
                $t['assignments'][] = ['id' => $a['id'], 'profile_id' => $pid, 'target_type' => $a['target_type'], 'target_id' => $a['target_id'],
                    'mode' => $a['mode'], 'exclusion_ids' => json_decode((string) $a['exclusions'], true) ?: [], 'class' => $variant, 'standard' => $a['standard']];
            }
        }
        $t['exceptions'] = $exceptions;
    }

    /** The exceptions in force for one system. */
    public static function exceptionsFor(array $t, string $systemId, array $groupIds): array
    {
        $in = array_flip($groupIds);
        return array_values(array_filter($t['exceptions'] ?? [], fn($x) => $x['target_type'] === 'system' ? $x['target_id'] === $systemId : isset($in[$x['target_id']])));
    }

    // ----------------------------------------------------------- readiness

    /** The systems an assignment reaches, with their groups. */
    private function reached(array $a): array
    {
        $st = $this->db->prepare("SELECT id, hostname, class, os_version, agent_version, settings_reported_at FROM systems WHERE tenant_id = ? AND status = 'active' ORDER BY hostname");
        $st->execute([$this->tenantId]);
        $out = [];
        foreach ($st->fetchAll() as $s) {
            $groups = Identity::systemGroupsOf($this->db, $this->tenantId, $s['id'], $s['class']);
            if (array_intersect($a['exclusion_ids'], $groups) !== []) {
                continue;
            }
            $hit = match ($a['target_type']) {
                'system' => $a['target_id'] === $s['id'],
                'group' => in_array($a['target_id'], $groups, true),
                default => true,
            };
            if ($hit) {
                $out[] = $s + ['groups' => $groups];
            }
        }
        return $out;
    }

    /** Critical and high fixes outstanding for longer than Cyber Essentials allows, by system. */
    private function overdue(): array
    {
        $st = $this->db->prepare("SELECT v.system_id, COUNT(DISTINCT v.advisory_id) FROM system_vulnerabilities v
                                    JOIN systems s ON s.id = v.system_id AND s.tenant_id = ?
                                    JOIN advisories a ON a.id = v.advisory_id AND a.priority IN ('critical','high')
                                   WHERE v.resolved_at IS NULL AND v.fix = 'available' AND v.fix_since < ? GROUP BY v.system_id");
        $st->execute([$this->tenantId, gmdate('Y-m-d H:i:s', time() - self::CE_DAYS * 86400)]);
        return array_map('intval', $st->fetchAll(PDO::FETCH_KEY_PAIR));
    }

    /**
     * Readiness: for every system an assignment reaches, each setting of
     * the standard as met, not met, waiting for the agent, excepted or not
     * applicable, with what a change would affect; totals by control.
     */
    public function readiness(string $id): array
    {
        $a = $this->assignment($id);
        $std = self::get($a['standard']);
        $cat = Configuration::catalogue();
        $t = Configuration::load($this->db, $this->tenantId);
        $overdue = $a['standard'] === 'ce' ? $this->overdue() : null;
        $rep = $this->db->prepare('SELECT setting_id, desired, current, state, detail FROM system_settings WHERE system_id = ?');
        $st = $this->db->prepare("SELECT setting_id, target_type, target_id FROM config_exceptions WHERE tenant_id = ? AND standard = ? AND state = 'pending'");
        $st->execute([$this->tenantId, $a['standard']]);
        $asked = $st->fetchAll();
        $systems = [];
        $controls = [];
        $totals = array_fill_keys(['met', 'not_met', 'waiting', 'excepted', 'not_applicable'], 0);
        $manual = [];
        foreach ($this->reached($a) as $s) {
            $variant = $s['class'];
            $exp = self::expand($a['standard'], $a['version'], $variant);
            $want = self::values($exp['settings'], $a['variable_values']);
            $resolved = Configuration::resolve($t, $s['id'], $s['groups'], $variant);
            $exceptions = array_column(array_filter(self::exceptionsFor($t, $s['id'], $s['groups']), fn($x) => $x['standard'] === $a['standard']), null, 'setting_id');
            $rep->execute([$s['id']]);
            $reported = array_column($rep->fetchAll(), null, 'setting_id');
            $rows = [];
            $count = array_fill_keys(array_keys($totals), 0);
            foreach ($exp['settings'] as $sid => $e) {
                $def = $cat[$sid];
                $win = $resolved[$sid]['winner'] ?? null;
                $r = $reported[$sid] ?? null;
                $detail = '';
                if (isset($exceptions[$sid])) {
                    $x = $exceptions[$sid];
                    $status = 'excepted';
                    $detail = 'Excepted until ' . substr((string) $x['expires_at'], 0, 10) . '; ' . $x['owner'] . ' owns the risk.';
                } elseif ($win === null) {
                    $status = 'unknown';
                } elseif (!Configuration::same($win['value'], $want[$sid]) && Configuration::stricter($def, $win['value'], $want[$sid]) > 0) {
                    $status = 'overridden';
                    $detail = '“' . $win['profile'] . '” sets ' . Configuration::display($def, $win['value']) . ', which is less strict.';
                } elseif ($r === null || !Configuration::reportedIs((string) $r['desired'], $win['value'])) {
                    $status = 'unknown';
                    $detail = 'Not yet reported by the agent.';
                } else {
                    $status = match ($r['state']) {
                        'compliant', 'changed' => 'met',
                        'different' => 'not_met',
                        'not_applicable' => 'not_applicable',
                        'pending_restart', 'provisional' => $r['state'],
                        'reverted' => 'reverted',
                        'failed' => 'failed',
                        default => 'unknown',
                    };
                    $detail = (string) ($r['detail'] ?? '');
                }
                $group = $this->bucket($status);
                $count[$group]++;
                $controls[$e['control']] ??= ['title' => $exp['controls'][$e['control']] ?? $e['control']] + array_fill_keys(array_keys($totals), 0);
                $controls[$e['control']][$group]++;
                $rows[] = ['setting' => $sid, 'title' => $def['title'], 'control' => $e['control'], 'ref' => $e['ref'], 'from' => $e['from'],
                    'want' => $want[$sid], 'current' => $r['current'] ?? null, 'status' => $status, 'detail' => $detail,
                    'affects' => in_array($group, ['not_met', 'waiting'], true) && $status !== 'overridden' ? ($e['affects'] ?? '') : '',
                    'mode' => $win['mode'] ?? $a['mode'],
                    'asked' => array_filter($asked, fn($x) => $x['setting_id'] === $sid && ($x['target_type'] === 'system' ? $x['target_id'] === $s['id'] : in_array($x['target_id'], $s['groups'], true))) !== []];
            }
            foreach ($exp['manual'] as $m) {
                $manual[$m['control'] . '|' . $m['title']] = $m + ['control_title' => $exp['controls'][$m['control']] ?? $m['control']];
            }
            foreach ($count as $k => $n) {
                $totals[$k] += $n;
            }
            $systems[] = ['id' => $s['id'], 'hostname' => $s['hostname'], 'variant' => $variant, 'release' => $s['os_version'],
                'reported_at' => $s['settings_reported_at'], 'supported' => Configuration::agentSupports($s['agent_version']),
                'count' => $count, 'rows' => $rows, 'overdue' => $overdue[$s['id']] ?? ($overdue === null ? null : 0),
                'affecting' => count(array_filter($rows, fn($r) => $r['affects'] !== ''))];
        }
        $latest = self::latest($std)['version'];
        return ['assignment' => $a, 'standard' => $std, 'version' => self::version($std, $a['version']), 'systems' => $systems,
            'controls' => $controls, 'totals' => $totals, 'manual' => array_values($manual),
            'newer' => $latest !== $a['version'] ? ['version' => $latest, 'diff' => self::diff($a['standard'], $a['version'], $latest)] : null];
    }

    private function bucket(string $status): string
    {
        return match (true) {
            in_array($status, self::MET, true) => 'met',
            in_array($status, self::NOT_MET, true) => 'not_met',
            in_array($status, self::WAITING, true) => 'waiting',
            default => $status,
        };
    }

    // ---------------------------------------------------------- exceptions

    public function exceptions(): array
    {
        $st = $this->db->prepare("SELECT x.*, o.display_name AS owner_name, r.username AS requested_by_name, COALESCE(g.name, s.hostname) AS target_name
                                    FROM config_exceptions x JOIN admins o ON o.id = x.owner_id JOIN admins r ON r.id = x.requested_by
                                    LEFT JOIN system_groups g ON x.target_type = 'group' AND g.id = x.target_id
                                    LEFT JOIN systems s ON x.target_type = 'system' AND s.id = x.target_id
                                   WHERE x.tenant_id = ? ORDER BY FIELD(x.state, 'pending', 'approved', 'expired', 'revoked', 'rejected'), x.expires_at");
        $st->execute([$this->tenantId]);
        return $st->fetchAll();
    }

    /** The administrators who can own a risk. */
    public function owners(): array
    {
        $st = $this->db->prepare("SELECT id, display_name, username FROM admins WHERE tenant_id = ? AND status = 'active' ORDER BY display_name");
        $st->execute([$this->tenantId]);
        return $st->fetchAll();
    }

    /** Asks for an exception. It is in force only once a second administrator approves it. */
    public function requestException(array $actor, array $in, string $ip): string
    {
        $std = self::get((string) ($in['standard'] ?? ''));
        $sid = (string) ($in['setting_id'] ?? '');
        $inStandard = false;
        foreach ($std['versions'] as $v) {
            foreach (self::VARIANTS as $variant) {
                $inStandard = $inStandard || isset(self::expand($std['id'], $v['version'], $variant)['settings'][$sid]);
            }
        }
        if (!$inStandard) {
            throw new HttpError(400, 'That setting is not part of ' . $std['name'] . '.');
        }
        $type = (string) ($in['target_type'] ?? '');
        $target = $this->target($type, $in, false);
        $reason = trim(preg_replace('/\s+/', ' ', (string) ($in['reason'] ?? '')));
        if (mb_strlen($reason) < 10 || mb_strlen($reason) > 500) {
            throw new HttpError(400, 'Give the reason for the exception, in 10 to 500 characters.');
        }
        $owner = (string) ($in['owner_id'] ?? '');
        $st = $this->db->prepare("SELECT display_name FROM admins WHERE id = ? AND tenant_id = ? AND status = 'active'");
        $st->execute([$owner, $this->tenantId]);
        $ownerName = $st->fetchColumn();
        if (!Util::isUuid($owner) || $ownerName === false) {
            throw new HttpError(400, 'Choose the person who owns the risk.');
        }
        $date = (string) ($in['expires'] ?? '');
        $d = \DateTimeImmutable::createFromFormat('!Y-m-d', $date, new \DateTimeZone('UTC'));
        $today = new \DateTimeImmutable('today', new \DateTimeZone('UTC'));
        if ($d === false || $d->format('Y-m-d') !== $date || $d <= $today || $d > $today->modify('+' . self::EXCEPTION_MAX_DAYS . ' days')) {
            throw new HttpError(400, 'Choose an expiry date after today and within a year.');
        }
        $st = $this->db->prepare("SELECT 1 FROM config_exceptions WHERE tenant_id = ? AND standard = ? AND setting_id = ? AND target_type = ? AND target_id = ?
                                    AND (state = 'pending' OR (state = 'approved' AND expires_at > ?))");
        $st->execute([$this->tenantId, $std['id'], $sid, $type, $target, Util::sql()]);
        if ($st->fetchColumn() !== false) {
            throw new HttpError(409, 'An exception for this setting there is already in force or waiting for approval.');
        }
        $id = Util::uuid();
        $title = Configuration::catalogue()[$sid]['title'];
        $this->db->beginTransaction();
        try {
            $this->db->prepare('INSERT INTO config_exceptions (id, tenant_id, standard, setting_id, target_type, target_id, reason, owner_id, expires_at, requested_by, requested_at)
                                VALUES (?,?,?,?,?,?,?,?,?,?,?)')
                ->execute([$id, $this->tenantId, $std['id'], $sid, $type, $target, $reason, $owner, $d->format('Y-m-d 00:00:00'), $actor['id'], Util::sql()]);
            $approval = (new Access($this->db, $this->tenantId))->request($actor, 'config_exception', ['exception_id' => $id],
                'Except “' . $title . '” from ' . $std['name'] . ' on ' . $type . ' ' . $this->targetName($type, $target) . ' until ' . $d->format('Y-m-d') . ' (' . $ownerName . ' owns the risk)', $ip);
            $this->db->prepare('UPDATE config_exceptions SET approval_id = ? WHERE id = ?')->execute([$approval, $id]);
            Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'exception.requested', 'config_exception', $id,
                ['standard' => $std['id'], 'setting' => $sid, 'target' => $type . ':' . $target, 'owner' => $owner, 'expires' => $d->format('Y-m-d'), 'reason' => $reason], $ip);
            $this->db->commit();
        } catch (\Throwable $e) {
            $this->db->rollBack();
            throw $e;
        }
        return $id;
    }

    private function targetName(string $type, string $id): string
    {
        $st = $this->db->prepare($type === 'group' ? 'SELECT name FROM system_groups WHERE id = ?' : 'SELECT hostname FROM systems WHERE id = ?');
        $st->execute([$id]);
        return (string) $st->fetchColumn();
    }

    /** Called when a second administrator approves the request. */
    public function approveException(string $id): void
    {
        $st = $this->db->prepare("UPDATE config_exceptions SET state = 'approved', decided_at = ? WHERE id = ? AND tenant_id = ? AND state = 'pending' AND expires_at > ?");
        $st->execute([Util::sql(), $id, $this->tenantId, Util::sql()]);
        if ($st->rowCount() !== 1) {
            throw new HttpError(409, 'This exception is no longer waiting, or its expiry has passed. Reject the request.');
        }
        Identity::touch($this->db, $this->tenantId);
    }

    public function rejectException(string $id): void
    {
        $this->db->prepare("UPDATE config_exceptions SET state = 'rejected', decided_at = ? WHERE id = ? AND tenant_id = ? AND state = 'pending'")
            ->execute([Util::sql(), $id, $this->tenantId]);
    }

    /**
     * Ends an exception early, or withdraws one still waiting. Making a
     * standard apply again needs no approval.
     */
    public function revokeException(array $actor, string $id, string $ip): void
    {
        if (!Util::isUuid($id)) {
            throw new HttpError(404, 'No such exception.');
        }
        $this->db->beginTransaction();
        try {
            $st = $this->db->prepare("SELECT * FROM config_exceptions WHERE id = ? AND tenant_id = ? AND state IN ('pending','approved') FOR UPDATE");
            $st->execute([$id, $this->tenantId]);
            $x = $st->fetch() ?: throw new HttpError(404, 'No such exception is waiting or in force.');
            $now = Util::sql();
            $this->db->prepare("UPDATE config_exceptions SET state = 'revoked', ended_by = ?, ended_at = ? WHERE id = ?")->execute([$actor['id'], $now, $id]);
            if ($x['state'] === 'pending' && $x['approval_id'] !== null) {
                $this->db->prepare("UPDATE approvals SET state = 'rejected', decided_by = ?, decided_at = ? WHERE id = ? AND state = 'pending'")
                    ->execute([$actor['id'], $now, $x['approval_id']]);
            }
            Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'exception.revoked', 'config_exception', $id,
                ['standard' => $x['standard'], 'setting' => $x['setting_id'], 'was' => $x['state']], $ip);
            if ($x['state'] === 'approved') {
                Identity::touch($this->db, $this->tenantId);
            }
            $this->db->commit();
        } catch (\Throwable $e) {
            $this->db->rollBack();
            throw $e;
        }
    }

    /**
     * Run by the worker. Gives each owner notice of an exception expiring
     * within a week, by alert and by mail, once; ends exceptions whose
     * expiry has passed, so that the setting is enforced again.
     */
    public static function watch(PDO $db, string $tenantId): void
    {
        $events = new Events($db);
        $now = Util::sql();
        $label = function (array $x): string {
            $std = self::all()[$x['standard']]['name'] ?? $x['standard'];
            $title = Configuration::catalogue()[$x['setting_id']]['title'] ?? $x['setting_id'];
            return "the exception to {$std} for “{$title}” on {$x['target_type']} {$x['target_name']}";
        };
        $q = "SELECT x.*, o.display_name AS owner_name, o.email AS owner_email, COALESCE(g.name, s.hostname) AS target_name
                FROM config_exceptions x JOIN admins o ON o.id = x.owner_id
                LEFT JOIN system_groups g ON x.target_type = 'group' AND g.id = x.target_id
                LEFT JOIN systems s ON x.target_type = 'system' AND s.id = x.target_id
               WHERE x.tenant_id = ? AND x.state = 'approved' AND x.expires_at ";
        $st = $db->prepare($q . '<= ?');
        $st->execute([$tenantId, $now]);
        $ended = $st->fetchAll();
        foreach ($ended as $x) {
            $db->prepare("UPDATE config_exceptions SET state = 'expired', ended_at = ? WHERE id = ? AND state = 'approved'")->execute([$now, $x['id']]);
            Audit::record($db, $tenantId, 'system', 'lintune-worker', 'lintune-worker', 'exception.expired', 'config_exception', $x['id'],
                ['standard' => $x['standard'], 'setting' => $x['setting_id']]);
        }
        if ($ended !== []) {
            Identity::touch($db, $tenantId);
        }
        $open = [];
        $st = $db->prepare($q . '<= ?');
        $st->execute([$tenantId, gmdate('Y-m-d H:i:s', time() + self::NOTICE_DAYS * 86400)]);
        foreach ($st->fetchAll() as $x) {
            $when = substr((string) $x['expires_at'], 0, 10);
            $events->raise($tenantId, 'config.exception_expiring', 'warning', 'config_exception', $x['id'],
                ucfirst($label($x)) . " ends on {$when}; the setting is then enforced again. {$x['owner_name']} owns the risk.");
            $open[] = $x['id'];
            if ($x['notice_at'] === null) {
                Mail::queue($db, (string) $x['owner_email'], 'LinTune: an exception you own ends on ' . $when,
                    "You own the risk accepted by " . $label($x) . ".\n\nReason given: {$x['reason']}\n\nIt ends on {$when} at 00:00 UTC, "
                    . "and the setting is then enforced again. If the exception is still needed, ask for a new one before then.\n");
                $db->prepare('UPDATE config_exceptions SET notice_at = ? WHERE id = ?')->execute([$now, $x['id']]);
            }
        }
        $events->clearExcept($tenantId, 'config.exception_expiring', $open);
    }
}
