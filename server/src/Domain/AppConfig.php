<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\HttpError;
use LinTune\Core\Util;
use LinTune\Core\Valkey;
use PDO;

/**
 * Application configuration. A profile sets the configuration of one
 * application, named by its definition in the catalogue built into LinTune:
 * keys set in a file, whole files, and files rendered from logic-less
 * templates. Profiles are kept in revisions and assigned like operating
 * system profiles. Templates take their values from variables defined for
 * the tenant, a group or a system, from the system's facts, and from
 * secrets, which are sealed to the signing service's secrets key as they are
 * entered and sealed again by it to each system's own key: nothing on this
 * server can read one.
 *
 * The checks here mirror those of the signing service and the agent (see
 * core/resources and core/appcfg), so that a profile is refused when it is
 * saved, with a reason, and not later when a manifest is signed.
 */
final class AppConfig
{
    public const AGENT_MIN = '0.12.0';
    public const RANK = ['system' => 3, 'group' => 2, 'tenant' => 1];
    public const KINDS = ['set' => 'Set a key', 'file' => 'A whole file', 'template' => 'A file from a template'];
    public const STATES = ['compliant', 'changed', 'different', 'failed', 'not_installed'];
    public const ITEM_STATES = ['compliant', 'changed', 'different', 'failed', 'not_applicable', 'not_installed'];
    public const MAX_ITEMS = 200;
    public const MAX_CONTENT = 262144;
    public const FACTS = ['hostname' => 'The system\'s host name', 'fqdn' => 'The system\'s fully qualified name', 'system_id' => 'LinTune\'s identifier for the system',
        'tenant' => 'The tenant\'s short name', 'class' => 'workstation or server', 'os_release' => 'The Ubuntu release, such as 26.04',
        'address' => 'The system\'s main IPv4 address', 'address6' => 'The system\'s main IPv6 address'];
    private const NAME_RE = '/^[a-z][a-z0-9_]{0,39}$/';

    private static ?array $definitions = null;

    public function __construct(private PDO $db, private string $tenantId)
    {
    }

    public static function agentSupports(?string $v): bool
    {
        return $v !== null && $v !== '' && version_compare($v, self::AGENT_MIN, '>=');
    }

    // --------------------------------------------------------- definitions

    /** @return array<string, array> the application definitions, by id */
    public static function definitions(): array
    {
        if (self::$definitions !== null) {
            return self::$definitions;
        }
        foreach ([dirname(__DIR__, 2) . '/data/applications.json', dirname(__DIR__, 3) . '/core/catalogue/applications.json'] as $path) {
            if (is_readable($path)) {
                $doc = json_decode((string) file_get_contents($path), true);
                break;
            }
        }
        if (!is_array($doc['applications'] ?? null)) {
            throw new \RuntimeException('the application definitions are missing');
        }
        self::$definitions = [];
        foreach ($doc['applications'] as $a) {
            $targets = [];
            foreach ($a['targets'] as $t) {
                $targets[$t['id']] = $t + ['mode' => '0644', 'secrets' => false, 'whole' => false, 'units' => [], 'action' => '', 'format' => '', 'hint' => ''];
            }
            $a['targets'] = $targets;
            self::$definitions[$a['id']] = $a;
        }
        return self::$definitions;
    }

    public static function definition(string $id): array
    {
        $d = self::definitions()[$id] ?? null;
        if ($d === null) {
            throw new HttpError(404, 'LinTune has no definition of that application.');
        }
        return $d;
    }

    public static function structured(array $t): bool
    {
        return ($t['format'] ?? '') !== '';
    }

    public static function wholeFiles(array $t): bool
    {
        return isset($t['dir']) || !empty($t['whole']);
    }

    /** What a target is, in words, for the console. */
    public static function describeTarget(array $t): string
    {
        $where = $t['path'] ?? $t['dir'];
        $what = isset($t['dir']) ? 'files named ' . $t['names'] . ' in ' . $where : $where;
        $how = [];
        if (self::structured($t)) {
            $how[] = 'keys in ' . strtoupper($t['format']);
        }
        if (self::wholeFiles($t)) {
            $how[] = 'whole files';
        }
        if (!empty($t['secrets'])) {
            $how[] = 'may hold secrets';
        }
        if ($t['units'] !== []) {
            $how[] = $t['action'] . 's ' . implode(', ', $t['units']);
        }
        return $what . ' (' . implode('; ', $how) . ')';
    }

    // ----------------------------------------------------------- templates

    /**
     * Parses a template as the agent will. Returns the names it refers to,
     * as "var.x", "fact.x" or "secret.x", or throws with what is wrong.
     */
    public static function templateRefs(string $text): array
    {
        if (!mb_check_encoding($text, 'UTF-8') || str_contains($text, "\0")) {
            throw new HttpError(400, 'not valid text');
        }
        $refs = [];
        $stack = [];
        $offset = 0;
        while (($i = strpos($text, '{{', $offset)) !== false) {
            $j = strpos($text, '}}', $i);
            if ($j === false) {
                throw new HttpError(400, 'a tag at character ' . ($i + 1) . ' is not closed');
            }
            $tag = trim(substr($text, $i + 2, $j - $i - 2));
            $offset = $j + 2;
            if ($tag === '') {
                throw new HttpError(400, 'an empty tag at character ' . ($i + 1));
            }
            $c = $tag[0];
            if ($c === '!') {
                continue;
            }
            if ($c === '/') {
                $name = trim(substr($tag, 1));
                $open = array_pop($stack);
                if ($open === null) {
                    throw new HttpError(400, "{{/{$name}}} closes nothing");
                }
                if ($open !== $name) {
                    throw new HttpError(400, "{{/{$name}}} found where {{/{$open}}} was expected");
                }
                continue;
            }
            $section = $c === '#' || $c === '^';
            $name = $section ? trim(substr($tag, 1)) : $tag;
            if (!$section && strpbrk($tag, '{}<>=&') !== false) {
                throw new HttpError(400, "{{{$tag}}} is not a tag LinTune understands");
            }
            $ref = self::splitName($name);
            if ($ref === null) {
                throw new HttpError(400, "{{{$name}}}: names are var.name, fact.name or secret.name, with a fact LinTune knows");
            }
            if ($ref[0] === '' && $stack === []) {
                throw new HttpError(400, "{{{$name}}}: outside a section, a name needs var., fact. or secret. before it");
            }
            if ($section) {
                if ($ref[0] === 'secret' || $name === '.') {
                    throw new HttpError(400, "{{#{$name}}}: sections are over variables or their fields");
                }
                if (count($stack) >= 4) {
                    throw new HttpError(400, 'sections are nested more than 4 deep');
                }
                $stack[] = $name;
            }
            if ($ref[0] !== '') {
                $refs[$ref[0] . '.' . $ref[1]] = true;
            }
        }
        if ($stack !== []) {
            throw new HttpError(400, '{{#' . end($stack) . '}} is not closed');
        }
        $refs = array_keys($refs);
        sort($refs);
        return $refs;
    }

    private static function splitName(string $name): ?array
    {
        if ($name === '.') {
            return ['', '.'];
        }
        if (str_contains($name, '.')) {
            [$ns, $n] = explode('.', $name, 2);
            return match ($ns) {
                'var', 'secret' => preg_match(self::NAME_RE, $n) ? [$ns, $n] : null,
                'fact' => isset(self::FACTS[$n]) ? [$ns, $n] : null,
                default => null,
            };
        }
        return preg_match(self::NAME_RE, $name) ? ['', $name] : null;
    }

    /** The names the templates in a value's strings refer to. */
    public static function valueRefs(mixed $v): array
    {
        $refs = [];
        if (is_array($v)) {
            array_walk_recursive($v, function ($x) use (&$refs) {
                if (is_string($x) && str_contains($x, '{{')) {
                    $refs = array_merge($refs, self::templateRefs($x));
                }
            });
        } elseif (is_string($v) && str_contains($v, '{{')) {
            $refs = self::templateRefs($v);
        }
        $refs = array_values(array_unique($refs));
        sort($refs);
        return $refs;
    }

    // --------------------------------------------------------------- items

    /** Splits a key written as "a / b / c"; "~1" stands for "/" and "~0" for "~". */
    public static function parseKey(string $text): array
    {
        $parts = array_map(fn($p) => str_replace(['~1', '~0'], ['/', '~'], trim($p)), explode('/', $text));
        return array_values(array_filter($parts, fn($p) => $p !== ''));
    }

    public static function keyText(array $key): string
    {
        return implode(' / ', array_map(fn($p) => str_replace(['~', '/'], ['~0', '~1'], $p), $key));
    }

    private static function checkKey(string $format, array $key): void
    {
        if ($key === [] || count($key) > 16) {
            throw new HttpError(400, 'a key has 1 to 16 parts, separated by /');
        }
        foreach ($key as $p) {
            if ($p === '' || strlen($p) > 200 || preg_match('/[\x00\r\n\t]/', $p)) {
                throw new HttpError(400, 'each part of a key is a single line of up to 200 characters');
            }
        }
        switch ($format) {
            case 'ini':
                if (count($key) > 2) {
                    throw new HttpError(400, 'an INI key is a name, or a section and a name');
                }
                foreach ($key as $p) {
                    if (strpbrk($p, '=[];#"') !== false || trim($p) !== $p) {
                        throw new HttpError(400, "\"{$p}\" cannot be an INI section or name");
                    }
                }
                break;
            case 'xml':
                foreach ($key as $i => $p) {
                    $n = $p;
                    if (str_starts_with($p, '@')) {
                        if ($i !== count($key) - 1 || $i === 0) {
                            throw new HttpError(400, 'an attribute (@name) can only be the last part, after an element');
                        }
                        $n = substr($p, 1);
                    }
                    if (!preg_match('/^[A-Za-z_][A-Za-z0-9._-]{0,100}$/', $n)) {
                        throw new HttpError(400, "\"{$n}\" is not an XML name");
                    }
                }
                break;
            case 'yaml':
                foreach ($key as $p) {
                    if (strpbrk($p, ':#{}[]') !== false) {
                        throw new HttpError(400, "\"{$p}\" cannot be a YAML key LinTune sets");
                    }
                }
                break;
        }
    }

    private static function hasNull(mixed $v): bool
    {
        if ($v === null) {
            return true;
        }
        if (is_array($v)) {
            foreach ($v as $x) {
                if (self::hasNull($x)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static function checkValue(string $format, mixed $v): void
    {
        if (strlen((string) json_encode($v)) > 65536) {
            throw new HttpError(400, 'a value is at most 64 KiB');
        }
        if ($format === 'ini' || $format === 'xml') {
            if (!is_string($v) && !is_int($v) && !is_float($v) && !is_bool($v)) {
                throw new HttpError(400, 'the value is text, a number, or true or false');
            }
            if ($format === 'ini' && is_string($v) && preg_match('/[\r\n]/', $v)) {
                throw new HttpError(400, 'an INI value is a single line');
            }
        }
        if ($format === 'toml' && self::hasNull($v)) {
            throw new HttpError(400, 'TOML has no empty value');
        }
    }

    /**
     * Checks a profile's items against its application's definition, as the
     * signing service will, and returns them in a canonical form.
     */
    public static function checkItems(string $app, array $items): array
    {
        $def = self::definition($app);
        if (count($items) > self::MAX_ITEMS) {
            throw new HttpError(400, 'A profile has at most ' . self::MAX_ITEMS . ' items.');
        }
        $out = [];
        $seen = [];
        $forms = [];
        foreach (array_values($items) as $i => $it) {
            $n = $i + 1;
            $t = $def['targets'][$it['target'] ?? ''] ?? null;
            try {
                if ($t === null) {
                    throw new HttpError(400, 'choose where it goes');
                }
                $kind = (string) ($it['kind'] ?? '');
                $clean = ['target' => $t['id'], 'kind' => $kind];
                switch ($kind) {
                    case 'set':
                        if (!self::structured($t)) {
                            throw new HttpError(400, 'keys cannot be set in ' . $t['title'] . '; it takes whole files');
                        }
                        $key = array_values(array_map('strval', (array) ($it['key'] ?? [])));
                        self::checkKey($t['format'], $key);
                        $clean['key'] = $key;
                        if (!empty($it['remove'])) {
                            $clean['remove'] = true;
                        } else {
                            if (!array_key_exists('value', $it)) {
                                throw new HttpError(400, 'a key needs a value, or to be removed');
                            }
                            self::checkValue($t['format'], $it['value']);
                            self::valueRefs($it['value']);
                            $clean['value'] = $it['value'];
                        }
                        $id = $t['id'] . "\0" . json_encode($key);
                        $form = 'keys';
                        break;
                    case 'file':
                    case 'template':
                        if (!self::wholeFiles($t)) {
                            throw new HttpError(400, $t['title'] . ' takes keys, not whole files');
                        }
                        $name = (string) ($it['name'] ?? '');
                        if (isset($t['dir'])) {
                            if (!preg_match('~' . $t['names'] . '~D', $name)) {
                                throw new HttpError(400, "\"{$name}\" is not a name allowed in {$t['dir']}: it must match {$t['names']}");
                            }
                            $clean['name'] = $name;
                        } elseif ($name !== '') {
                            throw new HttpError(400, $t['title'] . ' is a single file and takes no name');
                        }
                        $content = str_replace("\r\n", "\n", (string) ($it['content'] ?? ''));
                        if (strlen($content) > self::MAX_CONTENT || !mb_check_encoding($content, 'UTF-8') || str_contains($content, "\0")) {
                            throw new HttpError(400, 'the content is text of at most 256 KiB');
                        }
                        if ($kind === 'template') {
                            self::templateRefs($content);
                        } elseif (($t['syntax'] ?? '') === 'json' && (trim($content) === '' || json_decode($content) === null && json_last_error() !== JSON_ERROR_NONE)) {
                            throw new HttpError(400, 'the file must be JSON');
                        }
                        $clean['content'] = $content;
                        $id = $t['id'] . "\0" . $name;
                        $form = 'whole';
                        break;
                    default:
                        throw new HttpError(400, 'choose what the item is');
                }
                foreach (self::itemRefs($clean) as $r) {
                    if (str_starts_with($r, 'secret.') && empty($t['secrets'])) {
                        throw new HttpError(400, $t['title'] . ' may not hold secrets');
                    }
                }
                if (isset($seen[$id])) {
                    throw new HttpError(400, 'the same file or key is managed twice');
                }
                $seen[$id] = true;
                $forms[$t['id']][$form] = true;
                if (isset($t['path']) && count($forms[$t['id']]) > 1) {
                    throw new HttpError(400, $t['title'] . ' is managed both whole and by its keys');
                }
            } catch (HttpError $e) {
                throw new HttpError(400, "Item {$n}: " . rtrim($e->getMessage(), '.') . '.');
            }
            $out[] = $clean;
        }
        return $out;
    }

    /** The names an item refers to. */
    public static function itemRefs(array $it): array
    {
        return match ($it['kind']) {
            'template' => self::templateRefs((string) $it['content']),
            'set' => empty($it['remove']) ? self::valueRefs($it['value'] ?? null) : [],
            default => [],
        };
    }

    /**
     * Reads the items from the profile form. A value for a key is read as
     * JSON where it is JSON, and as text otherwise, except that INI and XML
     * values are always text.
     */
    public static function itemsFrom(string $app, array $post): array
    {
        $def = self::definition($app);
        $items = [];
        foreach ((array) ($post['item'] ?? []) as $row) {
            if (!is_array($row) || ($row['delete'] ?? '') === '1') {
                continue;
            }
            $target = (string) ($row['target'] ?? '');
            $kind = (string) ($row['kind'] ?? '');
            $blank = trim((string) ($row['key'] ?? '')) === '' && trim((string) ($row['name'] ?? '')) === '' && trim((string) ($row['content'] ?? '')) === ''
                && trim((string) ($row['value'] ?? '')) === '' && ($row['remove'] ?? '') !== '1';
            if ($blank) {
                continue;
            }
            $it = ['target' => $target, 'kind' => $kind];
            // The form has one field for a key or a file name.
            $keyText = trim((string) ($row['key'] ?? '')) !== '' ? (string) $row['key'] : (string) ($row['name'] ?? '');
            if ($kind === 'set') {
                $it['key'] = self::parseKey($keyText);
                if (($row['remove'] ?? '') === '1') {
                    $it['remove'] = true;
                } else {
                    $raw = trim(str_replace("\r\n", "\n", (string) ($row['value'] ?? '')));
                    $format = $def['targets'][$target]['format'] ?? '';
                    if ($format === 'ini' || $format === 'xml') {
                        $it['value'] = $raw;
                    } else {
                        $decoded = json_decode($raw, true);
                        $it['value'] = $raw !== '' && json_last_error() === JSON_ERROR_NONE ? $decoded : $raw;
                    }
                }
            } else {
                $it['name'] = trim(trim((string) ($row['name'] ?? '')) !== '' ? (string) $row['name'] : $keyText);
                $it['content'] = (string) ($row['content'] ?? '');
            }
            $items[] = $it;
        }
        return $items;
    }

    // ------------------------------------------------------------ profiles

    public function profiles(): array
    {
        $st = $this->db->prepare('SELECT p.*, r.items, (SELECT COUNT(*) FROM appcfg_assignments a WHERE a.profile_id = p.id) AS assignments
                                    FROM appcfg_profiles p JOIN appcfg_revisions r ON r.profile_id = p.id AND r.revision = p.revision
                                   WHERE p.tenant_id = ? ORDER BY p.app, p.name');
        $st->execute([$this->tenantId]);
        return array_map(function ($p) {
            $p['items'] = json_decode((string) $p['items'], true) ?: [];
            return $p;
        }, $st->fetchAll());
    }

    public function profile(string $id): array
    {
        $st = $this->db->prepare('SELECT p.*, r.items FROM appcfg_profiles p JOIN appcfg_revisions r ON r.profile_id = p.id AND r.revision = p.revision
                                   WHERE p.id = ? AND p.tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        $p = $st->fetch();
        if (!$p) {
            throw new HttpError(404, 'No such profile.');
        }
        $p['items'] = json_decode((string) $p['items'], true) ?: [];
        return $p;
    }

    public function revisions(string $id): array
    {
        $st = $this->db->prepare('SELECT profile_id, revision, note, author, reverted_from, created_at, JSON_LENGTH(items) AS n FROM appcfg_revisions WHERE profile_id = ? ORDER BY revision DESC');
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
        $app = (string) ($in['app'] ?? '');
        self::definition($app);
        $id = Util::uuid();
        $now = Util::sql();
        $this->db->beginTransaction();
        try {
            $this->db->prepare('INSERT INTO appcfg_profiles (id, tenant_id, app, name, description, revision, created_by, created_at, updated_at) VALUES (?,?,?,?,?,1,?,?,?)')
                ->execute([$id, $this->tenantId, $app, $f['name'], $f['description'], $actor['id'], $now, $now]);
            $this->db->prepare('INSERT INTO appcfg_revisions (profile_id, revision, items, note, author_id, author, created_at) VALUES (?,1,?,?,?,?,?)')
                ->execute([$id, '[]', 'Created', $actor['id'], $actor['username'], $now]);
            $this->db->commit();
        } catch (\PDOException $e) {
            $this->db->rollBack();
            throw new HttpError(409, 'A profile with that name already exists.');
        }
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'appconfig.profile_created', 'app_profile', $id, $f + ['app' => $app], $ip);
        return $id;
    }

    /** Saves the items as a new revision, which takes effect at once. */
    public function save(array $actor, string $id, array $in, array $items, string $ip, ?int $revertedFrom = null): int
    {
        $p = $this->profile($id);
        $f = $this->fields($in + ['name' => $p['name'], 'description' => $p['description']]);
        $note = trim((string) ($in['note'] ?? ''));
        if (mb_strlen($note) > 500) {
            throw new HttpError(400, 'The note is limited to 500 characters.');
        }
        $items = self::checkItems($p['app'], $items);
        if (Configuration::same($items, $p['items']) && $f['name'] === $p['name'] && $f['description'] === $p['description'] && $revertedFrom === null) {
            return (int) $p['revision'];
        }
        $rev = (int) $p['revision'] + 1;
        $now = Util::sql();
        $this->db->beginTransaction();
        try {
            $this->db->prepare('INSERT INTO appcfg_revisions (profile_id, revision, items, note, author_id, author, reverted_from, created_at) VALUES (?,?,?,?,?,?,?,?)')
                ->execute([$id, $rev, json_encode($items, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), $note !== '' ? $note : ($revertedFrom !== null ? "Reverted to revision {$revertedFrom}" : ''),
                           $actor['id'], $actor['username'], $revertedFrom, $now]);
            $this->db->prepare('UPDATE appcfg_profiles SET revision = ?, name = ?, description = ?, updated_at = ? WHERE id = ?')
                ->execute([$rev, $f['name'], $f['description'], $now, $id]);
            $this->db->commit();
        } catch (\PDOException $e) {
            $this->db->rollBack();
            throw new HttpError(409, 'A profile with that name already exists.');
        }
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], $revertedFrom !== null ? 'appconfig.profile_reverted' : 'appconfig.profile_changed',
            'app_profile', $id, ['revision' => $rev, 'reverted_from' => $revertedFrom, 'items' => count($items)], $ip);
        Identity::touch($this->db, $this->tenantId);
        return $rev;
    }

    public function revert(array $actor, string $id, int $revision, string $ip): int
    {
        $this->profile($id);
        $st = $this->db->prepare('SELECT items FROM appcfg_revisions WHERE profile_id = ? AND revision = ?');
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
        $this->db->prepare('DELETE FROM appcfg_profiles WHERE id = ?')->execute([$id]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'appconfig.profile_deleted', 'app_profile', $id, ['name' => $p['name']], $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    // --------------------------------------------------------- assignments

    public function assignments(?string $profileId = null): array
    {
        $sql = "SELECT a.*, p.name AS profile_name, p.app, COALESCE(g.name, s.hostname) AS target_name
                  FROM appcfg_assignments a JOIN appcfg_profiles p ON p.id = a.profile_id
                  LEFT JOIN system_groups g ON a.target_type = 'group' AND g.id = a.target_id
                  LEFT JOIN systems s ON a.target_type = 'system' AND s.id = a.target_id
                 WHERE a.tenant_id = ?" . ($profileId !== null ? ' AND a.profile_id = ?' : '') . ' ORDER BY p.name, a.target_type';
        $st = $this->db->prepare($sql);
        $st->execute($profileId !== null ? [$this->tenantId, $profileId] : [$this->tenantId]);
        return $st->fetchAll();
    }

    private function target(array $in, bool $tenantAllowed = true): array
    {
        $type = (string) ($in['target_type'] ?? '');
        if (!isset(self::RANK[$type]) || (!$tenantAllowed && $type === 'tenant')) {
            throw new HttpError(400, 'Choose what it is for.');
        }
        $target = match ($type) {
            'group' => (string) ($in['group_id'] ?? ''),
            'system' => (string) ($in['system_id'] ?? ''),
            default => null,
        };
        if ($target !== null) {
            $table = $type === 'group' ? 'system_groups' : 'systems';
            $st = $this->db->prepare("SELECT 1 FROM {$table} WHERE id = ? AND tenant_id = ?");
            $st->execute([$target, $this->tenantId]);
            if ($st->fetchColumn() === false) {
                throw new HttpError(400, 'Choose a ' . $type . ' of this tenant.');
            }
        }
        return [$type, $target];
    }

    public function assign(array $actor, string $profileId, array $in, string $ip): void
    {
        $this->profile($profileId);
        [$type, $target] = $this->target($in);
        $mode = ($in['mode'] ?? 'audit') === 'enforce' ? 'enforce' : 'audit';
        $excl = array_values(array_filter((array) ($in['exclusions'] ?? []), fn($g) => is_string($g) && $g !== ''));
        foreach ($excl as $g) {
            $st = $this->db->prepare('SELECT 1 FROM system_groups WHERE id = ? AND tenant_id = ?');
            $st->execute([$g, $this->tenantId]);
            if ($st->fetchColumn() === false) {
                throw new HttpError(400, 'An excluded group is not of this tenant.');
            }
        }
        $st = $this->db->prepare('SELECT 1 FROM appcfg_assignments WHERE profile_id = ? AND target_type = ? AND target_id <=> ?');
        $st->execute([$profileId, $type, $target]);
        if ($st->fetchColumn() !== false) {
            throw new HttpError(409, 'The profile is already assigned there; remove that assignment first to change its mode.');
        }
        $this->db->prepare('INSERT INTO appcfg_assignments (id, tenant_id, profile_id, target_type, target_id, mode, exclusions, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?)')
            ->execute([Util::uuid(), $this->tenantId, $profileId, $type, $target, $mode, json_encode($excl), $actor['id'], Util::sql()]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'appconfig.assigned', 'app_profile', $profileId,
            ['target' => $type . ($target ? ':' . $target : ''), 'mode' => $mode, 'exclusions' => $excl], $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    public function unassign(array $actor, string $assignmentId, string $ip): string
    {
        $st = $this->db->prepare('SELECT * FROM appcfg_assignments WHERE id = ? AND tenant_id = ?');
        $st->execute([$assignmentId, $this->tenantId]);
        $a = $st->fetch();
        if (!$a) {
            throw new HttpError(404, 'No such assignment.');
        }
        $this->db->prepare('DELETE FROM appcfg_assignments WHERE id = ?')->execute([$assignmentId]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'appconfig.unassigned', 'app_profile', $a['profile_id'],
            ['target' => $a['target_type'] . ($a['target_id'] ? ':' . $a['target_id'] : '')], $ip);
        Identity::touch($this->db, $this->tenantId);
        return $a['profile_id'];
    }

    // ----------------------------------------------------------- variables

    /** Checks a variable's value as the agent will. */
    public static function checkVariable(mixed $v): ?string
    {
        if (strlen((string) json_encode($v)) > 65536) {
            return 'larger than 64 KiB';
        }
        $line = fn($s) => is_string($s) && mb_check_encoding($s, 'UTF-8') && !preg_match('/[\r\n\x00]/', $s) && strlen($s) <= 4096;
        if (is_string($v)) {
            return mb_check_encoding($v, 'UTF-8') && !str_contains($v, "\0") ? null : 'not valid text';
        }
        if (is_bool($v) || is_int($v) || is_float($v)) {
            return null;
        }
        if (!is_array($v) || !array_is_list($v)) {
            return 'a variable is text, a number, on or off, or a list';
        }
        if (count($v) > 1000) {
            return 'more than 1000 entries';
        }
        foreach ($v as $e) {
            if (is_string($e)) {
                if (!$line($e)) {
                    return "a list's entries are single lines";
                }
            } elseif (is_array($e) && !array_is_list($e) && $e !== []) {
                if (count($e) > 40) {
                    return 'a record has more than 40 fields';
                }
                foreach ($e as $k => $f) {
                    if (!preg_match(self::NAME_RE, (string) $k) || !(is_int($f) || is_float($f) || is_bool($f) || $line($f))) {
                        return "field \"{$k}\": fields are named in lower case and hold a single line";
                    }
                }
            } elseif (!is_int($e) && !is_float($e) && !is_bool($e)) {
                return 'a list holds lines, numbers or records';
            }
        }
        return null;
    }

    public const VALUE_TYPES = ['text' => 'A line of text', 'block' => 'A block of text', 'number' => 'A number', 'bool' => 'On or off',
        'lines' => 'A list, one entry to a line', 'json' => 'Records, as JSON'];

    /** Reads a variable's value from the form. */
    public static function parseValue(string $type, string $raw): mixed
    {
        $raw = str_replace("\r\n", "\n", $raw);
        $v = match ($type) {
            'text' => trim($raw),
            'block' => $raw === '' || str_ends_with($raw, "\n") ? $raw : $raw . "\n",
            'number' => preg_match('/^-?\d{1,15}(\.\d{1,10})?$/', trim($raw)) ? (str_contains($raw, '.') ? (float) trim($raw) : (int) trim($raw)) : null,
            'bool' => in_array(trim($raw), ['true', 'on', '1'], true) ? true : (in_array(trim($raw), ['false', 'off', '0'], true) ? false : null),
            'lines' => array_values(array_filter(array_map('trim', explode("\n", $raw)), fn($l) => $l !== '')),
            'json' => json_decode($raw, true),
            default => null,
        };
        if ($v === null || $v === '' && $type === 'text') {
            throw new HttpError(400, 'The value is missing or not in the form chosen.');
        }
        if ($type === 'text' && str_contains($v, "\n")) {
            throw new HttpError(400, 'A line of text has no line breaks: choose a block of text for more than one line.');
        }
        if ($type === 'json' && (!is_array($v) || !array_is_list($v))) {
            throw new HttpError(400, 'Records are a JSON list, such as [{"name": "a", "address": "10.0.0.1"}].');
        }
        if (($err = self::checkVariable($v)) !== null) {
            throw new HttpError(400, "The value is not allowed: {$err}.");
        }
        return $v;
    }

    /** How a value is shown in the form, and its type. */
    public static function valueForm(mixed $v): array
    {
        return match (true) {
            is_bool($v) => ['bool', $v ? 'true' : 'false'],
            is_int($v) || is_float($v) => ['number', (string) $v],
            is_string($v) && str_contains($v, "\n") => ['block', $v],
            is_string($v) => ['text', $v],
            is_array($v) && array_filter($v, 'is_array') === [] => ['lines', implode("\n", array_map('strval', $v))],
            default => ['json', json_encode($v, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)],
        };
    }

    public function variables(): array
    {
        $st = $this->db->prepare("SELECT v.*, COALESCE(g.name, s.hostname) AS scope_name FROM appcfg_variables v
                                   LEFT JOIN system_groups g ON v.scope_type = 'group' AND g.id = v.scope_id
                                   LEFT JOIN systems s ON v.scope_type = 'system' AND s.id = v.scope_id
                                  WHERE v.tenant_id = ? ORDER BY v.name, FIELD(v.scope_type, 'tenant', 'group', 'system'), scope_name");
        $st->execute([$this->tenantId]);
        return array_map(function ($v) {
            $v['value'] = $v['value'] !== null ? json_decode((string) $v['value'], true) : null;
            unset($v['sealed']);
            return $v;
        }, $st->fetchAll());
    }

    private function variable(string $id): array
    {
        $st = $this->db->prepare('SELECT * FROM appcfg_variables WHERE id = ? AND tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        $v = $st->fetch();
        if (!$v) {
            throw new HttpError(404, 'No such variable.');
        }
        return $v;
    }

    /** The tenant's secrets key, as the worker last read it from the signing service. */
    public static function secretsKey(string $tenantSlug): ?string
    {
        $keys = json_decode((string) Valkey::instance()->get('signer:secrets_keys'), true);
        $k = is_array($keys) ? ($keys[$tenantSlug] ?? null) : null;
        return is_string($k) && strlen((string) base64_decode($k, true)) === 32 ? $k : null;
    }

    private function tenantSlug(): string
    {
        $st = $this->db->prepare('SELECT slug FROM tenants WHERE id = ?');
        $st->execute([$this->tenantId]);
        return (string) $st->fetchColumn();
    }

    /**
     * Sets a variable or a secret. A secret is sealed here to the signing
     * service's secrets key and the text is dropped: it is never stored, and
     * never shown again.
     */
    public function setVariable(array $actor, array $in, string $ip): void
    {
        $name = trim((string) ($in['name'] ?? ''));
        if (!preg_match(self::NAME_RE, $name)) {
            throw new HttpError(400, 'A name is up to 40 lower-case letters, digits and underscores, starting with a letter.');
        }
        [$type, $scope] = $this->target($in);
        $scope ??= '';
        $kind = ($in['kind'] ?? '') === 'secret' ? 'secret' : 'value';
        $desc = trim((string) ($in['description'] ?? ''));
        if (mb_strlen($desc) > 200 || preg_match('/[\x00-\x1f]/', $desc)) {
            throw new HttpError(400, 'The description is a line of up to 200 characters.');
        }
        $value = null;
        $sealed = null;
        if ($kind === 'secret') {
            $plain = (string) ($in['secret'] ?? '');
            if ($plain === '' || strlen($plain) > 4096 || !mb_check_encoding($plain, 'UTF-8') || str_contains($plain, "\0")) {
                throw new HttpError(400, 'A secret is text of up to 4096 bytes.');
            }
            $key = self::secretsKey($this->tenantSlug());
            if ($key === null) {
                throw new HttpError(409, 'The signing service has no secrets key for this tenant yet. Its operator makes one with lintune-rootkey secrets-init; the console learns it from the worker within a minute.');
            }
            $sealed = base64_encode(sodium_crypto_box_seal($plain, base64_decode($key, true)));
            sodium_memzero($plain);
        } else {
            $value = self::parseValue((string) ($in['type'] ?? 'text'), (string) ($in['value'] ?? ''));
        }
        $st = $this->db->prepare('SELECT * FROM appcfg_variables WHERE tenant_id = ? AND scope_type = ? AND scope_id = ? AND name = ?');
        $st->execute([$this->tenantId, $type, $scope, $name]);
        $old = $st->fetch();
        if ($old && $old['kind'] !== $kind) {
            throw new HttpError(409, "{$name} is already a " . ($old['kind'] === 'secret' ? 'secret' : 'value') . ' here; delete it first to change what it is.');
        }
        $now = Util::sql();
        if ($old) {
            $this->db->prepare('UPDATE appcfg_variables SET value = ?, sealed = ?, version = version + 1, description = ?, updated_by = ?, updated_at = ? WHERE id = ?')
                ->execute([$value !== null ? json_encode($value, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) : null, $sealed ?? $old['sealed'], $desc, $actor['username'], $now, $old['id']]);
        } else {
            $this->db->prepare('INSERT INTO appcfg_variables (id, tenant_id, scope_type, scope_id, name, kind, value, sealed, version, description, updated_by, updated_at) VALUES (?,?,?,?,?,?,?,?,1,?,?,?)')
                ->execute([Util::uuid(), $this->tenantId, $type, $scope, $name, $kind, $value !== null ? json_encode($value, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) : null, $sealed, $desc, $actor['username'], $now]);
        }
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], $kind === 'secret' ? 'appconfig.secret_set' : 'appconfig.variable_set', 'app_variable', $name,
            ['scope' => $type . ($scope !== '' ? ':' . $scope : '')], $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    public function deleteVariable(array $actor, string $id, string $ip): void
    {
        $v = $this->variable($id);
        $this->db->prepare('DELETE FROM appcfg_variables WHERE id = ?')->execute([$id]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'appconfig.variable_deleted', 'app_variable', $v['name'],
            ['scope' => $v['scope_type'] . ($v['scope_id'] !== '' ? ':' . $v['scope_id'] : ''), 'kind' => $v['kind']], $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    // ----------------------------------------------------------- resolving

    /** Everything resolution needs for one tenant. */
    public static function load(PDO $db, string $tenantId): array
    {
        $st = $db->prepare('SELECT p.id, p.name, p.app, r.items FROM appcfg_profiles p JOIN appcfg_revisions r ON r.profile_id = p.id AND r.revision = p.revision WHERE p.tenant_id = ?');
        $st->execute([$tenantId]);
        $profiles = [];
        foreach ($st as $p) {
            $profiles[$p['id']] = ['name' => $p['name'], 'app' => $p['app'], 'items' => json_decode((string) $p['items'], true) ?: []];
        }
        $st = $db->prepare('SELECT * FROM appcfg_assignments WHERE tenant_id = ?');
        $st->execute([$tenantId]);
        $assign = [];
        foreach ($st as $a) {
            $a['exclusion_ids'] = json_decode((string) $a['exclusions'], true) ?: [];
            $assign[] = $a;
        }
        $st = $db->prepare('SELECT id, priority FROM system_groups WHERE tenant_id = ?');
        $st->execute([$tenantId]);
        $priority = array_map('intval', array_column($st->fetchAll(), 'priority', 'id'));
        $st = $db->prepare('SELECT id, scope_type, scope_id, name, kind, value, sealed, version FROM appcfg_variables WHERE tenant_id = ?');
        $st->execute([$tenantId]);
        $vars = [];
        foreach ($st as $v) {
            $v['value'] = $v['value'] !== null ? json_decode((string) $v['value'], true) : null;
            $vars[] = $v;
        }
        return ['profiles' => $profiles, 'assignments' => $assign, 'priority' => $priority, 'variables' => $vars];
    }

    /**
     * The items in force on a system, by application: for each file or key,
     * the winning item and where it comes from, and every other item for the
     * same file or key, with whether it conflicts. A system's own assignment
     * wins over a group's, a group of higher priority over a lower, and a
     * group's over the tenant's; between equals, the profile first by name.
     */
    public static function resolve(array $t, string $systemId, array $groupIds): array
    {
        $in = array_flip($groupIds);
        $cands = [];
        foreach ($t['assignments'] as $a) {
            if (array_intersect_key(array_flip($a['exclusion_ids']), $in) !== []) {
                continue;
            }
            $applies = match ($a['target_type']) {
                'system' => $a['target_id'] === $systemId,
                'group' => isset($in[$a['target_id']]),
                default => true,
            };
            $p = $t['profiles'][$a['profile_id']] ?? null;
            if (!$applies || $p === null || !isset(self::definitions()[$p['app']])) {
                continue;
            }
            foreach ($p['items'] as $it) {
                $slot = $it['target'] . "\0" . ($it['kind'] === 'set' ? json_encode($it['key']) : ($it['name'] ?? ''));
                $cands[$p['app']][$slot][] = ['item' => $it, 'mode' => $a['mode'], 'profile' => $p['name'], 'profile_id' => $a['profile_id'],
                    'scope' => $a['target_type'], 'target_id' => $a['target_id'], 'rank' => self::RANK[$a['target_type']],
                    'priority' => $a['target_type'] === 'group' ? ($t['priority'][$a['target_id']] ?? 0) : 0];
            }
        }
        $out = [];
        foreach ($cands as $app => $slots) {
            ksort($slots);
            foreach ($slots as $slot => $list) {
                usort($list, fn($x, $y) => [$y['rank'], $y['priority']] <=> [$x['rank'], $x['priority']]
                    ?: [$y['mode'] === 'enforce', $x['profile']] <=> [$x['mode'] === 'enforce', $y['profile']]);
                $win = $list[0];
                $others = array_map(fn($o) => $o + ['conflict' => !Configuration::same($o['item'], $win['item'])], array_slice($list, 1));
                $out[$app][$slot] = ['winner' => $win, 'others' => $others];
            }
        }
        ksort($out);
        return $out;
    }

    /**
     * The applications on one system whose whole files and keys could
     * clash: a file of one target managed whole and by keys from different
     * profiles. The later is dropped, as the signing service would refuse
     * both together.
     */
    private static function consistent(string $app, array $slots): array
    {
        $def = self::definitions()[$app];
        $forms = [];
        foreach ($slots as $slot => $r) {
            $it = $r['winner']['item'];
            $t = $def['targets'][$it['target']] ?? null;
            if ($t === null) {
                unset($slots[$slot]);
                continue;
            }
            $form = $it['kind'] === 'set' ? 'keys' : 'whole';
            if (isset($t['path']) && isset($forms[$it['target']]) && $forms[$it['target']] !== $form) {
                unset($slots[$slot]);
                continue;
            }
            $forms[$it['target']] = $form;
        }
        return $slots;
    }

    /** The variables in force on a system: for each name, the winner and where it comes from. */
    public static function resolveVariables(array $t, string $systemId, array $groupIds): array
    {
        $in = array_flip($groupIds);
        $out = [];
        foreach ($t['variables'] as $v) {
            $applies = match ($v['scope_type']) {
                'system' => $v['scope_id'] === $systemId,
                'group' => isset($in[$v['scope_id']]),
                default => true,
            };
            if (!$applies) {
                continue;
            }
            $rank = [self::RANK[$v['scope_type']], $v['scope_type'] === 'group' ? ($t['priority'][$v['scope_id']] ?? 0) : 0];
            $key = $v['kind'] . '.' . $v['name'];
            if (!isset($out[$key]) || $rank > $out[$key]['rank']) {
                $out[$key] = $v + ['rank' => $rank];
            }
        }
        ksort($out);
        return $out;
    }

    /** The facts a template may use, from what the server knows of the system. */
    public static function facts(array $system, string $tenantSlug, array $facts): array
    {
        $out = ['hostname' => (string) ($system['hostname'] ?? ''), 'system_id' => (string) $system['id'], 'tenant' => $tenantSlug,
            'class' => (string) ($system['class'] ?? ''), 'os_release' => (string) ($system['os_version'] ?? '')];
        if (str_contains($out['hostname'], '.')) {
            $out['fqdn'] = $out['hostname'];
        }
        foreach ((array) ($facts['interfaces'] ?? []) as $if) {
            if (!is_array($if) || empty($if['up'])) {
                continue;
            }
            foreach ((array) ($if['addresses'] ?? []) as $a) {
                $ip = explode('/', (string) $a)[0];
                if (!isset($out['address']) && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && !str_starts_with($ip, '169.254.')) {
                    $out['address'] = $ip;
                }
                if (!isset($out['address6']) && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) && !str_starts_with(strtolower($ip), 'fe80')) {
                    $out['address6'] = $ip;
                }
            }
        }
        return array_filter($out, fn($v) => $v !== '' && strlen($v) <= 255 && !preg_match('/[\x00\r\n]/', $v));
    }

    /**
     * The app_config resources for one system's manifest. $seal seals the
     * system's secrets again to its key, through the signing service, and is
     * given [variable => [id, version, sealed]]; it returns name => sealed.
     */
    public static function build(array $t, array $system, array $groupIds, array $facts, ?callable $seal): array
    {
        $resolved = self::resolve($t, $system['id'], $groupIds);
        if ($resolved === []) {
            return [];
        }
        $vars = self::resolveVariables($t, $system['id'], $groupIds);
        $out = [];
        foreach ($resolved as $app => $slots) {
            $slots = self::consistent($app, $slots);
            $items = [];
            $refs = [];
            foreach ($slots as $r) {
                $it = $r['winner']['item'] + ['mode' => $r['winner']['mode'], 'profile' => mb_substr($r['winner']['profile'], 0, 80)];
                $items[] = $it;
                foreach (self::itemRefs($it) as $ref) {
                    $refs[$ref] = true;
                }
            }
            if ($items === []) {
                continue;
            }
            $spec = ['items' => array_slice($items, 0, self::MAX_ITEMS)];
            $used = [];
            $secrets = [];
            foreach (array_keys($refs) as $ref) {
                [$ns, $name] = explode('.', $ref, 2);
                if ($ns === 'var' && isset($vars['value.' . $name])) {
                    $used[$name] = $vars['value.' . $name]['value'];
                } elseif ($ns === 'secret' && isset($vars['secret.' . $name])) {
                    $secrets[$name] = $vars['secret.' . $name];
                }
            }
            if ($used !== []) {
                ksort($used);
                $spec['vars'] = $used;
            }
            if (array_filter(array_keys($refs), fn($r) => str_starts_with($r, 'fact.')) !== []) {
                $spec['facts'] = $facts;
            }
            $key = (string) ($system['secrets_key'] ?? '');
            if ($secrets !== [] && $seal !== null && strlen((string) base64_decode($key, true)) === 32) {
                $sealed = $seal($secrets);
                if ($sealed !== []) {
                    ksort($sealed);
                    $spec['secrets'] = $sealed;
                    $spec['secrets_key'] = $key;
                }
            }
            $out[] = ['kind' => 'app_config', 'id' => $app, 'spec' => $spec];
        }
        return $out;
    }

    /**
     * Seals a system's secrets again to its key, once for each version of a
     * secret and each key of the system, through the signing service.
     */
    public static function sealer(PDO $db, \LinTune\Core\Signer $signer, string $tenantSlug, array $system): callable
    {
        return function (array $secrets) use ($db, $signer, $tenantSlug, $system): array {
            $key = (string) $system['secrets_key'];
            $out = [];
            $need = [];
            $st = $db->prepare('SELECT sealed FROM appcfg_secret_copies WHERE variable_id = ? AND system_id = ? AND version = ? AND system_key = ?');
            foreach ($secrets as $name => $v) {
                $st->execute([$v['id'], $system['id'], $v['version'], $key]);
                $copy = $st->fetchColumn();
                if ($copy !== false) {
                    $out[$name] = (string) $copy;
                } elseif (is_string($v['sealed']) && $v['sealed'] !== '') {
                    $need[$name] = $v;
                }
            }
            if ($need !== []) {
                try {
                    $res = $signer->sealSecrets($tenantSlug, $system['id'], $key, array_map(fn($v) => $v['sealed'], $need));
                } catch (\RuntimeException $e) {
                    // Sent without them: the agent reports them missing.
                    error_log('lintune: secrets for ' . $system['id'] . ' could not be sealed: ' . $e->getMessage());
                    return $out;
                }
                $up = $db->prepare('INSERT INTO appcfg_secret_copies (variable_id, system_id, version, system_key, sealed, created_at) VALUES (?,?,?,?,?,?)
                                    ON DUPLICATE KEY UPDATE version = VALUES(version), system_key = VALUES(system_key), sealed = VALUES(sealed), created_at = VALUES(created_at)');
                foreach ($need as $name => $v) {
                    if (isset($res[$name]) && is_string($res[$name])) {
                        $up->execute([$v['id'], $system['id'], $v['version'], $key, $res[$name], Util::sql()]);
                        $out[$name] = $res[$name];
                    }
                }
            }
            return $out;
        };
    }

    // -------------------------------------------------------------- views

    /** Every application configured on a system, with what its agent last reported. */
    public function forSystem(array $system): array
    {
        $t = self::load($this->db, $this->tenantId);
        $groups = Identity::systemGroupsOf($this->db, $this->tenantId, $system['id'], $system['class']);
        $resolved = self::resolve($t, $system['id'], $groups);
        $vars = self::resolveVariables($t, $system['id'], $groups);
        $st = $this->db->prepare('SELECT * FROM system_appcfg WHERE system_id = ? ORDER BY app');
        $st->execute([$system['id']]);
        $reported = [];
        foreach ($st as $r) {
            $r['items'] = json_decode((string) $r['items'], true) ?: [];
            $reported[$r['app']] = $r;
        }
        $missing = [];
        foreach ($resolved as $app => $slots) {
            foreach ($slots as $r) {
                foreach (self::itemRefs($r['winner']['item']) as $ref) {
                    [$ns, $name] = explode('.', $ref, 2);
                    if (($ns === 'var' && !isset($vars['value.' . $name])) || ($ns === 'secret' && !isset($vars['secret.' . $name]))) {
                        $missing[$ref][] = $app;
                    }
                }
            }
        }
        $st = $this->db->prepare('SELECT * FROM appcfg_events WHERE system_id = ? ORDER BY at DESC LIMIT 20');
        $st->execute([$system['id']]);
        $events = array_map(function ($e) {
            $e['items'] = json_decode((string) $e['items'], true) ?: [];
            return $e;
        }, $st->fetchAll());
        return ['resolved' => $resolved, 'reported' => $reported, 'variables' => $vars, 'missing' => $missing, 'events' => $events];
    }

    /** Each system's applications, for the overview. */
    public function estate(): array
    {
        $st = $this->db->prepare("SELECT s.id, s.hostname, s.class, s.agent_version, s.apps_reported_at,
                                         SUM(c.state = 'compliant') AS compliant, SUM(c.state = 'changed') AS changed, SUM(c.state = 'different') AS different,
                                         SUM(c.state = 'failed') AS failed, SUM(c.state = 'not_installed') AS not_installed
                                    FROM systems s LEFT JOIN system_appcfg c ON c.system_id = s.id
                                   WHERE s.tenant_id = ? AND s.status = 'active' GROUP BY s.id, s.hostname, s.class, s.agent_version, s.apps_reported_at ORDER BY s.hostname");
        $st->execute([$this->tenantId]);
        return $st->fetchAll();
    }

    // -------------------------------------------------------------- agents

    /** The report an agent sends, with the public half of its secrets key. */
    public static function report(PDO $db, array $system, array $in): void
    {
        $defs = self::definitions();
        $now = Util::sql();
        $key = (string) ($in['secrets_key'] ?? '');
        $db->beginTransaction();
        if (strlen((string) base64_decode($key, true)) === 32 && $key !== ($system['secrets_key'] ?? null)) {
            // A new key, or the first: seal the system's secrets to it.
            $db->prepare('UPDATE systems SET secrets_key = ?, desired_generation = desired_generation + 1 WHERE id = ?')->execute([$key, $system['id']]);
        }
        $seen = [];
        $up = $db->prepare('INSERT INTO system_appcfg (system_id, app, installed, state, detail, items, updated_at) VALUES (?,?,?,?,?,?,?)
                            ON DUPLICATE KEY UPDATE installed = VALUES(installed), state = VALUES(state), detail = VALUES(detail), items = VALUES(items), updated_at = VALUES(updated_at)');
        foreach (array_slice((array) ($in['apps'] ?? []), 0, 100) as $a) {
            $app = (string) ($a['id'] ?? '');
            if (!isset($defs[$app]) || !in_array($a['state'] ?? '', self::STATES, true)) {
                continue;
            }
            $items = [];
            foreach (array_slice((array) ($a['items'] ?? []), 0, 400) as $it) {
                if (!is_array($it) || !in_array($it['state'] ?? '', self::ITEM_STATES, true)) {
                    continue;
                }
                $items[] = ['target' => mb_substr((string) ($it['target'] ?? ''), 0, 41), 'item' => mb_substr((string) ($it['item'] ?? ''), 0, 400),
                    'kind' => in_array($it['kind'] ?? '', ['set', 'file', 'template'], true) ? $it['kind'] : 'set',
                    'mode' => ($it['mode'] ?? '') === 'enforce' ? 'enforce' : 'audit', 'profile' => mb_substr((string) ($it['profile'] ?? ''), 0, 80),
                    'files' => array_map(fn($f) => mb_substr((string) $f, 0, 300), array_slice((array) ($it['files'] ?? []), 0, 20)),
                    'state' => $it['state'], 'detail' => mb_substr((string) ($it['detail'] ?? ''), 0, 500)];
            }
            $seen[] = $app;
            $up->execute([$system['id'], $app, !empty($a['installed']) ? 1 : 0, $a['state'], mb_substr((string) ($a['detail'] ?? ''), 0, 500),
                          json_encode($items, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), $now]);
        }
        if ($seen === []) {
            $db->prepare('DELETE FROM system_appcfg WHERE system_id = ?')->execute([$system['id']]);
        } else {
            $db->prepare('DELETE FROM system_appcfg WHERE system_id = ? AND app NOT IN (' . implode(',', array_fill(0, count($seen), '?')) . ')')
                ->execute([$system['id'], ...$seen]);
        }
        $ev = $db->prepare('INSERT IGNORE INTO appcfg_events (system_id, seq, at, kind, items, detail, received_at) VALUES (?,?,?,?,?,?,?)');
        foreach (array_slice((array) ($in['events'] ?? []), -100) as $e) {
            $seq = $e['seq'] ?? null;
            $at = is_string($e['at'] ?? null) ? strtotime($e['at']) : false;
            if (!is_int($seq) || $at === false || !in_array($e['kind'] ?? '', ['drift', 'corrected', 'failed'], true)) {
                continue;
            }
            $items = array_values(array_map(fn($x) => mb_substr((string) $x, 0, 300), array_filter((array) ($e['settings'] ?? []), 'is_string')));
            $ev->execute([$system['id'], $seq, gmdate('Y-m-d H:i:s', min($at, time() + 300)), $e['kind'], json_encode(array_slice($items, 0, 100)),
                          mb_substr((string) ($e['detail'] ?? ''), 0, 500), $now]);
        }
        $db->prepare('UPDATE systems SET apps_reported_at = ? WHERE id = ?')->execute([$now, $system['id']]);
        $db->commit();
    }

    /** Raises and clears this tenant's application configuration alerts. */
    public static function watch(PDO $db, string $tenantId): void
    {
        $events = new Events($db);
        $q = function (string $sql, array $args) use ($db) {
            $st = $db->prepare($sql);
            $st->execute($args);
            return $st->fetchAll();
        };
        $open = [];
        foreach ($q("SELECT s.id, s.hostname, GROUP_CONCAT(c.app ORDER BY c.app SEPARATOR ', ') AS apps, MAX(c.detail) AS detail
                       FROM system_appcfg c JOIN systems s ON s.id = c.system_id AND s.tenant_id = ? AND s.status = 'active'
                      WHERE c.state = 'failed' GROUP BY s.id, s.hostname", [$tenantId]) as $r) {
            $events->raise($tenantId, 'appconfig.failed', 'warning', 'system', $r['id'], "{$r['hostname']}: the configuration of {$r['apps']} could not be applied ({$r['detail']}).");
            $open[] = $r['id'];
        }
        $events->clearExcept($tenantId, 'appconfig.failed', $open);
        $open = [];
        foreach ($q("SELECT s.id, s.hostname, MAX(e.detail) AS detail FROM appcfg_events e JOIN systems s ON s.id = e.system_id AND s.tenant_id = ? AND s.status = 'active'
                      WHERE e.kind IN ('drift', 'corrected') AND e.at > ? GROUP BY s.id, s.hostname", [$tenantId, gmdate('Y-m-d H:i:s', time() - 86400)]) as $r) {
            $events->raise($tenantId, 'appconfig.drift', 'warning', 'system', $r['id'], "{$r['hostname']}: application configuration changed by hand in the last day ({$r['detail']}).");
            $open[] = $r['id'];
        }
        $events->clearExcept($tenantId, 'appconfig.drift', $open);
    }
}
