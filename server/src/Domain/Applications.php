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
 * Applications: the repositories LinTune configures, the catalogue, and the
 * assignments that give each application to a system, a group or the whole
 * tenant with an intent (required, available or prohibited). The same model
 * will carry operating system and application configuration in later phases.
 *
 * Resolution follows the specification. An assignment excluded by one of the
 * system's groups does not apply. Of those that do, one to the system itself
 * outranks one to a group, which outranks one to the tenant; between groups
 * the higher priority wins; and where two assignments are otherwise level,
 * the more restrictive intent wins, so that a conflict never installs
 * something unasked.
 */
final class Applications
{
    public const INTENTS = ['required' => 'Required', 'available' => 'Available', 'prohibited' => 'Prohibited'];
    public const KINDS = ['deb' => 'Debian package', 'snap' => 'Snap'];
    private const STRICTNESS = ['prohibited' => 3, 'required' => 2, 'available' => 1];
    private const RANK = ['system' => 3, 'group' => 2, 'tenant' => 1];
    /** The first agent release that understands software resources. */
    public const AGENT_MIN = '0.6.0';

    /** The one LinTune package the catalogue may hold: the desktop companion. */
    public const COMPANION = 'lintune-companion';
    public const DEB_NAME = '/^[a-z0-9][a-z0-9+.-]{1,99}$/';
    public const DEB_VERSION = '/^[0-9A-Za-z.+~:-]{1,100}\*?$/';
    public const SNAP_NAME = '/^[a-z0-9](-?[a-z0-9])*$/';
    public const SNAP_CHANNEL = '#^([a-z0-9][a-z0-9.+_-]{0,40}/)?(stable|candidate|beta|edge)(/[a-z0-9][a-z0-9.+_-]{0,40})?$#';
    private const REPO_NAME = '/^[a-z0-9][a-z0-9-]{0,40}$/';
    private const SUITE = '#^([A-Za-z0-9][A-Za-z0-9._/-]{0,60}|\./?)$#';
    private const COMPONENT = '/^[A-Za-z0-9][A-Za-z0-9._-]{0,40}$/';

    public function __construct(private PDO $db, private string $tenantId)
    {
    }

    private function audit(array $actor, string $action, string $type, string $id, array $detail, string $ip): void
    {
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], $action, $type, $id, $detail, $ip);
    }

    // --- repositories ---

    public function repositories(): array
    {
        $st = $this->db->prepare('SELECT r.*, (SELECT COUNT(*) FROM applications a WHERE a.repository_id = r.id) AS apps
                                  FROM repositories r WHERE r.tenant_id = ? ORDER BY r.name');
        $st->execute([$this->tenantId]);
        return $st->fetchAll();
    }

    public function repository(string $id): array
    {
        $st = $this->db->prepare('SELECT * FROM repositories WHERE id = ? AND tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        return $st->fetch() ?: throw new HttpError(404, 'No such repository.');
    }

    /** The binary keyring from an ASCII-armoured or binary OpenPGP public key. */
    public static function dearmor(string $text): string
    {
        if (!str_contains($text, '-----BEGIN PGP PUBLIC KEY BLOCK-----')) {
            return $text;
        }
        if (str_contains($text, 'PRIVATE KEY')) {
            throw new HttpError(400, 'That is a private key. Paste the repository’s public signing key.');
        }
        if (!preg_match('/-----BEGIN PGP PUBLIC KEY BLOCK-----\r?\n(.*?)\r?\n-----END PGP PUBLIC KEY BLOCK-----/s', $text, $m)) {
            throw new HttpError(400, 'The armoured key is incomplete.');
        }
        $lines = preg_split('/\r?\n/', $m[1]);
        // Armour headers end at the first blank line, if there are any.
        $blank = array_search('', array_map('trim', $lines), true);
        if ($blank !== false) {
            $lines = array_slice($lines, $blank + 1);
        }
        $body = '';
        foreach ($lines as $l) {
            $l = trim($l);
            if ($l === '' || str_starts_with($l, '=')) {
                continue; // the checksum line
            }
            $body .= $l;
        }
        $bin = base64_decode($body, true);
        if ($bin === false || $bin === '') {
            throw new HttpError(400, 'The armoured key could not be decoded.');
        }
        return $bin;
    }

    /**
     * The version 4 fingerprints of a binary keyring's primary keys, by the
     * same rules as the agent and the signing service: only key, user ID and
     * signature packets are accepted.
     *
     * @return string[]
     */
    public static function fingerprints(string $bin): array
    {
        if ($bin === '' || strlen($bin) > 65536) {
            throw new HttpError(400, 'The signing key must be an OpenPGP public key of at most 64 KiB.');
        }
        $fps = [];
        $i = 0;
        $n = strlen($bin);
        $bad = fn() => new HttpError(400, 'The signing key is not a well-formed OpenPGP public key.');
        while ($i < $n) {
            $h = ord($bin[$i]);
            if (($h & 0x80) === 0 || $i + 1 >= $n) {
                throw $bad();
            }
            if ($h & 0x40) {
                $tag = $h & 0x3f;
                $l = ord($bin[$i + 1]);
                if ($l < 192) {
                    [$len, $hdr] = [$l, 2];
                } elseif ($l < 224) {
                    if ($i + 2 >= $n) {
                        throw $bad();
                    }
                    [$len, $hdr] = [(($l - 192) << 8) + ord($bin[$i + 2]) + 192, 3];
                } elseif ($l === 255) {
                    if ($i + 5 >= $n) {
                        throw $bad();
                    }
                    [$len, $hdr] = [unpack('N', substr($bin, $i + 2, 4))[1], 6];
                } else {
                    throw $bad();
                }
            } else {
                $tag = ($h >> 2) & 0x0f;
                switch ($h & 3) {
                    case 0:
                        [$len, $hdr] = [ord($bin[$i + 1]), 2];
                        break;
                    case 1:
                        if ($i + 2 >= $n) {
                            throw $bad();
                        }
                        [$len, $hdr] = [unpack('n', substr($bin, $i + 1, 2))[1], 3];
                        break;
                    case 2:
                        if ($i + 4 >= $n) {
                            throw $bad();
                        }
                        [$len, $hdr] = [unpack('N', substr($bin, $i + 1, 4))[1], 5];
                        break;
                    default:
                        throw $bad();
                }
            }
            if ($i + $hdr + $len > $n) {
                throw $bad();
            }
            $body = substr($bin, $i + $hdr, $len);
            $i += $hdr + $len;
            if ($tag === 6) {
                if ($body === '' || ord($body[0]) !== 4) {
                    throw new HttpError(400, 'Only version 4 OpenPGP keys are accepted.');
                }
                $fps[] = strtoupper(sha1("\x99" . pack('n', strlen($body)) . $body));
            } elseif (in_array($tag, [14, 13, 17, 2, 12], true)) {
                if ($fps === []) {
                    throw $bad();
                }
            } else {
                throw new HttpError(400, 'The keyring holds something other than public keys (OpenPGP packet type ' . $tag . ').');
            }
        }
        if ($fps === [] || count($fps) > 10) {
            throw new HttpError(400, 'The keyring must hold between 1 and 10 public keys.');
        }
        return $fps;
    }

    /** What the worker last saw of the signing service's allow-lists. */
    public static function allowLists(string $tenantSlug): ?array
    {
        $j = json_decode((string) Valkey::instance()->get('signer:allow'), true);
        if (!is_array($j)) {
            return null;
        }
        return ['repository_keys' => (array) ($j['repository_keys'][$tenantSlug] ?? []), 'classic_snaps' => (array) ($j['classic_snaps'][$tenantSlug] ?? [])];
    }

    private static function words(string $s, string $re, string $what, int $max, bool $required = true): array
    {
        $list = array_values(array_filter(preg_split('/[\s,]+/', trim($s)) ?: [], fn($x) => $x !== ''));
        if (($required && $list === []) || count($list) > $max) {
            throw new HttpError(400, "Give 1 to {$max} {$what}, separated by spaces.");
        }
        foreach ($list as $w) {
            if (!preg_match($re, $w) || str_contains($w, '..')) {
                throw new HttpError(400, "“{$w}” is not a valid " . rtrim($what, 's') . '.');
            }
        }
        return $list;
    }

    public function addRepository(array $actor, array $in, string $ip): string
    {
        $name = strtolower(trim((string) ($in['name'] ?? '')));
        if (!preg_match(self::REPO_NAME, $name)) {
            throw new HttpError(400, 'A repository’s name is lower-case letters, digits and hyphens, up to 41 characters.');
        }
        $uri = trim((string) ($in['uri'] ?? ''));
        $u = parse_url($uri);
        if (!is_array($u) || ($u['scheme'] ?? '') !== 'https' || empty($u['host']) || isset($u['user']) || isset($u['query']) || isset($u['fragment'])
            || preg_match('/[\s"\'\\\\]/', $uri) || strlen($uri) > 300) {
            throw new HttpError(400, 'The address must be a plain https URL.');
        }
        $host = strtolower($u['host']);
        if ($host === 'ubuntu.com' || str_ends_with($host, '.ubuntu.com')) {
            throw new HttpError(400, 'The Ubuntu archive is each system’s own and is not configured by LinTune.');
        }
        $suites = self::words((string) ($in['suites'] ?? ''), self::SUITE, 'suites', 10);
        $flat = count($suites) === 1 && str_ends_with($suites[0], '/');
        $components = self::words((string) ($in['components'] ?? ''), self::COMPONENT, 'components', 10, !$flat);
        if ($flat && $components !== []) {
            throw new HttpError(400, 'A flat repository (suite ending in “/”) has no components.');
        }
        $arches = self::words((string) ($in['architectures'] ?? ''), '/^[a-z0-9]{2,16}$/', 'architectures', 8, false);
        $priority = (int) ($in['priority'] ?? 500);
        if ($priority < 1 || $priority > 990) {
            throw new HttpError(400, 'A repository’s priority is 1 to 990; the distribution’s own is 500.');
        }
        $keyring = self::dearmor((string) ($in['key'] ?? ''));
        $fps = self::fingerprints($keyring);
        $id = Util::uuid();
        try {
            $this->db->prepare('INSERT INTO repositories (id, tenant_id, name, description, uri, suites, components, architectures, keyring, fingerprints, priority, created_by, created_at)
                                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)')
                ->execute([$id, $this->tenantId, $name, mb_substr(trim((string) ($in['description'] ?? '')), 0, 300), $uri, implode(' ', $suites),
                           implode(' ', $components), implode(' ', $arches), $keyring, implode(' ', $fps), $priority, $actor['id'], Util::sql()]);
        } catch (\PDOException) {
            throw new HttpError(409, 'There is already a repository with that name.');
        }
        $this->audit($actor, 'repository.created', 'repository', $id, ['name' => $name, 'uri' => $uri, 'fingerprints' => $fps], $ip);
        return $id;
    }

    public function deleteRepository(array $actor, string $id, string $ip): void
    {
        $r = $this->repository($id);
        $st = $this->db->prepare('SELECT COUNT(*) FROM applications WHERE repository_id = ?');
        $st->execute([$id]);
        if ((int) $st->fetchColumn() > 0) {
            throw new HttpError(409, 'Applications in the catalogue come from this repository. Remove them or move them to another first.');
        }
        $this->db->prepare('DELETE FROM repositories WHERE id = ?')->execute([$id]);
        $this->audit($actor, 'repository.deleted', 'repository', $id, ['name' => $r['name']], $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    // --- the catalogue ---

    public function apps(): array
    {
        $st = $this->db->prepare('SELECT a.*, r.name AS repository_name, (SELECT COUNT(*) FROM app_assignments x WHERE x.application_id = a.id) AS assignments
                                  FROM applications a LEFT JOIN repositories r ON r.id = a.repository_id WHERE a.tenant_id = ? ORDER BY a.name');
        $st->execute([$this->tenantId]);
        return $st->fetchAll();
    }

    public function app(string $id): array
    {
        if (!Util::isUuid($id)) {
            throw new HttpError(404, 'No such application.');
        }
        $st = $this->db->prepare('SELECT a.*, r.name AS repository_name FROM applications a LEFT JOIN repositories r ON r.id = a.repository_id WHERE a.id = ? AND a.tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        return $st->fetch() ?: throw new HttpError(404, 'No such application.');
    }

    /** Checks and normalises an application's fields. */
    private function appFields(array $in, ?array $existing = null): array
    {
        $kind = $existing['kind'] ?? (string) ($in['kind'] ?? '');
        if (!isset(self::KINDS[$kind])) {
            throw new HttpError(400, 'Choose whether it is a Debian package or a snap.');
        }
        $name = trim((string) ($in['name'] ?? ''));
        if ($name === '' || mb_strlen($name) > 100) {
            throw new HttpError(400, 'Give the application a name of up to 100 characters.');
        }
        $package = $existing['package'] ?? strtolower(trim((string) ($in['package'] ?? '')));
        $f = ['name' => $name, 'publisher' => mb_substr(trim((string) ($in['publisher'] ?? '')), 0, 100),
              'description' => mb_substr(trim((string) ($in['description'] ?? '')), 0, 500), 'kind' => $kind, 'package' => $package,
              'repository_id' => null, 'version' => '', 'hold' => 0, 'channel' => '', 'classic' => 0];
        if ($kind === 'deb') {
            if (!preg_match(self::DEB_NAME, $package) || (str_starts_with($package, 'lintune-') && $package !== self::COMPANION)) {
                throw new HttpError(400, 'That is not a Debian package name LinTune can manage.');
            }
            if ($package === self::COMPANION) {
                // From LinTune's own repository, and updated with the agent.
                if (($in['repository_id'] ?? '') !== '' || trim((string) ($in['version'] ?? '')) !== '' || !empty($in['hold'])) {
                    throw new HttpError(400, 'The desktop companion comes from LinTune\'s own repository and is updated with the agent: give it no repository, version or hold.');
                }
                return $f;
            }
            $repo = (string) ($in['repository_id'] ?? '');
            if ($repo !== '') {
                $f['repository_id'] = $this->repository($repo)['id'];
            }
            $f['version'] = trim((string) ($in['version'] ?? ''));
            if ($f['version'] !== '' && !preg_match(self::DEB_VERSION, $f['version'])) {
                throw new HttpError(400, 'A version is exact, such as 2.10-3build1, or a prefix ending in *, such as 2.10*.');
            }
            $f['hold'] = !empty($in['hold']) ? 1 : 0;
        } else {
            if (strlen($package) > 40 || !preg_match(self::SNAP_NAME, $package)) {
                throw new HttpError(400, 'That is not a snap name.');
            }
            $f['channel'] = trim((string) ($in['channel'] ?? ''));
            if ($f['channel'] !== '' && !preg_match(self::SNAP_CHANNEL, $f['channel'])) {
                throw new HttpError(400, 'A channel is a risk level, such as stable, optionally with a track, such as latest/stable.');
            }
            $f['classic'] = !empty($in['classic']) ? 1 : 0;
        }
        return $f;
    }

    public function addApp(array $actor, array $in, string $ip): string
    {
        $f = $this->appFields($in);
        $id = Util::uuid();
        try {
            $this->db->prepare('INSERT INTO applications (id, tenant_id, name, publisher, description, kind, package, repository_id, version, hold, channel, classic, created_by, created_at)
                                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
                ->execute([$id, $this->tenantId, $f['name'], $f['publisher'], $f['description'], $f['kind'], $f['package'], $f['repository_id'],
                           $f['version'], $f['hold'], $f['channel'], $f['classic'], $actor['id'], Util::sql()]);
        } catch (\PDOException) {
            throw new HttpError(409, 'That package is already in the catalogue.');
        }
        $this->audit($actor, 'application.created', 'application', $id, ['name' => $f['name'], 'kind' => $f['kind'], 'package' => $f['package']], $ip);
        return $id;
    }

    public function updateApp(array $actor, string $id, array $in, string $ip): void
    {
        $a = $this->app($id);
        $f = $this->appFields($in, $a);
        $this->db->prepare('UPDATE applications SET name = ?, publisher = ?, description = ?, repository_id = ?, version = ?, hold = ?, channel = ?, classic = ? WHERE id = ?')
            ->execute([$f['name'], $f['publisher'], $f['description'], $f['repository_id'], $f['version'], $f['hold'], $f['channel'], $f['classic'], $id]);
        if ((string) $f['version'] !== (string) $a['version'] || (string) $f['channel'] !== (string) $a['channel']) {
            // A new version goes through its staged rollout again, pilots first.
            $this->db->prepare("UPDATE app_assignments SET rollout_state = 'pilot', rollout_since = ?, rollout_detail = NULL WHERE application_id = ? AND rollout = 'staged'")
                ->execute([Util::sql(), $id]);
        }
        $this->audit($actor, 'application.changed', 'application', $id, array_diff_assoc(array_map('strval', $f), array_map('strval', array_intersect_key($a, $f))), $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    public function deleteApp(array $actor, string $id, string $ip): void
    {
        $a = $this->app($id);
        if ($this->assignmentCount($id) > 0) {
            throw new HttpError(409, 'Remove the application’s assignments first. A prohibited application stays removed only while it is assigned as prohibited.');
        }
        $this->db->beginTransaction();
        $this->db->prepare('DELETE FROM app_self_installs WHERE application_id = ?')->execute([$id]);
        $this->db->prepare('DELETE FROM applications WHERE id = ?')->execute([$id]);
        $this->audit($actor, 'application.deleted', 'application', $id, ['name' => $a['name']], $ip);
        $this->db->commit();
        Identity::touch($this->db, $this->tenantId);
    }

    private function assignmentCount(string $appId): int
    {
        $st = $this->db->prepare('SELECT COUNT(*) FROM app_assignments WHERE application_id = ?');
        $st->execute([$appId]);
        return (int) $st->fetchColumn();
    }

    // --- assignments ---

    public function assignments(?string $appId = null): array
    {
        $sql = "SELECT x.*, a.name AS app_name, a.kind, a.package,
                       CASE x.target_type WHEN 'system' THEN (SELECT COALESCE(NULLIF(s.hostname, ''), s.id) FROM systems s WHERE s.id = x.target_id)
                                          WHEN 'group' THEN (SELECT g.name FROM system_groups g WHERE g.id = x.target_id) ELSE 'Every system' END AS target_name,
                       (SELECT g.priority FROM system_groups g WHERE g.id = x.target_id) AS group_priority
                FROM app_assignments x JOIN applications a ON a.id = x.application_id WHERE x.tenant_id = ?";
        $args = [$this->tenantId];
        if ($appId !== null) {
            $sql .= ' AND x.application_id = ?';
            $args[] = $appId;
        }
        $st = $this->db->prepare($sql . " ORDER BY FIELD(x.target_type, 'tenant', 'group', 'system'), target_name");
        $st->execute($args);
        $groups = $this->groupNames();
        return array_map(function ($x) use ($groups) {
            $x['exclusion_ids'] = json_decode((string) ($x['exclusions'] ?? '[]'), true) ?: [];
            $x['exclusion_names'] = array_map(fn($g) => $groups[$g] ?? $g, $x['exclusion_ids']);
            return $x;
        }, $st->fetchAll());
    }

    private function groupNames(): array
    {
        $st = $this->db->prepare('SELECT id, name FROM system_groups WHERE tenant_id = ?');
        $st->execute([$this->tenantId]);
        return $st->fetchAll(PDO::FETCH_KEY_PAIR);
    }

    public function assign(array $actor, string $appId, array $in, string $ip): string
    {
        $a = $this->app($appId);
        $type = (string) ($in['target_type'] ?? '');
        $intent = (string) ($in['intent'] ?? '');
        $mode = ($in['mode'] ?? 'enforce') === 'audit' ? 'audit' : 'enforce';
        if (!isset(self::RANK[$type]) || !isset(self::INTENTS[$intent])) {
            throw new HttpError(400, 'Choose a target and an intent.');
        }
        $target = null;
        if ($type === 'system') {
            $target = (new Estate($this->db, $this->tenantId))->system((string) ($in['system_id'] ?? ''))['id'];
        } elseif ($type === 'group') {
            $target = (string) ($in['group_id'] ?? '');
            if (!isset($this->groupNames()[$target])) {
                throw new HttpError(400, 'Choose a system group.');
            }
        }
        $groups = $this->groupNames();
        $excl = array_values(array_unique(array_filter((array) ($in['exclusions'] ?? []), fn($g) => is_string($g) && isset($groups[$g]) && $g !== $target)));
        if ($type === 'system' && $excl !== []) {
            throw new HttpError(400, 'An assignment to one system has nothing to exclude.');
        }
        $dup = $this->db->prepare('SELECT COUNT(*) FROM app_assignments WHERE application_id = ? AND target_type = ? AND target_id <=> ?');
        $dup->execute([$appId, $type, $target]);
        if ((int) $dup->fetchColumn() > 0) {
            throw new HttpError(409, 'This application is already assigned to that target. Remove that assignment to change it.');
        }
        $staged = ($in['rollout'] ?? 'immediate') === 'staged' && $intent === 'required';
        $id = Util::uuid();
        $this->db->prepare('INSERT INTO app_assignments (id, tenant_id, application_id, target_type, target_id, intent, mode, exclusions, created_by, created_at,
                            rollout, rollout_state, rollout_since) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)')
            ->execute([$id, $this->tenantId, $appId, $type, $target, $intent, $mode, json_encode($excl), $actor['id'], Util::sql(),
                       $staged ? 'staged' : 'immediate', $staged ? 'pilot' : null, $staged ? Util::sql() : null]);
        $this->audit($actor, 'application.assigned', 'application', $appId,
            ['target' => $type . ($target ? ':' . $target : ''), 'intent' => $intent, 'mode' => $mode, 'exclusions' => $excl, 'rollout' => $staged ? 'staged' : 'immediate'], $ip);
        Identity::touch($this->db, $this->tenantId);
        return $id;
    }

    public function unassign(array $actor, string $assignmentId, string $ip): string
    {
        $st = $this->db->prepare('SELECT * FROM app_assignments WHERE id = ? AND tenant_id = ?');
        $st->execute([$assignmentId, $this->tenantId]);
        $x = $st->fetch() ?: throw new HttpError(404, 'No such assignment.');
        $this->db->prepare('DELETE FROM app_assignments WHERE id = ?')->execute([$assignmentId]);
        $this->audit($actor, 'application.unassigned', 'application', $x['application_id'],
            ['target' => $x['target_type'] . ($x['target_id'] ? ':' . $x['target_id'] : ''), 'intent' => $x['intent']], $ip);
        Identity::touch($this->db, $this->tenantId);
        return $x['application_id'];
    }

    public function setGroupPriority(array $actor, string $groupId, int $priority, string $ip): void
    {
        if ($priority < -1000 || $priority > 1000) {
            throw new HttpError(400, 'A priority is a whole number from -1000 to 1000.');
        }
        $st = $this->db->prepare('UPDATE system_groups SET priority = ? WHERE id = ? AND tenant_id = ?');
        $st->execute([$priority, $groupId, $this->tenantId]);
        $this->audit($actor, 'group.priority_set', 'group', $groupId, ['priority' => $priority], $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    // --- the component policy ---

    public function componentPolicy(): array
    {
        $st = $this->db->prepare('SELECT component_policy, component_exceptions FROM tenants WHERE id = ?');
        $st->execute([$this->tenantId]);
        $t = $st->fetch();
        return ['mode' => $t['component_policy'], 'exceptions' => json_decode((string) ($t['component_exceptions'] ?? '[]'), true) ?: []];
    }

    public function saveComponentPolicy(array $actor, string $mode, string $exceptions, string $ip): void
    {
        if (!in_array($mode, ['open', 'strict'], true)) {
            throw new HttpError(400, 'The policy is open or strict.');
        }
        $list = self::words($exceptions, self::DEB_NAME, 'package names', 2000, false);
        sort($list);
        $this->db->prepare('UPDATE tenants SET component_policy = ?, component_exceptions = ? WHERE id = ?')
            ->execute([$mode, json_encode(array_values(array_unique($list))), $this->tenantId]);
        $this->audit($actor, 'component_policy.set', 'tenant', $this->tenantId, ['mode' => $mode, 'exceptions' => $list], $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    /** Installed packages by component, for the console. */
    public function componentSummary(): array
    {
        $st = $this->db->prepare("SELECT COALESCE(p.component, 'unknown') AS component, COUNT(*) AS n, COUNT(DISTINCT p.system_id) AS systems
                                  FROM system_packages p JOIN systems s ON s.id = p.system_id WHERE s.tenant_id = ? AND s.status = 'active' GROUP BY component");
        $st->execute([$this->tenantId]);
        return $st->fetchAll(PDO::FETCH_UNIQUE);
    }

    // --- resolution and manifests ---

    /** Everything resolution needs for a tenant, loaded once per compile. */
    public static function load(PDO $db, string $tenantId): array
    {
        $q = function (string $sql, array $args = []) use ($db, $tenantId) {
            $st = $db->prepare($sql);
            $st->execute($args ?: [$tenantId]);
            return $st->fetchAll();
        };
        $apps = [];
        foreach ($q('SELECT * FROM applications WHERE tenant_id = ?') as $a) {
            $apps[$a['id']] = $a;
        }
        $repos = [];
        foreach ($q('SELECT * FROM repositories WHERE tenant_id = ?') as $r) {
            $repos[$r['id']] = $r;
        }
        $assign = [];
        foreach ($q('SELECT * FROM app_assignments WHERE tenant_id = ?') as $x) {
            $x['exclusion_ids'] = json_decode((string) ($x['exclusions'] ?? '[]'), true) ?: [];
            $assign[$x['application_id']][] = $x;
        }
        $self = [];
        foreach ($q('SELECT system_id, application_id, state FROM app_self_installs WHERE tenant_id = ?') as $s) {
            $self[$s['system_id']][$s['application_id']][] = $s['state'];
        }
        $policy = $q('SELECT component_policy, component_exceptions FROM tenants WHERE id = ?')[0] ?? ['component_policy' => 'open', 'component_exceptions' => null];
        return [
            'apps' => $apps, 'repos' => $repos, 'assignments' => $assign, 'self' => $self,
            'priority' => array_map('intval', array_column($q('SELECT id, priority FROM system_groups WHERE tenant_id = ?'), 'priority', 'id')),
            'policy' => ['mode' => $policy['component_policy'], 'allowed' => json_decode((string) ($policy['component_exceptions'] ?? '[]'), true) ?: []],
        ];
    }

    /**
     * Resolves every application for one system. For each application that
     * reaches it: the winning assignment, and those it overrode.
     *
     * @return array<string, array{winner: array, overridden: array[]}>
     */
    public static function resolve(array $t, string $systemId, array $groupIds): array
    {
        $in = array_flip($groupIds);
        $out = [];
        foreach ($t['assignments'] as $appId => $list) {
            $cands = [];
            foreach ($list as $x) {
                if (array_intersect_key(array_flip($x['exclusion_ids']), $in) !== []) {
                    continue; // an exclusion always beats an inclusion
                }
                $applies = match ($x['target_type']) {
                    'system' => $x['target_id'] === $systemId,
                    'group' => isset($in[$x['target_id']]),
                    default => true,
                };
                if ($applies) {
                    $x['_rank'] = self::RANK[$x['target_type']];
                    $x['_priority'] = $x['target_type'] === 'group' ? ($t['priority'][$x['target_id']] ?? 0) : 0;
                    $cands[] = $x;
                }
            }
            if ($cands === []) {
                continue;
            }
            usort($cands, fn($a, $b) => [$b['_rank'], $b['_priority'], self::STRICTNESS[$b['intent']]] <=> [$a['_rank'], $a['_priority'], self::STRICTNESS[$a['intent']]]);
            $out[$appId] = ['winner' => $cands[0], 'overridden' => array_slice($cands, 1)];
        }
        return $out;
    }

    /**
     * The state each resolved application asks for on a system: present,
     * absent, or null when it is only available and nobody there has chosen
     * it. Someone choosing it makes it present; everyone who chose it taking
     * it away again makes it absent.
     */
    public static function wanted(array $t, string $systemId, string $appId, string $intent): ?string
    {
        return match ($intent) {
            'required' => 'present',
            'prohibited' => 'absent',
            default => match (true) {
                in_array('installed', $t['self'][$systemId][$appId] ?? [], true) => 'present',
                ($t['self'][$systemId][$appId] ?? []) !== [] => 'absent',
                default => null,
            },
        };
    }

    /** The software resources for one system's manifest. */
    public static function build(array $t, string $systemId, array $groupIds, ?array $ctx = null): array
    {
        $res = [];
        $repos = [];
        foreach (self::resolve($t, $systemId, $groupIds) as $appId => $r) {
            $a = $t['apps'][$appId] ?? null;
            $state = $a ? self::wanted($t, $systemId, $appId, $r['winner']['intent']) : null;
            if ($state === null || ($a !== null && $ctx !== null && !self::rolledOut($r['winner'], $a, $state, $ctx))) {
                continue;
            }
            $audit = $r['winner']['mode'] === 'audit';
            if ($a['kind'] === 'deb') {
                $spec = ['state' => $state];
                if ($state === 'present') {
                    if ($a['version'] !== '') {
                        $spec['version'] = $a['version'];
                    }
                    if ((int) $a['hold']) {
                        $spec['hold'] = true;
                    }
                    if ($a['repository_id'] !== null && isset($t['repos'][$a['repository_id']])) {
                        $repos[$a['repository_id']] = ($repos[$a['repository_id']] ?? true) && $audit;
                    }
                }
                if ($audit) {
                    $spec['audit'] = true;
                }
                $res[$a['package']] = ['kind' => 'package', 'id' => $a['package'], 'spec' => $spec];
            } else {
                $spec = ['state' => $state];
                if ($state === 'present' && $a['channel'] !== '') {
                    $spec['channel'] = $a['channel'];
                }
                if ($state === 'present' && (int) $a['classic']) {
                    $spec['classic'] = true;
                }
                if ($audit) {
                    $spec['audit'] = true;
                }
                $res['snap:' . $a['package']] = ['kind' => 'snap', 'id' => $a['package'], 'spec' => $spec];
            }
        }
        ksort($res);
        $out = [];
        if ($t['policy']['mode'] === 'strict') {
            $out[] = ['kind' => 'component_policy', 'id' => 'apt', 'spec' => ['mode' => 'strict'] + ($t['policy']['allowed'] ? ['allowed' => $t['policy']['allowed']] : [])];
        }
        $names = [];
        foreach ($repos as $id => $audit) {
            $names[$t['repos'][$id]['name']] = [$id, $audit];
        }
        ksort($names);
        foreach ($names as $name => [$id, $audit]) {
            $r = $t['repos'][$id];
            $spec = ['uri' => $r['uri'], 'suites' => explode(' ', $r['suites'])];
            if ($r['components'] !== '') {
                $spec['components'] = explode(' ', $r['components']);
            }
            if ($r['architectures'] !== '') {
                $spec['architectures'] = explode(' ', $r['architectures']);
            }
            $spec += ['key' => base64_encode($r['keyring']), 'priority' => (int) $r['priority']];
            if ($audit) {
                $spec['audit'] = true;
            }
            $out[] = ['kind' => 'apt_repository', 'id' => $name, 'spec' => $spec];
        }
        return array_merge($out, array_values($res));
    }

    /**
     * Whether a staged assignment has reached this system yet. Pilot systems
     * (those patching under a pilot policy) receive it at once; the rest once
     * it is released, and then in their maintenance window. Where it is
     * already installed at the version asked for, it is always kept, so that
     * leaving the window changes nothing.
     *
     * @param array{pilot: bool, open: ?bool, installed: array<string, string>, snaps: array<string, bool>} $ctx
     */
    public static function rolledOut(array $x, array $a, string $state, array $ctx): bool
    {
        if (($x['rollout'] ?? 'immediate') !== 'staged' || $state !== 'present') {
            return true;
        }
        $have = $a['kind'] === 'deb'
            ? isset($ctx['installed'][$a['package']]) && ($a['version'] === '' || $ctx['installed'][$a['package']] === $a['version'])
            : isset($ctx['snaps'][$a['package']]);
        if ($have || $ctx['pilot']) {
            return true;
        }
        return $x['rollout_state'] === 'released' && $ctx['open'] !== false;
    }

    /**
     * Moves staged rollouts on: released once every pilot system it reaches
     * has it installed, halted when one reports failing to install it, and
     * decided after a day by the share of pilots that have not. With no pilot
     * systems it is released after a day. Returns the systems whose window
     * has just opened with something released waiting for them.
     */
    public static function rollout(PDO $db, string $tenantId, array $patchT): array
    {
        $st = $db->prepare("SELECT x.*, a.kind, a.package, a.version, a.name FROM app_assignments x JOIN applications a ON a.id = x.application_id
                             WHERE x.tenant_id = ? AND x.rollout = 'staged'");
        $st->execute([$tenantId]);
        $staged = $st->fetchAll();
        if ($staged === []) {
            return [];
        }
        $t = self::load($db, $tenantId);
        $sys = $db->prepare("SELECT id, class FROM systems WHERE tenant_id = ? AND status = 'active'");
        $sys->execute([$tenantId]);
        $systems = $sys->fetchAll();
        $threshold = (int) ($db->query('SELECT gate_failure_percent FROM tenants WHERE id = ' . $db->quote($tenantId))->fetchColumn() ?: 10);
        $now = time();
        $events = new Events($db);
        $halted = array_column(array_filter($staged, fn($x) => $x['rollout_state'] === 'halted'), 'application_id');
        $reach = [];   // assignment id => [system id => pilot?]
        $opened = [];
        foreach ($systems as $s) {
            $groups = Identity::systemGroupsOf($db, $tenantId, $s['id'], $s['class']);
            $pol = Patching::resolve($patchT, $s['id'], $groups);
            $pilot = $pol !== null && $pol['policy']['stage'] === 'pilot';
            foreach (self::resolve($t, $s['id'], $groups) as $r) {
                if (($r['winner']['rollout'] ?? '') === 'staged') {
                    $reach[$r['winner']['id']][$s['id']] = $pilot;
                    if (!$pilot && $r['winner']['rollout_state'] === 'released' && $pol !== null
                        && Patching::windowOpen($pol['policy'], $now) && !Patching::windowOpen($pol['policy'], $now - 90)) {
                        $opened[$s['id']] = true;
                    }
                }
            }
        }
        foreach ($staged as $x) {
            if ($x['rollout_state'] !== 'pilot') {
                continue;
            }
            $pilots = array_keys(array_filter($reach[$x['id']] ?? [], fn($p) => $p));
            $age = $now - strtotime((string) $x['rollout_since'] . ' UTC');
            $have = 0;
            $failed = [];
            foreach ($pilots as $sid) {
                if (self::installedOn($db, $sid, $x)) {
                    $have++;
                } elseif (self::failedOn($db, $sid, $x)) {
                    $failed[] = $sid;
                }
            }
            $decision = null;
            if ($failed !== []) {
                $decision = ['halted', count($failed) . ' of ' . count($pilots) . ' pilot systems failed to install it'];
            } elseif ($pilots !== [] && $have === count($pilots)) {
                $decision = ['released', 'installed on all ' . count($pilots) . ' pilot systems'];
            } elseif ($age >= 86400) {
                $missing = count($pilots) - $have;
                $decision = $pilots === [] ? ['released', 'no pilot system: released after a day']
                    : ($missing * 100 > $threshold * count($pilots) ? ['halted', "{$missing} of " . count($pilots) . ' pilot systems had not installed it after a day']
                                                                     : ['released', "installed on {$have} of " . count($pilots) . ' pilot systems after a day']);
            }
            if ($decision === null) {
                continue;
            }
            $db->prepare('UPDATE app_assignments SET rollout_state = ?, rollout_detail = ? WHERE id = ?')->execute([$decision[0], $decision[1], $x['id']]);
            if ($decision[0] === 'halted') {
                $halted[] = $x['application_id'];
                $events->raise($tenantId, 'application.rollout_halted', 'warning', 'application', $x['application_id'],
                    "The rollout of {$x['name']} has been halted: {$decision[1]}.");
            }
            // Released: systems whose window is open receive it at once.
            foreach (array_keys($reach[$x['id']] ?? []) as $sid) {
                $opened[$sid] = true;
            }
        }
        $events->clearExcept($tenantId, 'application.rollout_halted', array_values(array_unique($halted)));
        return array_keys($opened);
    }

    /** Whether a tenant has any staged assignment, so that the compiler need only then work out each system's context. */
    public static function hasStaged(array $t): bool
    {
        foreach ($t['assignments'] as $list) {
            foreach ($list as $x) {
                if (($x['rollout'] ?? 'immediate') === 'staged') {
                    return true;
                }
            }
        }
        return false;
    }

    /** What rolledOut() needs to know of one system. */
    public static function stagedContext(PDO $db, array $t, array $patchT, string $systemId, array $groupIds): array
    {
        $pol = Patching::resolve($patchT, $systemId, $groupIds);
        $names = [];
        foreach ($t['assignments'] as $appId => $list) {
            foreach ($list as $x) {
                if (($x['rollout'] ?? '') === 'staged' && isset($t['apps'][$appId]) && $t['apps'][$appId]['kind'] === 'deb') {
                    $names[] = $t['apps'][$appId]['package'];
                }
            }
        }
        $installed = [];
        if ($names !== []) {
            $st = $db->prepare('SELECT name, version FROM system_packages WHERE system_id = ? AND name IN (' . implode(',', array_fill(0, count($names), '?')) . ')');
            $st->execute([$systemId, ...$names]);
            $installed = array_column($st->fetchAll(), 'version', 'name');
        }
        return ['pilot' => $pol !== null && $pol['policy']['stage'] === 'pilot', 'open' => $pol === null ? null : Patching::windowOpen($pol['policy'], time()),
                'installed' => $installed, 'snaps' => self::snapsOn($db, $systemId)];
    }

    private static function installedOn(PDO $db, string $systemId, array $x): bool
    {
        if ($x['kind'] === 'deb') {
            $st = $db->prepare('SELECT version FROM system_packages WHERE system_id = ? AND name = ? LIMIT 1');
            $st->execute([$systemId, $x['package']]);
            $v = $st->fetchColumn();
            return $v !== false && ($x['version'] === '' || $v === $x['version']);
        }
        return isset(self::snapsOn($db, $systemId)[$x['package']]);
    }

    /** Snaps installed, from what the applier reported of software outside the package database. */
    public static function snapsOn(PDO $db, string $systemId): array
    {
        $st = $db->prepare('SELECT facts FROM system_facts WHERE system_id = ?');
        $st->execute([$systemId]);
        $f = json_decode((string) ($st->fetchColumn() ?: '{}'), true) ?: [];
        $out = [];
        foreach ((array) ($f['privileged']['software'] ?? []) as $o) {
            if (is_array($o) && ($o['type'] ?? '') === 'snap') {
                $out[(string) $o['name']] = true;
            }
        }
        return $out;
    }

    private static function failedOn(PDO $db, string $systemId, array $x): bool
    {
        $st = $db->prepare('SELECT result FROM reports WHERE system_id = ? ORDER BY id DESC LIMIT 1');
        $st->execute([$systemId]);
        $last = json_decode((string) $st->fetchColumn(), true);
        $kind = $x['kind'] === 'deb' ? 'package' : 'snap';
        foreach ((array) ($last['resources'] ?? []) as $r) {
            if (($r['kind'] ?? '') === $kind && ($r['id'] ?? '') === $x['package'] && in_array($r['status'] ?? '', ['failed', 'refused'], true)) {
                return true;
            }
        }
        return false;
    }

    /** Releases or halts a staged rollout by hand. */
    public function decideRollout(array $actor, string $assignmentId, bool $release, string $ip): void
    {
        $st = $this->db->prepare("SELECT * FROM app_assignments WHERE id = ? AND tenant_id = ? AND rollout = 'staged'");
        $st->execute([$assignmentId, $this->tenantId]);
        $x = $st->fetch();
        if (!$x) {
            throw new HttpError(404, 'No such staged assignment.');
        }
        $this->db->prepare('UPDATE app_assignments SET rollout_state = ?, rollout_detail = ? WHERE id = ?')
            ->execute([$release ? 'released' : 'halted', ($release ? 'released' : 'halted') . ' by ' . $actor['username'], $assignmentId]);
        $this->audit($actor, $release ? 'application.rollout_released' : 'application.rollout_halted', 'application', $x['application_id'], ['assignment' => $assignmentId], $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    /** Whether an agent version understands software resources. */
    public static function agentSupports(?string $version): bool
    {
        $v = preg_replace('/[^0-9.].*$/', '', (string) $version);
        return $v !== '' && version_compare($v, self::AGENT_MIN, '>=');
    }

    /**
     * The effective policy for one system, for the console: each application
     * that reaches it, what it asks for, which assignment won and which it
     * overrode, and what the agent last reported.
     */
    public function effective(array $system): array
    {
        $t = self::load($this->db, $this->tenantId);
        $groups = Identity::systemGroupsOf($this->db, $this->tenantId, $system['id'], $system['class']);
        $names = $this->groupNames();
        $reported = [];
        $st = $this->db->prepare('SELECT result FROM reports WHERE system_id = ? ORDER BY id DESC LIMIT 1');
        $st->execute([$system['id']]);
        $last = json_decode((string) $st->fetchColumn(), true);
        foreach ((array) ($last['resources'] ?? []) as $r) {
            if (in_array($r['kind'] ?? '', ['package', 'snap', 'apt_repository', 'component_policy'], true)) {
                $reported[$r['kind'] . '/' . $r['id']] = $r;
            }
        }
        $label = fn($x) => match ($x['target_type']) {
            'system' => 'this system',
            'group' => 'group ' . ($names[$x['target_id']] ?? '?') . ' (priority ' . ($t['priority'][$x['target_id']] ?? 0) . ')',
            default => 'every system',
        };
        $rows = [];
        foreach (self::resolve($t, $system['id'], $groups) as $appId => $r) {
            $a = $t['apps'][$appId];
            $kind = $a['kind'] === 'deb' ? 'package' : 'snap';
            $rows[] = ['app' => $a, 'intent' => $r['winner']['intent'], 'mode' => $r['winner']['mode'], 'from' => $label($r['winner']),
                       'state' => self::wanted($t, $system['id'], $appId, $r['winner']['intent']),
                       'overridden' => array_map(fn($x) => self::INTENTS[$x['intent']] . ' from ' . $label($x), $r['overridden']),
                       'reported' => $reported[$kind . '/' . $a['package']] ?? null];
        }
        usort($rows, fn($x, $y) => strcasecmp($x['app']['name'], $y['app']['name']));
        $repos = [];
        foreach ($reported as $k => $r) {
            if (str_starts_with($k, 'apt_repository/')) {
                $repos[] = $r;
            }
        }
        return ['rows' => $rows, 'repositories' => $repos, 'policy' => $t['policy'], 'supported' => self::agentSupports($system['agent_version'] ?? null),
                'groups' => array_map(fn($g) => $names[$g] ?? $g, $groups)];
    }

    // --- self-service ---

    /**
     * Rebuilds, for a tenant, what each person may install for themselves
     * and on which workstations: those where they have an account and where
     * an application resolves as available. Run by the worker, so that the
     * portal need read neither grants nor systems.
     */
    public static function refreshSelfService(PDO $db, string $tenantId): int
    {
        $t = self::load($db, $tenantId);
        $st = $db->prepare("SELECT id, hostname, class FROM systems WHERE tenant_id = ? AND status = 'active' AND class = 'workstation' AND mode = 'enforce'");
        $st->execute([$tenantId]);
        $systems = $st->fetchAll();
        // Who has an account where: people in user groups granted the system's groups.
        $grants = $db->prepare('SELECT g.user_group_id, g.system_group_id FROM grants g WHERE g.tenant_id = ?');
        $grants->execute([$tenantId]);
        $byGroup = [];
        foreach ($grants->fetchAll() as $g) {
            $byGroup[$g['system_group_id']][] = $g['user_group_id'];
        }
        $members = $db->prepare("SELECT m.group_id, m.user_id FROM user_group_members m JOIN users u ON u.id = m.user_id
                                 WHERE u.tenant_id = ? AND u.kind = 'person' AND u.status = 'active'");
        $members->execute([$tenantId]);
        $people = [];
        foreach ($members->fetchAll() as $m) {
            $people[$m['group_id']][] = $m['user_id'];
        }
        $rows = [];
        foreach ($systems as $s) {
            $groups = Identity::systemGroupsOf($db, $tenantId, $s['id'], $s['class']);
            $avail = [];
            foreach (self::resolve($t, $s['id'], $groups) as $appId => $r) {
                if ($r['winner']['intent'] === 'available' && $r['winner']['mode'] === 'enforce') {
                    $avail[] = $appId;
                }
            }
            if ($avail === []) {
                continue;
            }
            $users = [];
            foreach ($groups as $g) {
                foreach ($byGroup[$g] ?? [] as $ug) {
                    foreach ($people[$ug] ?? [] as $u) {
                        $users[$u] = true;
                    }
                }
            }
            foreach (array_keys($users) as $u) {
                foreach ($avail as $appId) {
                    $rows[] = [$tenantId, $u, $s['id'], (string) ($s['hostname'] ?: $s['id']), $appId];
                }
            }
        }
        $db->beginTransaction();
        $db->prepare('DELETE FROM self_service WHERE tenant_id = ?')->execute([$tenantId]);
        foreach (array_chunk($rows, 200) as $chunk) {
            $db->prepare('INSERT INTO self_service (tenant_id, user_id, system_id, hostname, application_id) VALUES ' . implode(',', array_fill(0, count($chunk), '(?,?,?,?,?)')))
                ->execute(array_merge(...$chunk));
        }
        $db->commit();
        return count($rows);
    }

    /** For the portal: what a person may install, where, and what they chose. */
    public static function offers(PDO $db, array $person): array
    {
        $st = $db->prepare('SELECT o.system_id, o.hostname, o.application_id, a.name, a.publisher, a.description, a.kind, i.state
                            FROM self_service o JOIN applications a ON a.id = o.application_id
                            LEFT JOIN app_self_installs i ON i.user_id = o.user_id AND i.system_id = o.system_id AND i.application_id = o.application_id
                            WHERE o.user_id = ? AND o.tenant_id = ? ORDER BY o.hostname, a.name');
        $st->execute([$person['id'], $person['tenant_id']]);
        $out = [];
        foreach ($st->fetchAll() as $r) {
            $out[$r['system_id']]['hostname'] = $r['hostname'];
            $out[$r['system_id']]['apps'][] = $r;
        }
        return $out;
    }

    /**
     * A person installs an available application on a workstation they use,
     * or takes it away again. Only what the worker has offered them can be
     * chosen; the system is told to fetch a new manifest.
     */
    public static function choose(PDO $db, array $person, string $systemId, string $appId, bool $install, string $ip, string $via = 'portal'): void
    {
        $st = $db->prepare('SELECT o.hostname, a.name FROM self_service o JOIN applications a ON a.id = o.application_id
                            WHERE o.user_id = ? AND o.tenant_id = ? AND o.system_id = ? AND o.application_id = ?');
        $st->execute([$person['id'], $person['tenant_id'], $systemId, $appId]);
        $o = $st->fetch() ?: throw new HttpError(404, 'That application is not offered to you on that computer.');
        $db->beginTransaction();
        $db->prepare('INSERT INTO app_self_installs (id, tenant_id, user_id, system_id, application_id, state, changed_at) VALUES (?,?,?,?,?,?,?)
                      ON DUPLICATE KEY UPDATE state = VALUES(state), changed_at = VALUES(changed_at)')
            ->execute([Util::uuid(), $person['tenant_id'], $person['id'], $systemId, $appId, $install ? 'installed' : 'removed', Util::sql()]);
        $db->prepare('UPDATE systems SET desired_generation = desired_generation + 1 WHERE id = ? AND tenant_id = ?')->execute([$systemId, $person['tenant_id']]);
        Audit::record($db, $person['tenant_id'], 'user', $person['id'], $person['username'], $via . ($install ? '.app_installed' : '.app_removed'),
            'system', $systemId, ['application' => $o['name'], 'hostname' => $o['hostname']], $ip);
        $db->commit();
    }
}
