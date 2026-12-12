<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use PDO;

/**
 * End of support. A system can be fully patched and still unsupported. The
 * Ubuntu release decides for everything from the archive's main and
 * restricted components, which Canonical maintains for the release's life
 * without charge; universe and multiverse are maintained by the community,
 * and are counted apart rather than called supported or unsupported. Widely
 * used software from other repositories, or installed by hand, follows its
 * own published lifecycle. Support ending within ninety days is a warning;
 * ended support is a Cyber Essentials failure and is reported as one.
 */
final class Lifecycle
{
    public const WARN_DAYS = 90;
    public const NAMES = ['ubuntu' => 'Ubuntu', 'nodejs' => 'Node.js', 'php' => 'PHP', 'python' => 'Python', 'postgresql' => 'PostgreSQL',
                          'mysql' => 'MySQL', 'mariadb' => 'MariaDB', 'ruby' => 'Ruby'];

    private ?array $table = null;

    public function __construct(private PDO $db)
    {
    }

    private function eol(string $product, string $cycle): array
    {
        if ($this->table === null) {
            $this->table = [];
            foreach ($this->db->query('SELECT product, cycle, eol FROM lifecycle') as $r) {
                $this->table[$r['product']][$r['cycle']] = $r['eol'];
            }
        }
        if (!isset($this->table[$product]) || !array_key_exists($cycle, $this->table[$product])) {
            return ['unknown', null];
        }
        $eol = $this->table[$product][$cycle];
        if ($eol === null) {
            return ['supported', null];
        }
        $t = strtotime($eol . ' 00:00:00 UTC');
        return [$t <= time() ? 'ended' : ($t - time() <= self::WARN_DAYS * 86400 ? 'ending' : 'supported'), $eol];
    }

    /** The product and cycle a package from outside the archive belongs to. */
    public static function product(string $name, string $version): ?array
    {
        $v = preg_replace('/^\d+:/', '', $version);
        $mm = preg_match('/^(\d+)\.(\d+)/', $v, $m) ? $m[1] . '.' . $m[2] : null;
        return match (true) {
            $name === 'nodejs' && preg_match('/^(\d+)\./', $v, $n) === 1 => ['nodejs', $n[1]],
            preg_match('/^php(\d+\.\d+)-(common|cli|fpm)$/', $name, $n) === 1 => ['php', $n[1]],
            preg_match('/^python(3\.\d+)$/', $name, $n) === 1 => ['python', $n[1]],
            preg_match('/^postgresql-(\d+)$/', $name, $n) === 1 => ['postgresql', $n[1]],
            preg_match('/^(mysql-server|mysql-community-server)$/', $name) === 1 && $mm !== null => ['mysql', $mm],
            $name === 'mariadb-server' && $mm !== null => ['mariadb', $mm],
            preg_match('/^ruby(\d+\.\d+)$/', $name, $n) === 1 => ['ruby', $n[1]],
            default => null,
        };
    }

    /**
     * One system's support: the release, software from outside the archive
     * with a published lifecycle, and the count of community packages.
     */
    public function forSystem(array $s, array $packages): array
    {
        [$status, $eol] = $this->eol('ubuntu', (string) $s['os_version']);
        $items = [['what' => 'Ubuntu ' . $s['os_version'], 'product' => 'ubuntu', 'cycle' => (string) $s['os_version'], 'status' => $status, 'eol' => $eol]];
        $community = 0;
        $seen = [];
        foreach ($packages as $p) {
            $comp = $p['component'] ?? null;
            if ($comp === 'universe' || $comp === 'multiverse') {
                $community++;
                continue;
            }
            if ($comp === 'main' || $comp === 'restricted') {
                continue; // supported for the life of the release
            }
            $pc = self::product((string) $p['name'], (string) $p['version']);
            if ($pc === null || isset($seen[$pc[0] . $pc[1]])) {
                continue;
            }
            $seen[$pc[0] . $pc[1]] = true;
            [$st, $e] = $this->eol($pc[0], $pc[1]);
            $items[] = ['what' => self::NAMES[$pc[0]] . ' ' . $pc[1] . ' (' . $p['name'] . ')', 'product' => $pc[0], 'cycle' => $pc[1], 'status' => $st, 'eol' => $e];
        }
        return ['items' => $items, 'community' => $community];
    }

    /** Every active system whose support has ended or ends within ninety days. */
    public function estate(string $tenantId): array
    {
        $st = $this->db->prepare("SELECT id, hostname, os_version FROM systems WHERE tenant_id = ? AND status = 'active' AND os_version IS NOT NULL");
        $st->execute([$tenantId]);
        $systems = $st->fetchAll();
        if ($systems === []) {
            return [];
        }
        $pk = $this->db->prepare("SELECT p.system_id, p.name, p.version, p.component FROM system_packages p JOIN systems s ON s.id = p.system_id
                                   WHERE s.tenant_id = ? AND s.status = 'active' AND (p.component IS NULL OR p.component IN ('third-party','local'))
                                     AND (p.name = 'nodejs' OR p.name REGEXP '^(php[0-9.]+-(common|cli|fpm)|python3\\\\.[0-9]+|postgresql-[0-9]+|mysql-server|mysql-community-server|mariadb-server|ruby[0-9.]+)$')");
        $pk->execute([$tenantId]);
        $bySystem = [];
        foreach ($pk as $p) {
            $bySystem[$p['system_id']][] = $p;
        }
        $out = [];
        foreach ($systems as $s) {
            $r = $this->forSystem($s, $bySystem[$s['id']] ?? []);
            $bad = array_values(array_filter($r['items'], fn($i) => in_array($i['status'], ['ending', 'ended'], true)));
            if ($bad === []) {
                continue;
            }
            $worst = in_array('ended', array_column($bad, 'status'), true) ? 'ended' : 'ending';
            $out[] = ['id' => $s['id'], 'hostname' => $s['hostname'], 'items' => $bad, 'worst' => $worst];
        }
        return $out;
    }
}
