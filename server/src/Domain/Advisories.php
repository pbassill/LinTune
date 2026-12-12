<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Config;
use LinTune\Core\Util;
use PDO;

/**
 * Advisory data, held on the server so that matching an estate against it
 * needs no outbound query revealing what the estate runs. Four feeds:
 *
 *   osv        Ubuntu's own advisories in OSV form (the CVE tracker and the
 *              security notices), one archive refreshed daily by Canonical
 *   kev        CISA's catalogue of vulnerabilities known to be exploited
 *   epss       the EPSS estimate of how likely each is to be exploited
 *   lifecycle  published end-of-support dates (endoflife.date)
 *
 * Each location is an HTTPS address or, for an offline installation, a local
 * file placed there by hand. Run by lintune-advisories on a timer.
 */
final class Advisories
{
    public const FEEDS = [
        'osv' => 'https://security-metadata.canonical.com/osv/osv-all.tar.xz',
        'kev' => 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
        'epss' => 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz',
        'lifecycle' => 'https://endoflife.date/api/',
    ];
    public const PRODUCTS = ['ubuntu', 'nodejs', 'php', 'python', 'postgresql', 'mysql', 'mariadb', 'ruby'];
    /** Ubuntu releases always kept, beyond those the estate runs. */
    public const RELEASES = ['22.04', '24.04', '26.04'];
    public const PRIORITIES = ['critical', 'high', 'medium', 'low', 'negligible'];
    private const MAX_BYTES = 768 * 1024 * 1024;

    private array $log = [];
    /** New advisories came in: the exploitation data must be applied to them even if it has not changed. */
    private bool $osvChanged = false;

    public function __construct(private PDO $db)
    {
    }

    public static function location(string $feed): string
    {
        $c = (array) Config::get('advisories', []);
        return (string) ($c[$feed] ?? self::FEEDS[$feed]);
    }

    public static function dir(): string
    {
        return (string) (((array) Config::get('advisories', []))['dir'] ?? '/var/lib/lintune/advisories');
    }

    /** Fetches and imports every feed; a failure of one does not stop the rest. */
    public function run(bool $force = false): array
    {
        if ((int) $this->db->query('SELECT COUNT(*) FROM lifecycle')->fetchColumn() === 0) {
            $this->importLifecycle(dirname(__DIR__, 2) . '/data/lifecycle.json', true);
        }
        foreach (array_keys(self::FEEDS) as $feed) {
            $started = microtime(true);
            try {
                $n = match ($feed) {
                    'osv' => $this->osv($force),
                    'kev' => $this->kev($force),
                    'epss' => $this->epss($force),
                    'lifecycle' => $this->lifecycle(),
                };
                if ($feed === 'osv' && $n !== null) {
                    $this->osvChanged = true;
                }
                $this->log[] = sprintf('%s: %s (%.0fs)', $feed, $n === null ? 'unchanged' : "{$n} records", microtime(true) - $started);
            } catch (\Throwable $t) {
                if ($this->db->inTransaction()) {
                    $this->db->rollBack();
                }
                $this->state($feed, ['status' => 'failed', 'detail' => mb_substr($t->getMessage(), 0, 500)]);
                $this->log[] = "{$feed}: failed: " . $t->getMessage();
            }
        }
        return $this->log;
    }

    private function feed(string $name): array
    {
        $st = $this->db->prepare('SELECT * FROM advisory_feeds WHERE name = ?');
        $st->execute([$name]);
        return $st->fetch() ?: ['name' => $name, 'last_modified' => null, 'watermark' => 0, 'releases' => null, 'status' => 'never', 'imported_at' => null];
    }

    private function state(string $name, array $set): void
    {
        $set['location'] ??= isset(self::FEEDS[$name]) ? self::location($name) : '';
        $cols = array_keys($set);
        $this->db->prepare('INSERT INTO advisory_feeds (name, ' . implode(', ', $cols) . ') VALUES (?' . str_repeat(',?', count($cols)) . ')
                            ON DUPLICATE KEY UPDATE ' . implode(', ', array_map(fn($c) => "{$c} = VALUES({$c})", $cols)))
            ->execute([$name, ...array_values($set)]);
    }

    /**
     * Brings a feed's file up to date in the advisory directory. Returns its
     * path, or null when it has not changed since the last import.
     */
    private function fetch(string $name, string $location, bool $force, string $suffix): ?string
    {
        $dir = self::dir();
        if (!is_dir($dir) && !mkdir($dir, 0o750, true) && !is_dir($dir)) {
            throw new \RuntimeException("cannot create {$dir}");
        }
        $dest = "{$dir}/{$name}{$suffix}";
        $prev = $this->feed($name);
        if (str_starts_with($location, '/')) {
            // An offline installation: the file was placed by hand.
            if (!is_file($location)) {
                throw new \RuntimeException("{$location} does not exist");
            }
            $stamp = (string) filemtime($location) . ':' . filesize($location);
            if (!$force && $prev['last_modified'] === $stamp && is_file($dest)) {
                return null;
            }
            if (!copy($location, $dest . '.part') || !rename($dest . '.part', $dest)) {
                throw new \RuntimeException("cannot copy {$location}");
            }
            $this->state($name, ['fetched_at' => Util::sql(), 'last_modified' => $stamp, 'location' => $location]);
            return $dest;
        }
        if (!str_starts_with($location, 'https://')) {
            throw new \RuntimeException('a feed must be an https:// address or a local file');
        }
        $fh = fopen($dest . '.part', 'wb');
        if ($fh === false) {
            throw new \RuntimeException("cannot write {$dest}.part");
        }
        $lastModified = null;
        $ch = curl_init($location);
        $headers = ['User-Agent: LinTune/' . trim((string) @file_get_contents(dirname(__DIR__, 3) . '/VERSION') ?: 'server')];
        if (!$force && $prev['last_modified'] !== null && is_file($dest)) {
            $headers[] = 'If-Modified-Since: ' . $prev['last_modified'];
        }
        curl_setopt_array($ch, [
            CURLOPT_FILE => $fh, CURLOPT_HTTPHEADER => $headers, CURLOPT_TIMEOUT => 1800, CURLOPT_CONNECTTIMEOUT => 30,
            CURLOPT_FOLLOWLOCATION => true, CURLOPT_MAXREDIRS => 3, CURLOPT_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2, CURLOPT_NOPROGRESS => false, CURLOPT_FAILONERROR => true,
            CURLOPT_PROGRESSFUNCTION => fn($c, $dl, $done) => $done > self::MAX_BYTES ? 1 : 0,
            CURLOPT_HEADERFUNCTION => function ($c, string $h) use (&$lastModified) {
                if (stripos($h, 'Last-Modified:') === 0) {
                    $lastModified = trim(substr($h, 14));
                }
                return strlen($h);
            },
        ]);
        $ok = curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $err = curl_error($ch);
        curl_close($ch);
        fclose($fh);
        if ($code === 304) {
            unlink($dest . '.part');
            $this->state($name, ['fetched_at' => Util::sql(), 'location' => $location]);
            return null;
        }
        if ($ok === false || $code !== 200) {
            @unlink($dest . '.part');
            throw new \RuntimeException("{$location}: " . ($err !== '' ? $err : "status {$code}"));
        }
        rename($dest . '.part', $dest);
        $this->state($name, ['fetched_at' => Util::sql(), 'last_modified' => $lastModified, 'location' => $location]);
        return $dest;
    }

    /** The file last fetched, when new advisories need it applied again. */
    private function cached(string $name, string $suffix): ?string
    {
        $path = self::dir() . "/{$name}{$suffix}";
        return $this->osvChanged && is_file($path) ? $path : null;
    }

    /** The releases to keep: the supported ones, and any the estate runs. */
    private function releases(): array
    {
        $r = self::RELEASES;
        foreach ($this->db->query("SELECT DISTINCT os_version FROM systems WHERE status IN ('active','pending') AND os_version IS NOT NULL") as $row) {
            if (preg_match('/^\d\d\.\d\d$/', (string) $row['os_version'])) {
                $r[] = (string) $row['os_version'];
            }
        }
        $r = array_values(array_unique($r));
        sort($r);
        return $r;
    }

    // ------------------------------------------------------------------ OSV

    private function osv(bool $force): ?int
    {
        $releases = $this->releases();
        $prev = $this->feed('osv');
        $relKey = implode(',', $releases);
        $full = $force || $prev['releases'] !== $relKey;
        $path = $this->fetch('osv', self::location('osv'), $full, '.tar.xz');
        if ($path === null) {
            return null;
        }
        $watermark = $full ? 0 : (int) $prev['watermark'];
        $keep = array_flip($releases);
        $err = tmpfile();
        $proc = proc_open(['xz', '-dc', $path], [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => $err], $pipes);
        if (!is_resource($proc)) {
            throw new \RuntimeException('cannot run xz');
        }
        $in = $pipes[1];
        $now = Util::sql();
        $count = 0;
        $high = $watermark;
        $batch = [];
        $notices = [];
        $longName = null;
        while (true) {
            $h = self::readExactly($in, 512);
            if ($h === null || trim($h, "\0") === '') {
                break;
            }
            $name = rtrim(substr($h, 0, 100), "\0");
            $prefix = rtrim(substr($h, 345, 155), "\0");
            // POSIX ustar has a name prefix there; GNU tar ("ustar  ") does not.
            if (substr($h, 257, 6) === "ustar\0" && $prefix !== '') {
                $name = $prefix . '/' . $name;
            }
            $size = octdec(trim(substr($h, 124, 12), " \0"));
            $mtime = (int) octdec(trim(substr($h, 136, 12), " \0"));
            $type = $h[156];
            $padded = (int) (ceil($size / 512) * 512);
            if ($type === 'L') {
                $longName = rtrim((string) self::readExactly($in, $padded), "\0");
                continue;
            }
            if ($longName !== null) {
                $name = $longName;
                $longName = null;
            }
            $wanted = ($type === '0' || $type === "\0") && str_ends_with($name, '.json') && $mtime > $watermark
                && (str_contains($name, '/cve/') || str_contains($name, '/usn/'));
            if (!$wanted || $size > 64 * 1024 * 1024) {
                self::skip($in, $padded);
                continue;
            }
            $body = (string) self::readExactly($in, $padded);
            $json = substr($body, 0, (int) $size);
            $high = max($high, $mtime);
            $hasRelease = false;
            foreach ($releases as $r) {
                if (str_contains($json, ":{$r}")) {
                    $hasRelease = true;
                    break;
                }
            }
            if (!$hasRelease) {
                continue;
            }
            $d = json_decode($json, true);
            if (!is_array($d)) {
                continue;
            }
            if (str_contains($name, '/usn/')) {
                array_push($notices, ...self::noticeRows($d, $keep));
                if (count($notices) >= 2000) {
                    $this->flushNotices($notices);
                }
                continue;
            }
            $rec = self::cveRecord($d, $keep);
            if ($rec === null) {
                continue;
            }
            $batch[] = $rec;
            $count++;
            if (count($batch) >= 300) {
                $this->flushCves($batch, $now);
            }
        }
        $this->flushCves($batch, $now);
        $this->flushNotices($notices);
        fclose($in);
        $status = proc_close($proc);
        rewind($err);
        $message = trim((string) stream_get_contents($err, 2000));
        fclose($err);
        if ($status !== 0) {
            throw new \RuntimeException('the archive could not be read: ' . $message);
        }
        // When each fix was published, from the notices that carried it.
        $this->db->exec('UPDATE advisory_packages ap
                         JOIN (SELECT advisory_id, release_id, source, MIN(published) AS p,
                                      SUBSTRING(GROUP_CONCAT(DISTINCT notice_id ORDER BY notice_id SEPARATOR \' \'), 1, 255) AS n
                                 FROM advisory_notices GROUP BY advisory_id, release_id, source) x
                           ON x.advisory_id = ap.advisory_id AND x.release_id = ap.release_id AND x.source = ap.source
                         SET ap.fixed_at = x.p, ap.notices = x.n');
        $this->state('osv', ['imported_at' => Util::sql(), 'watermark' => $high, 'releases' => $relKey, 'status' => 'ok', 'detail' => null,
                             'records' => (int) $this->db->query('SELECT COUNT(*) FROM advisories')->fetchColumn()]);
        return $count;
    }

    private static function readExactly($in, int $n): ?string
    {
        if ($n === 0) {
            return '';
        }
        $buf = '';
        while (strlen($buf) < $n) {
            $chunk = fread($in, $n - strlen($buf));
            if ($chunk === false || $chunk === '') {
                return $buf === '' ? null : $buf;
            }
            $buf .= $chunk;
        }
        return $buf;
    }

    private static function skip($in, int $n): void
    {
        while ($n > 0) {
            $chunk = fread($in, min($n, 1 << 20));
            if ($chunk === false || $chunk === '') {
                return;
            }
            $n -= strlen($chunk);
        }
    }

    /** "Ubuntu:24.04:LTS" is free; "Ubuntu:Pro:24.04:LTS" needs a subscription. */
    private static function ecosystem(string $eco): ?array
    {
        if (preg_match('/^Ubuntu:(\d\d\.\d\d)(:LTS)?$/', $eco, $m)) {
            return [$m[1], false];
        }
        if (preg_match('/^Ubuntu:Pro:(\d\d\.\d\d):LTS$/', $eco, $m)) {
            return [$m[1], true];
        }
        return null;
    }

    /** @return array{0: array, 1: array}|null the advisory and its package rows */
    public static function cveRecord(array $d, array $keep): ?array
    {
        $id = is_string($d['upstream'][0] ?? null) ? $d['upstream'][0] : preg_replace('/^UBUNTU-/', '', (string) ($d['id'] ?? ''));
        if (!preg_match('/^CVE-\d{4}-\d{4,}$/', (string) $id)) {
            return null;
        }
        $rows = [];
        foreach ((array) ($d['affected'] ?? []) as $a) {
            $eco = self::ecosystem((string) ($a['package']['ecosystem'] ?? ''));
            $src = (string) ($a['package']['name'] ?? '');
            if ($eco === null || !isset($keep[$eco[0]]) || $src === '' || strlen($src) > 255) {
                continue;
            }
            $introduced = '0';
            $fixed = null;
            foreach ((array) ($a['ranges'][0]['events'] ?? []) as $ev) {
                if (isset($ev['introduced'])) {
                    $introduced = (string) $ev['introduced'];
                }
                if (isset($ev['fixed'])) {
                    $fixed = (string) $ev['fixed'];
                }
            }
            $k = $eco[0] . '|' . $src;
            $rows[$k] ??= ['release' => $eco[0], 'source' => $src, 'introduced' => $introduced, 'fixed' => null, 'pro_fixed' => null];
            if ($eco[1]) {
                $rows[$k]['pro_fixed'] = $fixed;
            } else {
                $rows[$k]['introduced'] = $introduced;
                $rows[$k]['fixed'] = $fixed;
            }
        }
        if ($rows === []) {
            return null;
        }
        $priority = 'unknown';
        $best = null;
        $vector = null;
        foreach ((array) ($d['severity'] ?? []) as $s) {
            if (($s['type'] ?? '') === 'Ubuntu' && in_array($s['score'] ?? '', self::PRIORITIES, true)) {
                $priority = $s['score'];
            } elseif (($s['type'] ?? '') === 'CVSS_V3' && is_string($s['score'] ?? null)) {
                $score = self::cvss3((string) $s['score']);
                if ($score !== null && ($best === null || ($s['source'] ?? '') === 'NVD' || $score > $best)) {
                    [$best, $vector] = [$score, $s['score']];
                }
            }
        }
        $summary = trim((string) ($d['summary'] ?? ''));
        if ($summary === '') {
            $summary = trim(strtok((string) ($d['details'] ?? ''), "\n") ?: '');
        }
        $ts = fn($v) => is_string($v) && strtotime($v) !== false ? gmdate('Y-m-d H:i:s', strtotime($v)) : null;
        return [['id' => $id, 'summary' => mb_substr($summary, 0, 500), 'priority' => $priority, 'cvss' => $best, 'vector' => $vector,
                 'published' => $ts($d['published'] ?? null), 'modified' => $ts($d['modified'] ?? null)], array_values($rows)];
    }

    public static function noticeRows(array $d, array $keep): array
    {
        $usn = (string) ($d['id'] ?? '');
        $published = is_string($d['published'] ?? null) && strtotime($d['published']) !== false ? gmdate('Y-m-d H:i:s', strtotime($d['published'])) : null;
        if (!preg_match('/^USN-\d+-\d+$/', $usn) || $published === null) {
            return [];
        }
        $cves = [];
        foreach ((array) ($d['upstream'] ?? []) as $u) {
            $c = preg_replace('/^UBUNTU-/', '', (string) $u);
            if (preg_match('/^CVE-\d{4}-\d{4,}$/', $c)) {
                $cves[] = $c;
            }
        }
        $out = [];
        foreach ((array) ($d['affected'] ?? []) as $a) {
            $eco = self::ecosystem((string) ($a['package']['ecosystem'] ?? ''));
            $src = (string) ($a['package']['name'] ?? '');
            if ($eco === null || $eco[1] || !isset($keep[$eco[0]]) || $src === '') {
                continue;
            }
            foreach ($cves as $c) {
                $out[] = [$usn, $c, $eco[0], mb_substr($src, 0, 255), $published];
            }
        }
        return $out;
    }

    private function flushCves(array &$batch, string $now): void
    {
        if ($batch === []) {
            return;
        }
        $this->db->beginTransaction();
        $adv = $this->db->prepare('INSERT INTO advisories (id, summary, priority, cvss, cvss_vector, published, modified, first_imported_at, imported_at)
                                   VALUES (?,?,?,?,?,?,?,?,?)
                                   ON DUPLICATE KEY UPDATE summary = VALUES(summary), priority = VALUES(priority), cvss = VALUES(cvss),
                                     cvss_vector = VALUES(cvss_vector), published = VALUES(published), modified = VALUES(modified), imported_at = VALUES(imported_at)');
        $ids = [];
        foreach ($batch as [$a, $rows]) {
            $adv->execute([$a['id'], $a['summary'], $a['priority'], $a['cvss'], $a['vector'], $a['published'], $a['modified'], $now, $now]);
            $ids[] = $a['id'];
        }
        $this->db->prepare('DELETE FROM advisory_packages WHERE advisory_id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')')->execute($ids);
        $vals = [];
        $args = [];
        foreach ($batch as [$a, $rows]) {
            foreach ($rows as $r) {
                $vals[] = '(?,?,?,?,?,?)';
                array_push($args, $r['release'], $r['source'], $a['id'], mb_substr($r['introduced'], 0, 255), $r['fixed'], $r['pro_fixed']);
                if (count($vals) >= 1000) {
                    $this->insertPackages($vals, $args);
                }
            }
        }
        $this->insertPackages($vals, $args);
        $this->db->commit();
        $batch = [];
    }

    private function insertPackages(array &$vals, array &$args): void
    {
        if ($vals !== []) {
            $this->db->prepare('INSERT IGNORE INTO advisory_packages (release_id, source, advisory_id, introduced, fixed, pro_fixed) VALUES ' . implode(',', $vals))
                ->execute($args);
        }
        $vals = [];
        $args = [];
    }

    private function flushNotices(array &$rows): void
    {
        foreach (array_chunk($rows, 1000) as $chunk) {
            $this->db->prepare('INSERT IGNORE INTO advisory_notices (notice_id, advisory_id, release_id, source, published) VALUES '
                               . implode(',', array_fill(0, count($chunk), '(?,?,?,?,?)')))->execute(array_merge(...$chunk));
        }
        $rows = [];
    }

    /** The CVSS v3 base score of a vector, as the specification computes it. */
    public static function cvss3(string $vector): ?float
    {
        if (!preg_match('#^CVSS:3\.[01]/#', $vector)) {
            return null;
        }
        $m = [];
        foreach (explode('/', substr($vector, 9)) as $kv) {
            [$k, $v] = array_pad(explode(':', $kv, 2), 2, '');
            $m[$k] = $v;
        }
        $w = [
            'AV' => ['N' => 0.85, 'A' => 0.62, 'L' => 0.55, 'P' => 0.2], 'AC' => ['L' => 0.77, 'H' => 0.44],
            'UI' => ['N' => 0.85, 'R' => 0.62], 'C' => ['H' => 0.56, 'L' => 0.22, 'N' => 0], 'I' => ['H' => 0.56, 'L' => 0.22, 'N' => 0],
            'A' => ['H' => 0.56, 'L' => 0.22, 'N' => 0],
        ];
        foreach (['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'] as $k) {
            if (!isset($m[$k])) {
                return null;
            }
        }
        $changed = $m['S'] === 'C';
        $pr = ['N' => 0.85, 'L' => $changed ? 0.68 : 0.62, 'H' => $changed ? 0.5 : 0.27][$m['PR']] ?? null;
        $av = $w['AV'][$m['AV']] ?? null;
        $ac = $w['AC'][$m['AC']] ?? null;
        $ui = $w['UI'][$m['UI']] ?? null;
        $c = $w['C'][$m['C']] ?? null;
        $i = $w['I'][$m['I']] ?? null;
        $a = $w['A'][$m['A']] ?? null;
        if (in_array(null, [$pr, $av, $ac, $ui, $c, $i, $a], true)) {
            return null;
        }
        $iss = 1 - (1 - $c) * (1 - $i) * (1 - $a);
        $impact = $changed ? 7.52 * ($iss - 0.029) - 3.25 * (($iss - 0.02) ** 15) : 6.42 * $iss;
        if ($impact <= 0) {
            return 0.0;
        }
        $expl = 8.22 * $av * $ac * $pr * $ui;
        $base = $changed ? min(1.08 * ($impact + $expl), 10) : min($impact + $expl, 10);
        // Round up to one decimal place, avoiding floating-point error.
        $int = (int) round($base * 100000);
        return $int % 10000 === 0 ? $int / 100000.0 : (floor($int / 10000) + 1) / 10.0;
    }

    // ------------------------------------------------------------ KEV, EPSS

    private function kev(bool $force): ?int
    {
        $path = $this->fetch('kev', self::location('kev'), $force, '.json') ?? $this->cached('kev', '.json');
        if ($path === null) {
            return null;
        }
        $j = json_decode((string) file_get_contents($path), true);
        if (!is_array($j['vulnerabilities'] ?? null)) {
            throw new \RuntimeException('not the known exploited vulnerabilities catalogue');
        }
        $now = Util::sql();
        $ids = [];
        $this->db->beginTransaction();
        $up = $this->db->prepare('UPDATE advisories SET kev_flagged_at = IF(kev = 0, ?, kev_flagged_at), kev = 1, kev_added = ?, kev_ransomware = ? WHERE id = ?');
        foreach ($j['vulnerabilities'] as $v) {
            $id = (string) ($v['cveID'] ?? '');
            if (!preg_match('/^CVE-\d{4}-\d{4,}$/', $id)) {
                continue;
            }
            $added = preg_match('/^\d{4}-\d\d-\d\d$/', (string) ($v['dateAdded'] ?? '')) ? $v['dateAdded'] : null;
            $up->execute([$now, $added, ($v['knownRansomwareCampaignUse'] ?? '') === 'Known' ? 1 : 0, $id]);
            $ids[] = $id;
        }
        if ($ids !== []) {
            $this->db->prepare('UPDATE advisories SET kev = 0 WHERE kev = 1 AND id NOT IN (' . implode(',', array_fill(0, count($ids), '?')) . ')')->execute($ids);
        }
        $this->db->commit();
        $this->state('kev', ['imported_at' => Util::sql(), 'status' => 'ok', 'detail' => null, 'records' => count($ids)]);
        return count($ids);
    }

    private function epss(bool $force): ?int
    {
        $path = $this->fetch('epss', self::location('epss'), $force, '.csv.gz') ?? $this->cached('epss', '.csv.gz');
        if ($path === null) {
            return null;
        }
        $known = array_flip($this->db->query('SELECT id FROM advisories')->fetchAll(PDO::FETCH_COLUMN));
        $gz = gzopen($path, 'rb');
        if ($gz === false) {
            throw new \RuntimeException('cannot open the EPSS file');
        }
        $now = Util::sql();
        $rows = [];
        $n = 0;
        $flush = function () use (&$rows, $now) {
            if ($rows === []) {
                return;
            }
            $args = [];
            foreach ($rows as $r) {
                array_push($args, $r[0], $r[1], $r[2], $now, $now);
            }
            $this->db->prepare('INSERT INTO advisories (id, epss, epss_percentile, first_imported_at, imported_at) VALUES '
                               . implode(',', array_fill(0, count($rows), '(?,?,?,?,?)'))
                               . ' ON DUPLICATE KEY UPDATE epss = VALUES(epss), epss_percentile = VALUES(epss_percentile)')->execute($args);
            $rows = [];
        };
        $this->db->beginTransaction();
        while (($line = gzgets($gz, 4096)) !== false) {
            $f = str_getcsv(trim($line), ',', '"', '');
            if (count($f) < 3 || !isset($known[$f[0]]) || !is_numeric($f[1]) || !is_numeric($f[2])) {
                continue;
            }
            $rows[] = [$f[0], round((float) $f[1], 5), round((float) $f[2], 5)];
            $n++;
            if (count($rows) >= 1000) {
                $flush();
            }
        }
        $flush();
        $this->db->commit();
        gzclose($gz);
        $this->state('epss', ['imported_at' => Util::sql(), 'status' => 'ok', 'detail' => null, 'records' => $n]);
        return $n;
    }

    // ------------------------------------------------------------ lifecycle

    private function lifecycle(): ?int
    {
        $loc = self::location('lifecycle');
        if (str_starts_with($loc, '/')) {
            $n = $this->importLifecycle($loc, false);
            $this->state('lifecycle', ['fetched_at' => Util::sql(), 'imported_at' => Util::sql(), 'status' => 'ok', 'detail' => null, 'records' => $n]);
            return $n;
        }
        $prev = $this->feed('lifecycle');
        if ($prev['imported_at'] !== null && time() - strtotime((string) $prev['imported_at'] . ' UTC') < 86400) {
            return null;
        }
        $products = [];
        foreach (self::PRODUCTS as $p) {
            $path = $this->fetch('lifecycle-' . $p, rtrim($loc, '/') . '/' . $p . '.json', true, '.json');
            $j = $path === null ? null : json_decode((string) file_get_contents($path), true);
            if (!is_array($j)) {
                throw new \RuntimeException("no lifecycle data for {$p}");
            }
            $products[$p] = array_map(fn($c) => ['cycle' => (string) ($c['cycle'] ?? ''), 'eol' => is_string($c['eol'] ?? null) ? $c['eol'] : null,
                                                  'latest' => (string) ($c['latest'] ?? '')], $j);
        }
        $n = $this->storeLifecycle($products);
        $this->state('lifecycle', ['fetched_at' => Util::sql(), 'imported_at' => Util::sql(), 'status' => 'ok', 'detail' => null, 'records' => $n]);
        return $n;
    }

    /** A file in the bundled form: {"products": {"ubuntu": [{"cycle", "eol", "latest"}]}}. */
    private function importLifecycle(string $path, bool $bundled): int
    {
        $j = json_decode((string) @file_get_contents($path), true);
        if (!is_array($j['products'] ?? null)) {
            throw new \RuntimeException("{$path} is not lifecycle data");
        }
        return $this->storeLifecycle($j['products']);
    }

    private function storeLifecycle(array $products): int
    {
        $now = Util::sql();
        $st = $this->db->prepare('INSERT INTO lifecycle (product, cycle, eol, latest, updated_at) VALUES (?,?,?,?,?)
                                  ON DUPLICATE KEY UPDATE eol = VALUES(eol), latest = VALUES(latest), updated_at = VALUES(updated_at)');
        $n = 0;
        foreach ($products as $p => $cycles) {
            if (!in_array($p, self::PRODUCTS, true) || !is_array($cycles)) {
                continue;
            }
            foreach ($cycles as $c) {
                $cycle = (string) ($c['cycle'] ?? '');
                if ($cycle === '' || strlen($cycle) > 16) {
                    continue;
                }
                $eol = is_string($c['eol'] ?? null) && preg_match('/^\d{4}-\d\d-\d\d$/', $c['eol']) ? $c['eol'] : null;
                $st->execute([$p, $cycle, $eol, mb_substr((string) ($c['latest'] ?? ''), 0, 32), $now]);
                $n++;
            }
        }
        return $n;
    }
}
