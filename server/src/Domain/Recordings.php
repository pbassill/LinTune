<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\Config;
use LinTune\Core\HttpError;
use LinTune\Core\Util;
use PDO;

/**
 * Recording of sessions on chosen groups of systems. A tenant chooses the
 * system groups whose systems send what is done through sudo to LinTune's
 * recorder, sudo's own log server, as it happens: the output of every
 * command, and the keystrokes too if chosen. The recorder accepts only
 * systems with a certificate from LinTune's authority. The worker takes each
 * completed session in, without the environment of the person or the
 * command, and removes the recorder's copy; the console plays it back to
 * administrators allowed to see recordings, and records each viewing.
 */
final class Recordings
{
    public const AGENT_MIN = '0.20.0';
    /** The largest recording taken in, compressed as the recorder keeps it. */
    public const MAX_BYTES = 32 * 1024 * 1024;
    /** A session the recorder never finished is taken in after this long. */
    public const STALE_SECONDS = 86400;
    /** The most output the player is given. */
    public const PLAYER_BYTES = 8 * 1024 * 1024;
    private const STREAMS = [0 => 'stdin', 1 => 'stdout', 2 => 'stderr', 3 => 'ttyin', 4 => 'ttyout', 6 => 'ttyout'];

    public function __construct(private PDO $db, private string $tenantId)
    {
    }

    public static function agentSupports(?string $v): bool
    {
        return $v !== null && $v !== '' && version_compare($v, self::AGENT_MIN, '>=');
    }

    /** The recorder's name and port, as agents reach it, from common.php. */
    public static function recorder(): ?string
    {
        $r = (string) Config::get('recorder', '');
        return preg_match('/^[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*:[0-9]{1,5}$/', $r) && strlen($r) <= 260 ? $r : null;
    }

    public static function retentionDays(): int
    {
        return max(1, min(3650, (int) Config::get('recording_retention_days', 365)));
    }

    // ------------------------------------------------------------ settings

    /** The groups recorded, with how many systems each holds. */
    public function groups(): array
    {
        $st = $this->db->prepare('SELECT r.system_group_id, r.record_input, r.strict, r.created_by_name, r.created_at, g.name,
                                         (SELECT COUNT(*) FROM group_members m WHERE m.group_id = g.id) AS systems
                                    FROM recording_groups r JOIN system_groups g ON g.id = r.system_group_id AND g.tenant_id = r.tenant_id
                                   WHERE r.tenant_id = ? ORDER BY g.name');
        $st->execute([$this->tenantId]);
        return $st->fetchAll();
    }

    /** The tenant's system groups, for choosing. */
    public function allGroups(): array
    {
        $st = $this->db->prepare('SELECT id, name, kind FROM system_groups WHERE tenant_id = ? ORDER BY name');
        $st->execute([$this->tenantId]);
        return $st->fetchAll();
    }

    public function record(array $actor, string $groupId, bool $input, bool $strict, string $ip): void
    {
        $st = $this->db->prepare('SELECT name FROM system_groups WHERE id = ? AND tenant_id = ?');
        $st->execute([$groupId, $this->tenantId]);
        $name = $st->fetchColumn();
        if ($name === false) {
            throw new HttpError(400, 'Choose a system group.');
        }
        $this->db->prepare('INSERT INTO recording_groups (tenant_id, system_group_id, record_input, strict, created_by, created_by_name, created_at) VALUES (?,?,?,?,?,?,?)
                            ON DUPLICATE KEY UPDATE record_input = VALUES(record_input), strict = VALUES(strict)')
            ->execute([$this->tenantId, $groupId, (int) $input, (int) $strict, $actor['id'], $actor['username'], Util::sql()]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'recording.enabled', 'system_group', $groupId,
            ['group' => $name, 'keystrokes' => $input, 'strict' => $strict], $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    public function stop(array $actor, string $groupId, string $ip): void
    {
        $st = $this->db->prepare('DELETE FROM recording_groups WHERE tenant_id = ? AND system_group_id = ?');
        $st->execute([$this->tenantId, $groupId]);
        if ($st->rowCount() > 0) {
            Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'recording.disabled', 'system_group', $groupId, [], $ip);
            Identity::touch($this->db, $this->tenantId);
        }
    }

    // ------------------------------------------------------------ manifests

    public static function load(PDO $db, string $tenantId): array
    {
        $st = $db->prepare('SELECT system_group_id, record_input, strict FROM recording_groups WHERE tenant_id = ?');
        $st->execute([$tenantId]);
        return $st->fetchAll();
    }

    /**
     * The recording a system is given: if any of its groups is recorded,
     * with keystrokes if any asks for them, and strict if any is.
     */
    public static function build(array $rows, array $groupIds, ?string $recorder): array
    {
        if ($recorder === null) {
            return [];
        }
        $on = false;
        $input = false;
        $strict = false;
        foreach ($rows as $r) {
            if (in_array($r['system_group_id'], $groupIds, true)) {
                $on = true;
                $input = $input || (int) $r['record_input'] === 1;
                $strict = $strict || (int) $r['strict'] === 1;
            }
        }
        return $on ? [['kind' => 'session_recording', 'id' => 'sudo', 'spec' => ['server' => $recorder, 'input' => $input, 'strict' => $strict]]] : [];
    }

    // ------------------------------------------------------------ reading

    public function list(?string $systemId = null, int $limit = 100, int $offset = 0): array
    {
        $st = $this->db->prepare('SELECT r.id, r.system_id, r.hostname, r.submit_user, r.run_user, r.command, r.started_at, r.duration_ms, r.exit_value,
                                         r.has_input, r.complete, r.size_bytes, s.hostname AS system_hostname
                                    FROM session_recordings r JOIN systems s ON s.id = r.system_id
                                   WHERE r.tenant_id = ?' . ($systemId !== null ? ' AND r.system_id = ?' : '') . '
                                   ORDER BY r.started_at DESC LIMIT ' . max(1, min($limit, 500)) . ' OFFSET ' . max(0, $offset));
        $st->execute($systemId !== null ? [$this->tenantId, $systemId] : [$this->tenantId]);
        return $st->fetchAll();
    }

    public function count(?string $systemId = null): int
    {
        $st = $this->db->prepare('SELECT COUNT(*) FROM session_recordings WHERE tenant_id = ?' . ($systemId !== null ? ' AND system_id = ?' : ''));
        $st->execute($systemId !== null ? [$this->tenantId, $systemId] : [$this->tenantId]);
        return (int) $st->fetchColumn();
    }

    /** One recording, with its data; viewing it is recorded in the audit log. */
    public function open(array $actor, string $id, string $ip, string $how = 'viewed'): array
    {
        $st = $this->db->prepare('SELECT r.*, s.hostname AS system_hostname FROM session_recordings r JOIN systems s ON s.id = r.system_id WHERE r.id = ? AND r.tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        $r = $st->fetch();
        if (!$r) {
            throw new HttpError(404, 'No such recording.');
        }
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'recording.' . $how, 'system', $r['system_id'],
            ['recording' => $id, 'user' => $r['submit_user'], 'command' => mb_substr($r['command'], 0, 200)], $ip);
        return $r;
    }

    public static function duration(?int $ms): string
    {
        if ($ms === null) {
            return '';
        }
        $s = intdiv($ms, 1000);
        return $s < 60 ? max(1, $s) . ' s' : ($s < 3600 ? intdiv($s, 60) . ' min ' . ($s % 60) . ' s' : intdiv($s, 3600) . ' h ' . intdiv($s % 3600, 60) . ' min');
    }

    // ------------------------------------------------------------ playing

    /**
     * What the player shows: the terminal's size, and the output in order,
     * each piece with its time from the start, in seconds, and its bytes in
     * base64; the keystrokes, if recorded, as text; and whether the output
     * was cut short for the player.
     */
    public static function playback(string $data): array
    {
        $files = self::untar(gzdecode($data) ?: '');
        $read = function (string $name) use ($files): string {
            $raw = $files['session/' . $name] ?? '';
            if ($raw === '') {
                return '';
            }
            return str_starts_with($raw, "\x1f\x8b") ? (gzdecode($raw) ?: '') : $raw;
        };
        $streams = [];
        foreach (array_unique(self::STREAMS) as $n) {
            $streams[$n] = $read($n);
        }
        $pos = array_fill_keys(array_keys($streams), 0);
        $meta = json_decode($files['session/log.json'] ?? '', true) ?: [];
        $out = ['lines' => (int) ($meta['lines'] ?? 24), 'cols' => (int) ($meta['columns'] ?? 80), 'events' => [], 'keys' => '', 'truncated' => false];
        $t = 0.0;
        $bytes = 0;
        foreach (explode("\n", $read('timing')) as $line) {
            $f = preg_split('/\s+/', trim($line));
            if (count($f) < 3 || !ctype_digit($f[0]) || !is_numeric($f[1])) {
                continue;
            }
            $type = (int) $f[0];
            $t += (float) $f[1];
            if ($type === 5) {
                $out['events'][] = ['t' => round($t, 3), 'size' => [(int) $f[2], (int) ($f[3] ?? 80)]];
                continue;
            }
            if (!isset(self::STREAMS[$type])) {
                continue;
            }
            $name = self::STREAMS[$type];
            $len = max(0, (int) $f[2]);
            $chunk = substr($streams[$name], $pos[$name], $len);
            $pos[$name] += $len;
            if ($type === 0 || $type === 3) {
                $out['keys'] .= $chunk;
                continue;
            }
            if ($bytes + strlen($chunk) > self::PLAYER_BYTES) {
                $out['truncated'] = true;
                break;
            }
            $bytes += strlen($chunk);
            $out['events'][] = ['t' => round($t, 3), 'o' => base64_encode($chunk)];
        }
        $out['keys'] = self::keystrokes($out['keys']);
        return $out;
    }

    /** The output as plain text, for reading and searching. */
    public static function transcript(array $playback): string
    {
        $raw = '';
        foreach ($playback['events'] as $e) {
            if (isset($e['o'])) {
                $raw .= base64_decode($e['o']);
            }
        }
        return self::plain($raw);
    }

    /** Terminal output as plain text: control sequences removed, carriage returns and backspaces applied. */
    public static function plain(string $raw): string
    {
        $s = preg_replace('/\x1b\][^\x07\x1b]*(\x07|\x1b\\\\)?|\x1b\[[0-?]*[ -\/]*[@-~]|\x1b[PX^_][^\x1b]*\x1b\\\\|\x1b[()][0-9A-Za-z]|\x1b[@-Z\\\\-_=>78]/', '', $raw) ?? '';
        $s = str_replace("\r\n", "\n", $s);
        $lines = [];
        foreach (explode("\n", $s) as $line) {
            if (str_contains($line, "\r")) {
                $parts = explode("\r", $line);
                $cur = '';
                foreach ($parts as $p) {
                    $cur = $p . (string) substr($cur, strlen($p));
                }
                $line = $cur;
            }
            while (($i = strpos($line, "\x08")) !== false) {
                $line = ($i > 0 ? substr($line, 0, $i - 1) : '') . substr($line, $i + 1);
            }
            $lines[] = preg_replace('/[\x00-\x08\x0b-\x1f\x7f]/', '', $line) ?? '';
        }
        $text = implode("\n", $lines);
        return mb_check_encoding($text, 'UTF-8') ? $text : mb_convert_encoding($text, 'UTF-8', 'UTF-8');
    }

    /** Keystrokes as text: each Enter ends a line; other control keys are shown by name. */
    private static function keystrokes(string $raw): string
    {
        $s = strtr($raw, ["\r" => "\n", "\x7f" => '⌫', "\x08" => '⌫', "\t" => '⇥', "\x03" => '^C', "\x04" => '^D', "\x1b" => '⎋']);
        $s = preg_replace('/[\x00-\x09\x0b-\x1f]/', '', $s) ?? '';
        return mb_check_encoding($s, 'UTF-8') ? $s : mb_convert_encoding($s, 'UTF-8', 'UTF-8');
    }

    // ------------------------------------------------------------ worker

    /** The recorder's directory, which the worker reads and empties. */
    public static function directory(): string
    {
        return rtrim((string) Config::get('recordings_dir', '/var/lib/lintune-recorder/io'), '/');
    }

    /**
     * Takes in each session the recorder has finished, and each it never
     * finished after a day. Returns the number taken in.
     */
    public static function import(PDO $db, ?string $dir = null, ?int $now = null): int
    {
        $dir ??= self::directory();
        $now ??= time();
        if (!is_dir($dir)) {
            return 0;
        }
        $n = 0;
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS | \FilesystemIterator::CURRENT_AS_PATHNAME));
        $sessions = [];
        foreach ($it as $path) {
            if (basename((string) $path) === 'log.json' && !str_starts_with(substr((string) $path, strlen($dir)), '/unmatched/')) {
                $sessions[] = dirname((string) $path);
            }
        }
        sort($sessions);
        foreach (array_slice($sessions, 0, 200) as $session) {
            try {
                $n += self::importOne($db, $dir, $session, $now) ? 1 : 0;
            } catch (\Throwable $t) {
                error_log('lintune: recording ' . $session . ' was not taken in: ' . $t->getMessage());
            }
        }
        return $n;
    }

    private static function importOne(PDO $db, string $base, string $session, int $now): bool
    {
        $timing = $session . '/timing';
        clearstatcache(true, $timing);
        $mode = @fileperms($timing);
        if ($mode === false) {
            return false;
        }
        $complete = ($mode & 0222) === 0;
        if (!$complete && $now - (int) filemtime($timing) < self::STALE_SECONDS) {
            return false;
        }
        $meta = json_decode((string) file_get_contents($session . '/log.json'), true);
        if (!is_array($meta)) {
            return false;
        }
        $source = substr($session, strlen($base));
        $st = $db->prepare('SELECT 1 FROM session_recordings WHERE source = ?');
        $st->execute([$source]);
        if ($st->fetchColumn() !== false) {
            self::remove($session, $base);
            return false;
        }
        $host = (string) ($meta['submithost'] ?? '');
        $st = $db->prepare("SELECT id, tenant_id, class FROM systems WHERE hostname = ? AND status = 'active'");
        $st->execute([$host]);
        $systems = $st->fetchAll();
        $named = count($systems);
        if ($named > 1) {
            // Names are not unique: the session is from the one among them
            // that is recorded.
            $systems = array_values(array_filter($systems, function (array $s) use ($db): bool {
                $groups = Identity::systemGroupsOf($db, $s['tenant_id'], $s['id'], (string) $s['class']);
                return array_intersect($groups, array_column(self::load($db, $s['tenant_id']), 'system_group_id')) !== [];
            }));
        }
        if (count($systems) !== 1) {
            // A name no system has, or more than one: kept aside for an
            // administrator of the server to look at.
            $aside = $base . '/unmatched' . $source;
            @mkdir(dirname($aside), 0770, true);
            @rename($session, $aside);
            error_log('lintune: a recording from ' . $host . ' could not be placed on one system (' . $named . ' active with that name, '
                . count($systems) . ' of them recorded) and was kept aside in ' . $aside);
            return false;
        }
        // The environment is left out: it can hold anything.
        unset($meta['runenv'], $meta['submitenv']);
        $files = ['log.json' => json_encode($meta, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n"];
        $size = 0;
        $input = false;
        foreach (['log', 'timing', 'ttyout', 'ttyin', 'stdout', 'stderr', 'stdin'] as $f) {
            if (is_file($session . '/' . $f)) {
                $size += (int) filesize($session . '/' . $f);
                if ($size > self::MAX_BYTES) {
                    error_log('lintune: a recording from ' . $host . ' is larger than ' . self::MAX_BYTES . ' bytes and was left with the recorder at ' . $session);
                    return false;
                }
                $files[$f] = (string) file_get_contents($session . '/' . $f);
                if (($f === 'ttyin' || $f === 'stdin') && strlen(str_starts_with($files[$f], "\x1f\x8b") ? (string) gzdecode($files[$f]) : $files[$f]) > 0) {
                    $input = true;
                }
            }
        }
        $argv = array_map('strval', (array) ($meta['runargv'] ?? []));
        $command = (string) ($meta['command'] ?? '');
        if (count($argv) > 1) {
            $command .= ' ' . implode(' ', array_slice($argv, 1));
        }
        $started = (int) ($meta['timestamp']['seconds'] ?? $now);
        $ms = isset($meta['run_time']) ? (int) ($meta['run_time']['seconds'] ?? 0) * 1000 + intdiv((int) ($meta['run_time']['nanoseconds'] ?? 0), 1000000) : null;
        $clean = fn($v, int $max) => mb_substr(preg_replace('/[\x00-\x1f\x7f]/', ' ', mb_convert_encoding((string) $v, 'UTF-8', 'UTF-8')) ?? '', 0, $max);
        $db->prepare('INSERT INTO session_recordings (id, tenant_id, system_id, hostname, submit_user, run_user, command, cwd, tty, started_at, duration_ms, exit_value,
                        term_lines, term_cols, has_input, complete, size_bytes, data, source, imported_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
            ->execute([Util::uuid(), $systems[0]['tenant_id'], $systems[0]['id'], $clean($host, 255), $clean($meta['submituser'] ?? '', 64), $clean($meta['runuser'] ?? '', 64),
                $clean($command, 2000), $clean($meta['runcwd'] ?? ($meta['submitcwd'] ?? ''), 500), $clean($meta['ttyname'] ?? '', 100),
                Util::sql((new \DateTimeImmutable('@' . $started))), $ms, isset($meta['exit_value']) ? (int) $meta['exit_value'] : null,
                max(1, min(1000, (int) ($meta['lines'] ?? 24))), max(1, min(1000, (int) ($meta['columns'] ?? 80))), (int) $input, (int) $complete, $size,
                gzencode(self::tar($files), 6), $source, Util::sql()]);
        self::remove($session, $base);
        return true;
    }

    /** Removes the recordings past their time. */
    public static function expire(PDO $db, ?int $days = null): int
    {
        $st = $db->prepare('DELETE FROM session_recordings WHERE started_at < ?');
        $st->execute([Util::sql(Util::now()->modify('-' . ($days ?? self::retentionDays()) . ' days'))]);
        return $st->rowCount();
    }

    /** Removes a session's files, and the directories above it left empty, up to the recorder's. */
    private static function remove(string $session, string $base): void
    {
        foreach (scandir($session) ?: [] as $f) {
            if ($f !== '.' && $f !== '..' && is_file($session . '/' . $f)) {
                @unlink($session . '/' . $f);
            }
        }
        for ($d = $session; strlen($d) > strlen($base) && str_starts_with($d, $base . '/'); $d = dirname($d)) {
            if (count(scandir($d) ?: []) > 2 || !@rmdir($d)) {
                break;
            }
        }
    }

    // ------------------------------------------------------------ tar

    /** A ustar archive of the files, under session/, as sudoreplay reads them once unpacked. */
    public static function tar(array $files): string
    {
        $out = '';
        foreach ($files as $name => $data) {
            $h = str_pad('session/' . $name, 100, "\0") . str_pad('0000640', 8, "\0") . str_pad('0000000', 8, "\0") . str_pad('0000000', 8, "\0")
                . str_pad(sprintf('%011o', strlen($data)), 12, "\0") . str_pad(sprintf('%011o', 0), 12, "\0") . '        ' . '0'
                . str_repeat("\0", 100) . "ustar\0" . '00' . str_repeat("\0", 32) . str_repeat("\0", 32) . str_repeat("\0", 8) . str_repeat("\0", 8) . str_repeat("\0", 155);
            $h = str_pad($h, 512, "\0");
            $sum = 0;
            for ($i = 0; $i < 512; $i++) {
                $sum += ord($h[$i]);
            }
            $h = substr_replace($h, sprintf('%06o', $sum) . "\0 ", 148, 8);
            $out .= $h . $data . str_repeat("\0", (512 - strlen($data) % 512) % 512);
        }
        return $out . str_repeat("\0", 1024);
    }

    /** Reads a ustar archive made by tar(). */
    public static function untar(string $tar): array
    {
        $files = [];
        $off = 0;
        while ($off + 512 <= strlen($tar)) {
            $h = substr($tar, $off, 512);
            if (trim($h, "\0") === '') {
                break;
            }
            $name = rtrim(substr($h, 0, 100), "\0");
            $size = octdec(rtrim(substr($h, 124, 12), "\0 "));
            $files[$name] = substr($tar, $off + 512, (int) $size);
            $off += 512 + (int) (ceil($size / 512) * 512);
        }
        return $files;
    }
}
