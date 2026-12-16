<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\HttpError;
use LinTune\Core\Util;
use PDO;

/**
 * What people find set up for them when they sign in to a workstation.
 *
 * A session profile names the organisation's mail service, from which each
 * person's account in Thunderbird is made with their own address and name
 * from the directory, and the network shares offered to each person, which
 * they reach with their own credentials, kept in their own keyring. It also
 * holds login and logout scripts, which run as the person: a script is sent
 * to workstations only once the tenant has switched scripts on and a second
 * administrator has approved the revision. Profiles are assigned to every
 * workstation of the tenant or to system groups. A helper running as each
 * person applies their part at login and logout, and reports what it did.
 */
final class Sessions
{
    public const AGENT_MIN = '0.21.0';
    public const SECURITY = ['ssl' => 'SSL/TLS', 'starttls' => 'STARTTLS'];
    public const LOGIN = ['email' => 'Their email address', 'username' => 'Their account name'];
    public const INTERPRETERS = ['/bin/sh', '/bin/bash'];
    public const MAX_SHARES = 30;
    public const MAX_SCRIPT = 16384;
    public const RUNS_KEPT_DAYS = 90;
    private const HOST = '/^[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*$/';
    private const SHARE_URL = '#^(smb|davs|nfs)://[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*(:[0-9]{1,5})?(/[A-Za-z0-9._~%!$&()*+,;=:-]{1,200})*/?$#';
    private const SHARE_NAME = '/^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,59}$/';
    private const SCRIPT_NAME = '/^[A-Za-z0-9][A-Za-z0-9 ._-]{0,59}$/';
    private const EMAIL = '/^[A-Za-z0-9.!#$%&\'*+\/=?^_{|}~-]{1,64}@[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))+$/';

    public function __construct(private PDO $db, private string $tenantId)
    {
    }

    public static function agentSupports(?string $v): bool
    {
        return $v !== null && $v !== '' && version_compare($v, self::AGENT_MIN, '>=');
    }

    // ------------------------------------------------------------ checks

    /** A share, as "Name = address", checked as the agent checks it. Returns [share, error]. */
    public static function checkShare(string $name, string $url): array
    {
        $name = trim($name);
        $url = trim($url);
        if (!preg_match(self::SHARE_NAME, $name)) {
            return [null, 'A share\'s name is letters, digits, spaces and . _ ( ) -, at most 60 characters.'];
        }
        if (strlen($url) > 300 || !preg_match(self::SHARE_URL, $url) || str_contains($url, '..') || str_contains($url, '@')) {
            return [null, 'The share ' . $name . ' needs an smb://, davs:// or nfs:// address with a host name, and no user name or password in it; write spaces as %20.'];
        }
        return [['name' => $name, 'url' => $url], null];
    }

    /** Shares from a text box, one "Name = address" a line. Returns [shares, error]. */
    public static function parseShares(string $text): array
    {
        $shares = [];
        $seen = [];
        foreach (preg_split('/\R/', $text) ?: [] as $line) {
            if (trim($line) === '') {
                continue;
            }
            if (!str_contains($line, '=')) {
                return [[], 'Write each share as its name, an equals sign and its address, such as Finance = smb://files.example.org/finance.'];
            }
            [$name, $url] = array_map('trim', explode('=', $line, 2));
            [$share, $error] = self::checkShare($name, $url);
            if ($error !== null) {
                return [[], $error];
            }
            if (isset($seen[strtolower($share['name'])])) {
                return [[], 'The share ' . $share['name'] . ' is named twice.'];
            }
            $seen[strtolower($share['name'])] = true;
            $shares[] = $share;
        }
        if (count($shares) > self::MAX_SHARES) {
            return [[], 'A profile offers at most ' . self::MAX_SHARES . ' shares.'];
        }
        return [$shares, null];
    }

    /** The mail service's settings, or null if none are given. Returns [mail, error]. */
    public static function checkMail(array $in): array
    {
        $host = trim((string) ($in['imap_host'] ?? ''));
        if ($host === '' && trim((string) ($in['smtp_host'] ?? '')) === '') {
            return [null, null];
        }
        $m = ['label' => trim((string) ($in['mail_label'] ?? '')), 'imap_host' => $host, 'imap_port' => (int) ($in['imap_port'] ?? 0),
              'imap_security' => (string) ($in['imap_security'] ?? ''), 'smtp_host' => trim((string) ($in['smtp_host'] ?? '')),
              'smtp_port' => (int) ($in['smtp_port'] ?? 0), 'smtp_security' => (string) ($in['smtp_security'] ?? ''), 'login' => (string) ($in['mail_login'] ?? '')];
        return match (true) {
            $m['label'] === '' || strlen($m['label']) > 60 || preg_match('/[\x00-\x1f\x7f]/', $m['label']) === 1 => [null, 'Give the mail account a label of at most 60 characters (fewer where they are accented), which people see in Thunderbird.'],
            !preg_match(self::HOST, $m['imap_host']) || strlen($m['imap_host']) > 253 || !preg_match(self::HOST, $m['smtp_host']) || strlen($m['smtp_host']) > 253 => [null, 'The incoming and outgoing servers are host names.'],
            $m['imap_port'] < 1 || $m['imap_port'] > 65535 || $m['smtp_port'] < 1 || $m['smtp_port'] > 65535 => [null, 'The ports are from 1 to 65535.'],
            !isset(self::SECURITY[$m['imap_security']], self::SECURITY[$m['smtp_security']]) => [null, 'Each connection to the mail service is encrypted, with SSL/TLS or STARTTLS.'],
            !isset(self::LOGIN[$m['login']]) => [null, 'Choose what people sign in to the mail service with.'],
            default => [$m, null],
        };
    }

    public static function checkScript(array $in): array
    {
        $name = trim((string) ($in['name'] ?? ''));
        $body = str_replace("\r\n", "\n", (string) ($in['body'] ?? ''));
        $interp = (string) ($in['interpreter'] ?? '/bin/sh');
        $timeout = (int) ($in['timeout'] ?? 60);
        $phase = (string) ($in['phase'] ?? '');
        return match (true) {
            !in_array($phase, ['login', 'logout'], true) => [null, 'Choose whether the script runs at login or at logout.'],
            !preg_match(self::SCRIPT_NAME, $name) => [null, 'A script\'s name is letters, digits, spaces and . _ -, at most 60 characters.'],
            !in_array($interp, self::INTERPRETERS, true) => [null, 'Scripts run with /bin/sh or /bin/bash.'],
            trim($body) === '' || strlen($body) > self::MAX_SCRIPT || !mb_check_encoding($body, 'UTF-8') || str_contains($body, "\0") => [null, 'The script is text of at most 16 KiB.'],
            $timeout < 5 || $timeout > 600 => [null, 'The time limit is from 5 to 600 seconds.'],
            default => [['phase' => $phase, 'name' => $name, 'body' => $body, 'interpreter' => $interp, 'timeout' => $timeout], null],
        };
    }

    // ------------------------------------------------------------ profiles

    public function profiles(): array
    {
        $st = $this->db->prepare("SELECT p.*,
                (SELECT COUNT(*) FROM session_profile_assignments a WHERE a.profile_id = p.id) AS assigned,
                (SELECT COUNT(*) FROM session_scripts s WHERE s.profile_id = p.id AND s.state = 'pending') AS pending,
                (SELECT COUNT(DISTINCT s.phase, s.name) FROM session_scripts s WHERE s.profile_id = p.id AND s.state = 'approved') AS scripts
              FROM session_profiles p WHERE p.tenant_id = ? ORDER BY p.name");
        $st->execute([$this->tenantId]);
        return array_map(fn($r) => $r + ['shares' => json_decode((string) $r['shares_json'], true) ?: []], $st->fetchAll());
    }

    public function profile(string $id): array
    {
        $st = $this->db->prepare('SELECT * FROM session_profiles WHERE id = ? AND tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        $p = $st->fetch();
        if (!$p) {
            throw new HttpError(404, 'No such session profile.');
        }
        $p['shares'] = json_decode((string) $p['shares_json'], true) ?: [];
        return $p;
    }

    /** Creates or saves a profile from the form. */
    public function save(array $actor, ?string $id, array $in, string $ip): string
    {
        $name = trim((string) ($in['name'] ?? ''));
        $desc = trim((string) ($in['description'] ?? ''));
        if ($name === '' || mb_strlen($name) > 80 || preg_match('/[\x00-\x1f\x7f]/', $name) || mb_strlen($desc) > 300 || preg_match('/[\x00-\x09\x0b-\x1f\x7f]/', $desc)) {
            throw new HttpError(400, 'Give the profile a name of at most 80 characters, and a description of at most 300.');
        }
        [$mail, $error] = self::checkMail($in);
        if ($error !== null) {
            throw new HttpError(400, $error);
        }
        [$shares, $error] = self::parseShares((string) ($in['shares'] ?? ''));
        if ($error !== null) {
            throw new HttpError(400, $error);
        }
        $now = Util::sql();
        $cols = [$name, $desc, $mail['label'] ?? null, $mail['imap_host'] ?? null, $mail['imap_port'] ?? null, $mail['imap_security'] ?? null,
                 $mail['smtp_host'] ?? null, $mail['smtp_port'] ?? null, $mail['smtp_security'] ?? null, $mail['login'] ?? null, Util::json($shares)];
        try {
            if ($id === null) {
                $id = Util::uuid();
                $this->db->prepare('INSERT INTO session_profiles (name, description, mail_label, imap_host, imap_port, imap_security, smtp_host, smtp_port, smtp_security, mail_login,
                                    shares_json, id, tenant_id, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
                    ->execute([...$cols, $id, $this->tenantId, $actor['id'], $now, $now]);
                $what = 'session_profile.created';
            } else {
                $this->profile($id);
                $this->db->prepare('UPDATE session_profiles SET name = ?, description = ?, mail_label = ?, imap_host = ?, imap_port = ?, imap_security = ?, smtp_host = ?, smtp_port = ?,
                                    smtp_security = ?, mail_login = ?, shares_json = ?, updated_at = ? WHERE id = ? AND tenant_id = ?')
                    ->execute([...$cols, $now, $id, $this->tenantId]);
                $what = 'session_profile.changed';
            }
        } catch (\PDOException $e) {
            if ($e->getCode() === '23000') {
                throw new HttpError(409, 'A session profile of that name exists.');
            }
            throw $e;
        }
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], $what, 'session_profile', $id,
            ['name' => $name, 'mail' => $mail !== null ? $mail['imap_host'] : null, 'shares' => array_column($shares, 'url')], $ip);
        Identity::touch($this->db, $this->tenantId);
        return $id;
    }

    public function delete(array $actor, string $id, string $ip): void
    {
        $p = $this->profile($id);
        $this->db->prepare('DELETE FROM session_profiles WHERE id = ? AND tenant_id = ?')->execute([$id, $this->tenantId]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'session_profile.deleted', 'session_profile', $id, ['name' => $p['name']], $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    public function assignments(string $profileId): array
    {
        $st = $this->db->prepare('SELECT a.*, g.name AS group_name FROM session_profile_assignments a LEFT JOIN system_groups g ON g.id = a.target_id
                                   WHERE a.profile_id = ? AND a.tenant_id = ? ORDER BY a.target_type DESC, g.name');
        $st->execute([$profileId, $this->tenantId]);
        return $st->fetchAll();
    }

    public function assign(array $actor, string $profileId, string $target, string $ip): void
    {
        $p = $this->profile($profileId);
        if ($target === 'tenant') {
            [$type, $tid] = ['tenant', null];
            $st = $this->db->prepare("SELECT 1 FROM session_profile_assignments WHERE profile_id = ? AND target_type = 'tenant'");
            $st->execute([$profileId]);
            if ($st->fetchColumn() !== false) {
                return;
            }
        } else {
            $st = $this->db->prepare('SELECT id FROM system_groups WHERE id = ? AND tenant_id = ?');
            $st->execute([$target, $this->tenantId]);
            if ($st->fetchColumn() === false) {
                throw new HttpError(400, 'Choose every workstation, or a system group.');
            }
            [$type, $tid] = ['group', $target];
        }
        $this->db->prepare('INSERT IGNORE INTO session_profile_assignments (id, tenant_id, profile_id, target_type, target_id, created_by, created_at) VALUES (?,?,?,?,?,?,?)')
            ->execute([Util::uuid(), $this->tenantId, $profileId, $type, $tid, $actor['id'], Util::sql()]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'session_profile.assigned', 'session_profile', $profileId,
            ['name' => $p['name'], 'to' => $type === 'tenant' ? 'every workstation' : $tid], $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    public function unassign(array $actor, string $assignmentId, string $ip): string
    {
        $st = $this->db->prepare('SELECT profile_id, target_type, target_id FROM session_profile_assignments WHERE id = ? AND tenant_id = ?');
        $st->execute([$assignmentId, $this->tenantId]);
        $a = $st->fetch();
        if (!$a) {
            throw new HttpError(404, 'No such assignment.');
        }
        $this->db->prepare('DELETE FROM session_profile_assignments WHERE id = ?')->execute([$assignmentId]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'session_profile.unassigned', 'session_profile', $a['profile_id'],
            ['from' => $a['target_type'] === 'tenant' ? 'every workstation' : $a['target_id']], $ip);
        Identity::touch($this->db, $this->tenantId);
        return $a['profile_id'];
    }

    // ------------------------------------------------------------- scripts

    public function scriptsEnabled(): bool
    {
        $st = $this->db->prepare('SELECT session_scripts_enabled FROM tenants WHERE id = ?');
        $st->execute([$this->tenantId]);
        return (int) $st->fetchColumn() === 1;
    }

    public function enableScripts(array $actor, bool $on, string $ip): void
    {
        $this->db->prepare('UPDATE tenants SET session_scripts_enabled = ? WHERE id = ?')->execute([(int) $on, $this->tenantId]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], $on ? 'session_scripts.enabled' : 'session_scripts.disabled', 'tenant', $this->tenantId, [], $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    /** Every revision of the profile's scripts, newest first within each script. */
    public function scripts(string $profileId): array
    {
        $st = $this->db->prepare('SELECT * FROM session_scripts WHERE profile_id = ? AND tenant_id = ? ORDER BY phase, name, revision DESC');
        $st->execute([$profileId, $this->tenantId]);
        $out = [];
        foreach ($st->fetchAll() as $r) {
            $out[$r['phase'] . '|' . $r['name']][] = $r;
        }
        return $out;
    }

    public function pendingCount(): int
    {
        $st = $this->db->prepare("SELECT COUNT(*) FROM session_scripts WHERE tenant_id = ? AND state = 'pending'");
        $st->execute([$this->tenantId]);
        return (int) $st->fetchColumn();
    }

    /** Proposes a new revision of a script, which waits for a second administrator. */
    public function propose(array $actor, string $profileId, array $in, string $ip): string
    {
        $this->profile($profileId);
        [$s, $error] = self::checkScript($in);
        if ($error !== null) {
            throw new HttpError(400, $error);
        }
        $st = $this->db->prepare('SELECT COALESCE(MAX(revision), 0) FROM session_scripts WHERE profile_id = ? AND phase = ? AND name = ?');
        $st->execute([$profileId, $s['phase'], $s['name']]);
        $rev = (int) $st->fetchColumn() + 1;
        $this->db->prepare("UPDATE session_scripts SET state = 'superseded' WHERE profile_id = ? AND phase = ? AND name = ? AND state = 'pending'")
            ->execute([$profileId, $s['phase'], $s['name']]);
        $id = Util::uuid();
        $this->db->prepare('INSERT INTO session_scripts (id, tenant_id, profile_id, phase, name, revision, interpreter, timeout_seconds, body, sha256, state, author_id, author_name, created_at)
                            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
            ->execute([$id, $this->tenantId, $profileId, $s['phase'], $s['name'], $rev, $s['interpreter'], $s['timeout'], $s['body'], hash('sha256', $s['body']), 'pending',
                       $actor['id'], $actor['username'], Util::sql()]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'session_script.proposed', 'session_profile', $profileId,
            ['script' => $s['name'], 'phase' => $s['phase'], 'revision' => $rev, 'sha256' => hash('sha256', $s['body'])], $ip);
        return $id;
    }

    /** A second administrator approves or rejects a revision. */
    public function decide(array $actor, string $scriptId, bool $approve, string $reason, string $ip): string
    {
        $st = $this->db->prepare('SELECT * FROM session_scripts WHERE id = ? AND tenant_id = ?');
        $st->execute([$scriptId, $this->tenantId]);
        $s = $st->fetch();
        if (!$s) {
            throw new HttpError(404, 'No such script.');
        }
        if ($s['state'] !== 'pending') {
            throw new HttpError(409, 'This revision has already been decided.');
        }
        if ($s['author_id'] === $actor['id']) {
            throw new HttpError(403, 'A script is approved by an administrator other than the one who wrote it.');
        }
        $reason = trim($reason);
        if (mb_strlen($reason) > 300 || preg_match('/[\x00-\x1f\x7f]/', $reason) || (!$approve && $reason === '')) {
            throw new HttpError(400, $approve ? 'The note is a line of at most 300 characters.' : 'Say why the revision is rejected, in a line of at most 300 characters.');
        }
        $now = Util::sql();
        if ($approve) {
            $this->db->prepare("UPDATE session_scripts SET state = 'superseded' WHERE profile_id = ? AND phase = ? AND name = ? AND state = 'approved'")
                ->execute([$s['profile_id'], $s['phase'], $s['name']]);
        }
        $this->db->prepare('UPDATE session_scripts SET state = ?, decided_by = ?, decided_by_name = ?, decided_at = ?, reason = ? WHERE id = ? AND state = ?')
            ->execute([$approve ? 'approved' : 'rejected', $actor['id'], $actor['username'], $now, $reason, $scriptId, 'pending']);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], $approve ? 'session_script.approved' : 'session_script.rejected',
            'session_profile', $s['profile_id'], ['script' => $s['name'], 'phase' => $s['phase'], 'revision' => (int) $s['revision'], 'author' => $s['author_name'], 'reason' => $reason], $ip);
        if ($approve) {
            Identity::touch($this->db, $this->tenantId);
        }
        return $s['profile_id'];
    }

    /** Withdraws a script, every revision of it, at once. */
    public function withdraw(array $actor, string $profileId, string $phase, string $name, string $ip): void
    {
        $st = $this->db->prepare("UPDATE session_scripts SET state = 'withdrawn' WHERE profile_id = ? AND tenant_id = ? AND phase = ? AND name = ? AND state IN ('pending','approved')");
        $st->execute([$profileId, $this->tenantId, $phase, $name]);
        if ($st->rowCount() > 0) {
            Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'session_script.withdrawn', 'session_profile', $profileId,
                ['script' => $name, 'phase' => $phase], $ip);
            Identity::touch($this->db, $this->tenantId);
        }
    }

    // ------------------------------------------------------------- reports

    public function runs(?string $systemId = null, int $limit = 100): array
    {
        $st = $this->db->prepare('SELECT r.*, s.hostname FROM session_runs r JOIN systems s ON s.id = r.system_id WHERE r.tenant_id = ?'
            . ($systemId !== null ? ' AND r.system_id = ?' : '') . ' ORDER BY r.at DESC, r.id DESC LIMIT ' . max(1, min($limit, 500)));
        $st->execute($systemId !== null ? [$this->tenantId, $systemId] : [$this->tenantId]);
        return $st->fetchAll();
    }

    /** Records what a person's session helper did, as the companion passed it on. */
    public static function record(PDO $db, array $system, array $person, string $ref, mixed $report): void
    {
        if (!is_array($report) || !array_is_list($report) || $report === [] || count($report) > 12) {
            throw new HttpError(400, 'The report could not be read.');
        }
        $rows = [];
        foreach ($report as $it) {
            if (!is_array($it) || !in_array($it['phase'] ?? null, ['login', 'logout'], true) || !in_array($it['kind'] ?? null, ['script', 'share', 'mail'], true)
                || !in_array($it['outcome'] ?? null, ['done', 'failed', 'skipped'], true) || !is_string($it['name'] ?? null)
                || $it['name'] === '' || mb_strlen($it['name']) > 60 || preg_match('/[\x00-\x1f\x7f]/', $it['name'])) {
                throw new HttpError(400, 'The report could not be read.');
            }
            $output = is_string($it['output'] ?? null) ? mb_substr(mb_convert_encoding($it['output'], 'UTF-8', 'UTF-8'), 0, 1000) : '';
            $rows[] = [$it['phase'], $it['kind'], $it['name'], is_int($it['revision'] ?? null) ? $it['revision'] : null, $it['outcome'],
                       is_int($it['exit'] ?? null) ? $it['exit'] : null, $output];
        }
        $now = Util::sql();
        // Recorded once however often the computer sends it.
        $ins = $db->prepare('INSERT IGNORE INTO session_runs (tenant_id, system_id, username, agent_ref, item, phase, kind, name, revision, outcome, exit_value, output, at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)');
        foreach ($rows as $i => $r) {
            $ins->execute([$system['tenant_id'], $system['id'], $person['username'], $ref, $i, ...$r, $now]);
            if ($ins->rowCount() === 1 && $r[1] === 'script') {
                Audit::record($db, $system['tenant_id'], 'system', $system['id'], (string) ($system['hostname'] ?? ''), 'session_script.ran', 'system', $system['id'],
                    ['user' => $person['username'], 'phase' => $r[0], 'script' => $r[2], 'revision' => $r[3], 'outcome' => $r[4], 'exit' => $r[5], 'output' => mb_substr($r[6], 0, 500)], '');
            }
        }
    }

    public static function expire(PDO $db): void
    {
        $db->prepare('DELETE FROM session_runs WHERE at < ?')->execute([Util::sql(Util::now()->modify('-' . self::RUNS_KEPT_DAYS . ' days'))]);
    }

    // ------------------------------------------------------------ manifests

    /** Everything about one tenant that its workstations' sessions depend on. */
    public static function load(PDO $db, string $tenantId): array
    {
        $st = $db->prepare('SELECT a.target_type, a.target_id, p.* FROM session_profile_assignments a JOIN session_profiles p ON p.id = a.profile_id WHERE a.tenant_id = ? ORDER BY p.name');
        $st->execute([$tenantId]);
        $assigned = $st->fetchAll();
        if ($assigned === []) {
            return ['assigned' => []];
        }
        $st = $db->prepare('SELECT session_scripts_enabled FROM tenants WHERE id = ?');
        $st->execute([$tenantId]);
        $scripts = [];
        if ((int) $st->fetchColumn() === 1) {
            $st = $db->prepare("SELECT profile_id, phase, name, revision, interpreter, timeout_seconds, body, sha256 FROM session_scripts
                                 WHERE tenant_id = ? AND state = 'approved' ORDER BY name");
            $st->execute([$tenantId]);
            foreach ($st->fetchAll() as $s) {
                $scripts[$s['profile_id']][] = $s;
            }
        }
        $st = $db->prepare("SELECT username, display_name, email FROM users WHERE tenant_id = ? AND kind = 'person' AND status IN ('staged','active')");
        $st->execute([$tenantId]);
        $people = [];
        foreach ($st->fetchAll() as $u) {
            $people[$u['username']] = $u;
        }
        return ['assigned' => $assigned, 'scripts' => $scripts, 'people' => $people];
    }

    /**
     * A workstation's session policy: the profiles assigned to it, those for
     * its groups first; the first mail service named; every share, each name
     * once; and every approved script; for each person with an active
     * account on it.
     */
    public static function build(array $loaded, array $system, array $groupIds, array $resources): array
    {
        if (($loaded['assigned'] ?? []) === [] || ($system['class'] ?? '') !== 'workstation') {
            return [];
        }
        $mine = array_values(array_filter($loaded['assigned'], fn($a) => $a['target_type'] === 'tenant' || in_array($a['target_id'], $groupIds, true)));
        if ($mine === []) {
            return [];
        }
        usort($mine, fn($a, $b) => [$a['target_type'] === 'tenant' ? 1 : 0, $a['name']] <=> [$b['target_type'] === 'tenant' ? 1 : 0, $b['name']]);
        $spec = ['people' => []];
        $shares = [];
        $seenShare = [];
        $seenProfile = [];
        $scripts = ['login' => [], 'logout' => []];
        foreach ($mine as $p) {
            if (isset($seenProfile[$p['id']])) {
                continue;
            }
            $seenProfile[$p['id']] = true;
            if (!isset($spec['mail']) && $p['imap_host'] !== null) {
                $spec['mail'] = ['label' => $p['mail_label'], 'imap_host' => $p['imap_host'], 'imap_port' => (int) $p['imap_port'], 'imap_security' => $p['imap_security'],
                                 'smtp_host' => $p['smtp_host'], 'smtp_port' => (int) $p['smtp_port'], 'smtp_security' => $p['smtp_security'], 'login' => $p['mail_login']];
            }
            foreach (json_decode((string) $p['shares_json'], true) ?: [] as $sh) {
                if (!isset($seenShare[strtolower($sh['name'])]) && count($shares) < self::MAX_SHARES) {
                    $seenShare[strtolower($sh['name'])] = true;
                    $shares[] = ['name' => $sh['name'], 'url' => $sh['url']];
                }
            }
            foreach ($loaded['scripts'][$p['id']] ?? [] as $s) {
                if (count($scripts[$s['phase']]) < 10) {
                    $scripts[$s['phase']][] = ['name' => $s['name'], 'revision' => (int) $s['revision'], 'interpreter' => $s['interpreter'], 'body' => $s['body'],
                                               'sha256' => $s['sha256'], 'timeout' => (int) $s['timeout_seconds']];
                }
            }
        }
        if ($shares !== []) {
            $spec['shares'] = $shares;
        }
        foreach (['login', 'logout'] as $ph) {
            if ($scripts[$ph] !== []) {
                $spec[$ph] = $scripts[$ph];
            }
        }
        foreach ($resources as $r) {
            if (($r['kind'] ?? '') !== 'account' || ($r['spec']['state'] ?? '') !== 'active') {
                continue;
            }
            $u = $loaded['people'][$r['id']] ?? null;
            if ($u === null) {
                continue; // an administrative account
            }
            $name = preg_replace('/["\\\\\x00-\x1f\x7f]/', '', (string) $u['display_name']) ?? '';
            $person = ['user' => $r['id'], 'name' => mb_strcut($name, 0, 100, 'UTF-8')];
            if (preg_match(self::EMAIL, (string) $u['email']) && strlen((string) $u['email']) <= 254) {
                $person['email'] = $u['email'];
            }
            $spec['people'][] = $person;
        }
        return [['kind' => 'session_policy', 'id' => 'session', 'spec' => $spec]];
    }
}
