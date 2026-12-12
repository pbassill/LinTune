<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\HttpError;
use LinTune\Core\Util;
use PDO;

/**
 * The directory of one tenant: the people who use its systems, their
 * administrative accounts, and the user groups that grants are made to.
 *
 * Numeric IDs come from LinTune's ranges and are never issued twice, so that
 * a file left behind by someone who has gone can never fall to a newcomer.
 * People take user IDs from 20000 to 59999; each person who administers
 * systems has a separate account, their name with "-adm" added, from 60000
 * to 64998; the sysadmin group is 64999 everywhere. A person's everyday
 * account can never hold root: only the administrative accounts can join
 * sysadmin, and only sysadmin may use sudo.
 *
 * A person is staged until they enrol in the self-service portal, active
 * while they work here, disabled when access is withdrawn, deleted when they
 * leave (and restorable for the retention period), and removed once that
 * period is over, when their accounts are taken off every system.
 */
final class Directory
{
    public const USER_RANGE = [20000, 59999];
    public const ADMIN_RANGE = [60000, 64998];
    public const SYSADMIN_GID = 64999;
    public const SYSADMIN = 'sysadmin';
    public const ADMIN_SUFFIX = '-adm';
    public const ENROLMENT_HOURS = 72;
    public const SHELLS = ['/bin/bash', '/usr/bin/bash', '/bin/sh', '/usr/bin/zsh', '/usr/bin/fish'];
    /** Names that belong to Ubuntu, to LinTune or to root-equivalent groups, and are never issued. */
    public const RESERVED = ['root', 'daemon', 'bin', 'sys', 'sync', 'games', 'man', 'lp', 'mail', 'news', 'uucp', 'proxy', 'www-data',
        'backup', 'list', 'irc', 'gnats', 'nobody', 'nogroup', 'syslog', 'messagebus', 'ubuntu', 'admin', 'sudo', 'wheel', 'adm', 'staff',
        'users', 'disk', 'kvm', 'lxd', 'docker', 'libvirt', 'plugdev', 'netdev', 'dialout', 'cdrom', 'floppy', 'audio', 'video', 'tty',
        'shadow', 'utmp', 'operator', 'src', 'sasl', 'input', 'sgx', 'render', 'crontab', 'ssh', 'sshd', 'tss', 'uuidd', 'tcpdump',
        'landscape', 'fwupd-refresh', 'polkitd', 'lintune', 'sysadmin', 'valkey', 'mysql', 'postfix', 'wazuh', 'clamav', 'nagios', 'gdm',
        'lightdm', 'colord', 'geoclue', 'pulse', 'rtkit', 'saned', 'avahi', 'cups-pk-helper', 'kernoops', 'whoopsie', 'dnsmasq', 'usbmux'];
    public const STATUSES = ['staged' => 'Not yet enrolled', 'active' => 'Active', 'disabled' => 'Disabled', 'deleted' => 'Deleted', 'removed' => 'Removed'];

    public function __construct(private PDO $db, private string $tenantId)
    {
    }

    // --- reading ---

    public function settings(): array
    {
        $st = $this->db->prepare('SELECT id, slug, name, home_policy, deletion_retention_days, inactivity_days FROM tenants WHERE id = ?');
        $st->execute([$this->tenantId]);
        return $st->fetch() ?: throw new HttpError(404, 'No such tenant.');
    }

    public function users(string $filter = '', string $search = ''): array
    {
        $sql = "SELECT u.*, a.id AS admin_id, a.username AS admin_username, a.status AS admin_status,
                       (SELECT GROUP_CONCAT(g.name ORDER BY g.name SEPARATOR ', ') FROM user_group_members m JOIN user_groups g ON g.id = m.group_id WHERE m.user_id = u.id) AS group_names
                FROM users u LEFT JOIN users a ON a.person_id = u.id
                WHERE u.tenant_id = ? AND u.kind = 'person'";
        $args = [$this->tenantId];
        if (isset(self::STATUSES[$filter])) {
            $sql .= ' AND u.status = ?';
            $args[] = $filter;
        } elseif ($filter === 'admins') {
            $sql .= ' AND a.id IS NOT NULL';
        } else {
            $sql .= " AND u.status <> 'removed'";
        }
        if ($search !== '') {
            $sql .= ' AND (u.username LIKE ? OR u.display_name LIKE ? OR u.email LIKE ?)';
            $like = '%' . addcslashes($search, '%_\\') . '%';
            array_push($args, $like, $like, $like);
        }
        $st = $this->db->prepare($sql . ' ORDER BY u.username LIMIT 2000');
        $st->execute($args);
        return $st->fetchAll();
    }

    public function user(string $id): array
    {
        if (!Util::isUuid($id)) {
            throw new HttpError(404, 'No such user.');
        }
        $st = $this->db->prepare('SELECT * FROM users WHERE id = ? AND tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        return $st->fetch() ?: throw new HttpError(404, 'No such user.');
    }

    /** The administrative account of a person, if they have one. */
    public function adminOf(string $personId): ?array
    {
        $st = $this->db->prepare("SELECT * FROM users WHERE person_id = ? AND kind = 'admin'");
        $st->execute([$personId]);
        return $st->fetch() ?: null;
    }

    public function counts(): array
    {
        $st = $this->db->prepare("SELECT status, COUNT(*) FROM users WHERE tenant_id = ? AND kind = 'person' GROUP BY status");
        $st->execute([$this->tenantId]);
        $c = $st->fetchAll(PDO::FETCH_KEY_PAIR) + array_fill_keys(array_keys(self::STATUSES), 0);
        $a = $this->db->prepare("SELECT COUNT(*) FROM users WHERE tenant_id = ? AND kind = 'admin' AND status = 'active'");
        $a->execute([$this->tenantId]);
        return array_map('intval', $c) + ['admins' => (int) $a->fetchColumn()];
    }

    public function groups(): array
    {
        $this->ensureSysadmin();
        $st = $this->db->prepare("SELECT g.*, (SELECT COUNT(*) FROM user_group_members m JOIN users u ON u.id = m.user_id AND u.status IN ('staged','active','disabled') WHERE m.group_id = g.id) AS members,
                                         (SELECT COUNT(*) FROM grants x WHERE x.user_group_id = g.id) AS grant_count
                                  FROM user_groups g WHERE g.tenant_id = ? ORDER BY g.kind <> 'sysadmin', g.name");
        $st->execute([$this->tenantId]);
        return $st->fetchAll();
    }

    public function group(string $id): array
    {
        if (!Util::isUuid($id)) {
            throw new HttpError(404, 'No such user group.');
        }
        $st = $this->db->prepare('SELECT * FROM user_groups WHERE id = ? AND tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        return $st->fetch() ?: throw new HttpError(404, 'No such user group.');
    }

    public function members(string $groupId): array
    {
        $st = $this->db->prepare('SELECT u.* FROM user_group_members m JOIN users u ON u.id = m.user_id WHERE m.group_id = ? ORDER BY u.username');
        $st->execute([$groupId]);
        return $st->fetchAll();
    }

    public function groupsOf(string $userId): array
    {
        $st = $this->db->prepare('SELECT g.* FROM user_group_members m JOIN user_groups g ON g.id = m.group_id WHERE m.user_id = ? ORDER BY g.name');
        $st->execute([$userId]);
        return $st->fetchAll();
    }

    /** The sysadmin user group, created with the tenant's first look at the directory. */
    public function ensureSysadmin(): array
    {
        $st = $this->db->prepare("SELECT * FROM user_groups WHERE tenant_id = ? AND kind = 'sysadmin'");
        $st->execute([$this->tenantId]);
        if ($g = $st->fetch()) {
            return $g;
        }
        $id = Util::uuid();
        $this->db->prepare("INSERT IGNORE INTO user_groups (id, tenant_id, name, gid, kind, description, created_at) VALUES (?,?,?,?, 'sysadmin', ?, ?)")
            ->execute([$id, $this->tenantId, self::SYSADMIN, self::SYSADMIN_GID,
                       'Administrative accounts. The only group that may use sudo or become root, on every managed system.', Util::sql()]);
        $st->execute([$this->tenantId]);
        return $st->fetch();
    }

    // --- validation ---

    public static function checkUsername(string $name): ?string
    {
        if (!preg_match('/^[a-z][a-z0-9_-]{0,27}$/', $name)) {
            return 'A username is 1 to 28 characters: lower-case letters, digits, hyphens and underscores, starting with a letter.';
        }
        if (str_ends_with($name, self::ADMIN_SUFFIX)) {
            return 'Names ending in “-adm” are kept for administrative accounts, which are made from a person’s account.';
        }
        if (in_array($name, self::RESERVED, true) || str_starts_with($name, 'systemd-') || str_starts_with($name, '_')) {
            return 'That name belongs to Ubuntu or to LinTune itself.';
        }
        return null;
    }

    public static function checkGroupName(string $name): ?string
    {
        if (!preg_match('/^[a-z][a-z0-9_-]{0,31}$/', $name)) {
            return 'A group name is 1 to 32 characters: lower-case letters, digits, hyphens and underscores, starting with a letter.';
        }
        if (in_array($name, self::RESERVED, true) || str_starts_with($name, 'systemd-') || str_ends_with($name, self::ADMIN_SUFFIX)) {
            return 'That name belongs to Ubuntu or to LinTune itself.';
        }
        return null;
    }

    /**
     * Takes the next numeric ID in a range. Must run inside a transaction. The
     * locking read sees the latest IDs issued; should two administrators take
     * one at the same moment, the key on (tenant, number) refuses the second.
     */
    private function allocate(array $range, string $kind, string $name): int
    {
        $st = $this->db->prepare('SELECT MAX(num) FROM id_allocations WHERE tenant_id = ? AND num BETWEEN ? AND ? FOR SHARE');
        $st->execute([$this->tenantId, $range[0], $range[1]]);
        $next = max($range[0], (int) $st->fetchColumn() + 1);
        if ($next > $range[1]) {
            throw new HttpError(409, 'Every ID in this range has been issued.');
        }
        $this->db->prepare('INSERT INTO id_allocations (tenant_id, num, kind, name, allocated_at) VALUES (?,?,?,?,?)')
            ->execute([$this->tenantId, $next, $kind, $name, Util::sql()]);
        return $next;
    }

    /** True if the name is taken by a user or a group of this tenant, past or present. */
    private function nameTaken(string $name): bool
    {
        $st = $this->db->prepare('SELECT (SELECT COUNT(*) FROM users WHERE tenant_id = ? AND username = ?) + (SELECT COUNT(*) FROM user_groups WHERE tenant_id = ? AND name = ?)
                                       + (SELECT COUNT(*) FROM id_allocations WHERE tenant_id = ? AND name = ?)');
        $st->execute([$this->tenantId, $name, $this->tenantId, $name, $this->tenantId, $name]);
        return (int) $st->fetchColumn() > 0;
    }

    // --- people ---

    /**
     * Creates a person and returns [id, enrolment code]. The code is shown
     * once, to be handed to the person; with it they set their password and
     * authenticator in the self-service portal.
     */
    public function create(array $actor, array $in, string $ip): array
    {
        $username = strtolower(trim((string) ($in['username'] ?? '')));
        if (($p = self::checkUsername($username)) !== null) {
            throw new HttpError(400, $p);
        }
        $display = trim((string) ($in['display_name'] ?? ''));
        if ($display === '' || mb_strlen($display) > 100 || preg_match('/[:\x00-\x1f]/u', $display)) {
            throw new HttpError(400, 'Give the person’s full name, up to 100 characters, without colons.');
        }
        $email = trim((string) ($in['email'] ?? ''));
        if ($email !== '' && (!filter_var($email, FILTER_VALIDATE_EMAIL) || mb_strlen($email) > 254)) {
            throw new HttpError(400, 'The email address is not valid.');
        }
        $shell = (string) ($in['shell'] ?? '/bin/bash');
        if (!in_array($shell, self::SHELLS, true)) {
            throw new HttpError(400, 'Choose one of the listed shells.');
        }
        $start = trim((string) ($in['start_date'] ?? ''));
        if ($start !== '' && \DateTimeImmutable::createFromFormat('!Y-m-d', $start, new \DateTimeZone('UTC')) === false) {
            throw new HttpError(400, 'The start date is not a date.');
        }
        // An end date, for contractors: the accounts expire at its start.
        $end = trim((string) ($in['expires_on'] ?? ''));
        if ($end !== '' && (\DateTimeImmutable::createFromFormat('!Y-m-d', $end, new \DateTimeZone('UTC')) === false || $end <= gmdate('Y-m-d'))) {
            throw new HttpError(400, 'The end date must be a date in the future.');
        }
        $id = Util::uuid();
        $code = self::enrolmentCode();
        $this->db->beginTransaction();
        try {
            if ($this->nameTaken($username)) {
                throw new HttpError(409, 'That name is, or once was, in use here. Names are never issued twice.');
            }
            $uid = $this->allocate(self::USER_RANGE, 'user', $username);
            $now = Util::now();
            $this->db->prepare("INSERT INTO users (id, tenant_id, username, display_name, email, uid, kind, status, start_date, expires_on, shell,
                                                   enrolment_code_hash, enrolment_expires_at, created_by, created_at)
                                VALUES (?,?,?,?,?,?, 'person', 'staged', ?,?,?,?,?,?,?)")
                ->execute([$id, $this->tenantId, $username, $display, $email, $uid, $start ?: null, $end ?: null, $shell, self::hashCode($code),
                           Util::sql($now->modify('+' . self::ENROLMENT_HOURS . ' hours')), $actor['id'], Util::sql($now)]);
            foreach ((array) ($in['groups'] ?? []) as $gid) {
                if (is_string($gid) && $gid !== '') {
                    $g = $this->group($gid);
                    if ($g['kind'] === 'sysadmin') {
                        throw new HttpError(400, 'People join sysadmin through an administrative account, which needs a second administrator’s approval.');
                    }
                    $this->db->prepare('INSERT INTO user_group_members (group_id, user_id, added_at) VALUES (?,?,?)')->execute([$g['id'], $id, Util::sql()]);
                }
            }
            Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'user.created', 'user', $id,
                ['username' => $username, 'uid' => $uid], $ip);
            Identity::touch($this->db, $this->tenantId);
            $this->db->commit();
        } catch (\Throwable $t) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $t;
        }
        return [$id, $code];
    }

    public function update(array $actor, string $id, array $in, string $ip): void
    {
        $u = $this->user($id);
        if ($u['kind'] !== 'person' || in_array($u['status'], ['deleted', 'removed'], true)) {
            throw new HttpError(409, 'Only a current person’s details can be changed.');
        }
        $display = trim((string) ($in['display_name'] ?? $u['display_name']));
        $email = trim((string) ($in['email'] ?? $u['email']));
        $shell = (string) ($in['shell'] ?? $u['shell']);
        $expires = trim((string) ($in['expires_on'] ?? ($u['expires_on'] ?? '')));
        if ($expires !== '' && \DateTimeImmutable::createFromFormat('!Y-m-d', $expires, new \DateTimeZone('UTC')) === false) {
            throw new HttpError(400, 'The end date is not a date.');
        }
        if ($display === '' || mb_strlen($display) > 100 || preg_match('/[:\x00-\x1f]/u', $display)) {
            throw new HttpError(400, 'Give the person’s full name, up to 100 characters, without colons.');
        }
        if ($email !== '' && (!filter_var($email, FILTER_VALIDATE_EMAIL) || mb_strlen($email) > 254)) {
            throw new HttpError(400, 'The email address is not valid.');
        }
        if (!in_array($shell, self::SHELLS, true)) {
            throw new HttpError(400, 'Choose one of the listed shells.');
        }
        $this->db->beginTransaction();
        $this->db->prepare('UPDATE users SET display_name = ?, email = ?, shell = ?, expires_on = ? WHERE id = ?')->execute([$display, $email, $shell, $expires ?: null, $id]);
        $this->db->prepare("UPDATE users SET display_name = ?, shell = ? WHERE person_id = ? AND kind = 'admin'")
            ->execute([mb_substr($display . ' (administrative)', 0, 100), $shell, $id]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'user.updated', 'user', $id,
            array_filter(['display_name' => $display !== $u['display_name'] ? $display : null, 'email' => $email !== $u['email'] ? $email : null,
                          'shell' => $shell !== $u['shell'] ? $shell : null,
                          'expires_on' => $expires !== (string) ($u['expires_on'] ?? '') ? ($expires ?: 'none') : null], fn($v) => $v !== null), $ip);
        Identity::touch($this->db, $this->tenantId);
        $this->db->commit();
    }

    /**
     * Disables, enables, deletes or restores a person, and their
     * administrative account with them. Every change ends their portal
     * sessions; deletion also revokes their SSH keys.
     */
    public function setStatus(array $actor, string $id, string $op, string $reason, string $ip, string $actorType = 'admin'): void
    {
        $u = $this->user($id);
        if ($u['kind'] !== 'person') {
            throw new HttpError(409, 'An administrative account follows its person; change the person instead.');
        }
        $reason = mb_substr(trim($reason), 0, 200);
        $now = Util::sql();
        [$from, $to, $action] = match ($op) {
            'disable' => [['staged', 'active'], 'disabled', 'user.disabled'],
            'enable' => [['disabled'], $u['password_hash'] === null ? 'staged' : 'active', 'user.enabled'],
            'delete' => [['staged', 'active', 'disabled'], 'deleted', 'user.deleted'],
            'restore' => [['deleted'], 'disabled', 'user.restored'],
            default => throw new HttpError(400, 'Unknown change.'),
        };
        if (!in_array($u['status'], $from, true)) {
            throw new HttpError(409, 'That change does not apply to a user who is ' . strtolower(self::STATUSES[$u['status']]) . '.');
        }
        if ($op === 'disable' && $reason === '') {
            throw new HttpError(400, 'Say why the account is being disabled; the reason is kept in the audit record.');
        }
        $this->db->beginTransaction();
        $this->db->prepare('UPDATE users SET status = ?, status_reason = ?, deleted_at = ? WHERE id = ?')
            ->execute([$to, $reason, $to === 'deleted' ? $now : null, $id]);
        // The administrative account goes down with the person, but comes back
        // only with a second administrator's approval.
        $adminTo = match ($op) { 'disable' => 'disabled', 'delete' => 'deleted', 'restore' => 'disabled', default => null };
        if ($adminTo !== null) {
            $this->db->prepare("UPDATE users SET status = ?, status_reason = ?, deleted_at = ? WHERE person_id = ? AND kind = 'admin'")
                ->execute([$adminTo, $op === 'restore' ? 'restored person; administrative access needs approval' : $reason, $adminTo === 'deleted' ? $now : null, $id]);
        }
        $this->db->prepare('DELETE s FROM portal_sessions s JOIN users u ON u.id = s.user_id WHERE u.id = ? OR u.person_id = ?')->execute([$id, $id]);
        if ($to === 'deleted') {
            $this->db->prepare('UPDATE user_ssh_keys k JOIN users u ON u.id = k.user_id SET k.revoked_at = ? WHERE (u.id = ? OR u.person_id = ?) AND k.revoked_at IS NULL')
                ->execute([$now, $id, $id]);
        }
        Audit::record($this->db, $this->tenantId, $actorType, $actor['id'], $actor['username'], $action, 'user', $id,
            ['username' => $u['username']] + ($reason !== '' ? ['reason' => $reason] : []), $ip);
        Identity::touch($this->db, $this->tenantId);
        $this->db->commit();
    }

    /** Issues a new enrolment code (for a lost password and authenticator), returned once. */
    public function newEnrolmentCode(array $actor, string $id, string $ip): string
    {
        $u = $this->user($id);
        if ($u['kind'] !== 'person' || !in_array($u['status'], ['staged', 'active'], true)) {
            throw new HttpError(409, 'Only a staged or active person can be given an enrolment code.');
        }
        $code = self::enrolmentCode();
        $this->db->beginTransaction();
        // The old password and authenticator stop working at once.
        $this->db->prepare('UPDATE users SET enrolment_code_hash = ?, enrolment_expires_at = ?, totp_secret_enc = NULL, totp_last_counter = NULL,
                                             failed_attempts = 0, locked_until = NULL WHERE id = ?')
            ->execute([self::hashCode($code), Util::sql(Util::now()->modify('+' . self::ENROLMENT_HOURS . ' hours')), $id]);
        $this->db->prepare('DELETE FROM portal_sessions WHERE user_id = ?')->execute([$id]);
        $this->db->prepare('DELETE FROM user_recovery_codes WHERE user_id = ?')->execute([$id]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'user.enrolment_reset', 'user', $id, ['username' => $u['username']], $ip);
        if ($u['email'] !== '') {
            Mail::queue($this->db, $u['email'], 'Your LinTune sign-in has been reset',
                "Hello {$u['display_name']},\n\nAn administrator ({$actor['username']}) has reset your LinTune sign-in. Your authenticator no longer works with LinTune, and you will be given a new enrolment code to set it up again.\n\nIf you did not ask for this, tell your IT team straight away.\n");
        }
        $this->db->commit();
        return $code;
    }

    /**
     * Clears an administrative account's forgotten password, on a second
     * administrator's approval. The person then sets a new one in the portal,
     * with their second factor. Until they do, sudo is closed to them.
     */
    public function clearAdminPassword(array $actor, string $personId, string $ip): void
    {
        $a = $this->adminOf($personId) ?? throw new HttpError(404, 'This person has no administrative account.');
        $this->db->prepare('UPDATE users SET password_hash = NULL, password_changed_at = ? WHERE id = ?')->execute([Util::sql(), $a['id']]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'user.admin_password_cleared', 'user', $a['id'], ['username' => $a['username']], $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    public function unlock(array $actor, string $id, string $ip): void
    {
        $u = $this->user($id);
        $this->db->prepare('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?')->execute([$id]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'user.unlocked', 'user', $id, ['username' => $u['username']], $ip);
    }

    // --- administrative accounts ---

    /**
     * Creates the administrative account of a person and puts it in
     * sysadmin, or brings back one that was disabled. Called only when a
     * second administrator approves the request (see Access).
     */
    public function grantAdminAccount(array $actor, string $personId, string $ip): string
    {
        $p = $this->user($personId);
        if ($p['kind'] !== 'person' || $p['status'] !== 'active') {
            throw new HttpError(409, 'Only an active, enrolled person can be given an administrative account.');
        }
        $existing = $this->adminOf($personId);
        if ($existing !== null && $existing['status'] === 'active') {
            throw new HttpError(409, $p['username'] . ' already has an administrative account.');
        }
        $sys = $this->ensureSysadmin();
        $own = !$this->db->inTransaction();
        if ($own) {
            $this->db->beginTransaction();
        }
        try {
            if ($existing !== null) {
                $id = $existing['id'];
                $this->db->prepare("UPDATE users SET status = 'active', status_reason = '', deleted_at = NULL WHERE id = ?")->execute([$id]);
                $this->db->prepare('INSERT IGNORE INTO user_group_members (group_id, user_id, added_at) VALUES (?,?,?)')->execute([$sys['id'], $id, Util::sql()]);
                Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'user.admin_account_enabled', 'user', $id,
                    ['username' => $existing['username'], 'person' => $p['username']], $ip);
            } else {
                $name = $p['username'] . self::ADMIN_SUFFIX;
                $id = Util::uuid();
                $uid = $this->allocate(self::ADMIN_RANGE, 'admin', $name);
                $this->db->prepare("INSERT INTO users (id, tenant_id, username, display_name, email, uid, kind, person_id, status, shell, created_by, created_at)
                                    VALUES (?,?,?,?, '', ?, 'admin', ?, 'active', ?, ?, ?)")
                    ->execute([$id, $this->tenantId, $name, mb_substr($p['display_name'] . ' (administrative)', 0, 100), $uid, $personId, $p['shell'], $actor['id'], Util::sql()]);
                $this->db->prepare('INSERT INTO user_group_members (group_id, user_id, added_at) VALUES (?,?,?)')->execute([$sys['id'], $id, Util::sql()]);
                Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'user.admin_account_created', 'user', $id,
                    ['username' => $name, 'uid' => $uid, 'person' => $p['username']], $ip);
            }
            Identity::touch($this->db, $this->tenantId);
            if ($own) {
                $this->db->commit();
            }
        } catch (\Throwable $t) {
            if ($own && $this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $t;
        }
        return $id;
    }

    /**
     * Withdraws administrative access at once: the account is disabled on
     * every system and its SSH keys are revoked. The person keeps their
     * everyday account. Restoring it needs approval again.
     */
    public function revokeAdminAccount(array $actor, string $personId, string $ip): void
    {
        $a = $this->adminOf($personId) ?? throw new HttpError(404, 'This person has no administrative account.');
        if ($a['status'] !== 'active') {
            throw new HttpError(409, 'The administrative account is already withdrawn.');
        }
        $this->db->beginTransaction();
        $now = Util::sql();
        $this->db->prepare("UPDATE users SET status = 'disabled', status_reason = 'administrative access withdrawn' WHERE id = ?")->execute([$a['id']]);
        $this->db->prepare('UPDATE user_ssh_keys SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL')->execute([$now, $a['id']]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'user.admin_account_revoked', 'user', $a['id'], ['username' => $a['username']], $ip);
        Identity::touch($this->db, $this->tenantId);
        $this->db->commit();
    }

    // --- user groups ---

    public function createGroup(array $actor, string $name, string $description, string $ip): string
    {
        $name = strtolower(trim($name));
        if (($p = self::checkGroupName($name)) !== null) {
            throw new HttpError(400, $p);
        }
        $id = Util::uuid();
        $this->db->beginTransaction();
        try {
            if ($this->nameTaken($name)) {
                throw new HttpError(409, 'That name is, or once was, in use here by a person or a group.');
            }
            $gid = $this->allocate(self::USER_RANGE, 'group', $name);
            $this->db->prepare("INSERT INTO user_groups (id, tenant_id, name, gid, kind, description, created_at) VALUES (?,?,?,?, 'normal', ?, ?)")
                ->execute([$id, $this->tenantId, $name, $gid, mb_substr(trim($description), 0, 500), Util::sql()]);
            Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'user_group.created', 'user_group', $id, ['name' => $name, 'gid' => $gid], $ip);
            $this->db->commit();
        } catch (\Throwable $t) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $t;
        }
        return $id;
    }

    public function deleteGroup(array $actor, string $id, string $ip): void
    {
        $g = $this->group($id);
        if ($g['kind'] === 'sysadmin') {
            throw new HttpError(409, 'The sysadmin group cannot be deleted.');
        }
        $this->db->beginTransaction();
        $this->db->prepare('DELETE FROM user_groups WHERE id = ?')->execute([$id]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'user_group.deleted', 'user_group', $id, ['name' => $g['name']], $ip);
        Identity::touch($this->db, $this->tenantId);
        $this->db->commit();
    }

    /**
     * Adds a person to a user group or takes them out. Membership of sysadmin
     * is only for administrative accounts, and adding one needs approval, so
     * it is refused here.
     */
    public function setMembership(array $actor, string $groupId, string $userId, bool $member, string $ip): void
    {
        $g = $this->group($groupId);
        $u = $this->user($userId);
        if ($g['kind'] === 'sysadmin' && $member) {
            throw new HttpError(409, 'Administrative accounts join sysadmin when they are created, with a second administrator’s approval.');
        }
        if ($member && (!in_array($u['status'], ['staged', 'active', 'disabled'], true) || $u['kind'] !== 'person')) {
            throw new HttpError(409, 'Only a current person can join a group.');
        }
        $this->db->beginTransaction();
        if ($member) {
            $this->db->prepare('INSERT IGNORE INTO user_group_members (group_id, user_id, added_at) VALUES (?,?,?)')->execute([$groupId, $userId, Util::sql()]);
        } else {
            $this->db->prepare('DELETE FROM user_group_members WHERE group_id = ? AND user_id = ?')->execute([$groupId, $userId]);
        }
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], $member ? 'user_group.member_added' : 'user_group.member_removed',
            'user_group', $groupId, ['username' => $u['username'], 'group' => $g['name']], $ip);
        Identity::touch($this->db, $this->tenantId);
        $this->db->commit();
    }

    public function saveSettings(array $actor, string $homePolicy, int $retention, int $inactivity, string $ip): void
    {
        if (!in_array($homePolicy, ['retain', 'remove'], true) || $retention < 0 || $retention > 365 || $inactivity < 30 || $inactivity > 365) {
            throw new HttpError(400, 'Retention is 0 to 365 days, inactivity 30 to 365 days, and home directories are kept or removed.');
        }
        $this->db->prepare('UPDATE tenants SET home_policy = ?, deletion_retention_days = ?, inactivity_days = ? WHERE id = ?')
            ->execute([$homePolicy, $retention, $inactivity, $this->tenantId]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'tenant.identity_settings', 'tenant', $this->tenantId,
            ['home_policy' => $homePolicy, 'deletion_retention_days' => $retention, 'inactivity_days' => $inactivity], $ip);
    }

    // --- codes ---

    /** An enrolment code: 20 characters from an unambiguous alphabet, in groups of four. */
    public static function enrolmentCode(): string
    {
        $alphabet = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
        $out = '';
        for ($i = 0; $i < 20; $i++) {
            $out .= $alphabet[random_int(0, strlen($alphabet) - 1)];
            if ($i % 4 === 3 && $i < 19) {
                $out .= '-';
            }
        }
        return $out;
    }

    public static function hashCode(string $code): string
    {
        return hash('sha256', strtoupper(preg_replace('/[^A-Za-z0-9]/', '', $code)));
    }
}
