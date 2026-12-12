<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\HttpError;
use LinTune\Core\Passwords;
use LinTune\Core\Util;
use PDO;

/**
 * Administrators of one tenant. Every change is audited. Two safeguards hold
 * throughout: an administrator cannot disable, demote or reset their own
 * account here, and the tenant always keeps at least one active global
 * administrator.
 */
final class Admins
{
    public const ROLES = ['global_admin' => 'Global administrator', 'systems_admin' => 'Systems administrator', 'user_admin' => 'People administrator', 'auditor' => 'Auditor'];

    public function __construct(private PDO $db, private string $tenantId)
    {
    }

    public function get(string $id): array
    {
        if (!Util::isUuid($id)) {
            throw new HttpError(404, 'No such administrator.');
        }
        $st = $this->db->prepare('SELECT * FROM admins WHERE id = ? AND tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        $a = $st->fetch();
        if (!$a) {
            throw new HttpError(404, 'No such administrator.');
        }
        return $a;
    }

    /** A temporary password: twenty characters from an unambiguous alphabet, in groups of five. */
    public static function temporaryPassword(): string
    {
        $alphabet = 'abcdefghjkmnpqrstuvwxyz23456789';
        $out = '';
        for ($i = 0; $i < 20; $i++) {
            $out .= $alphabet[random_int(0, strlen($alphabet) - 1)];
            if ($i % 5 === 4 && $i < 19) {
                $out .= '-';
            }
        }
        return $out;
    }

    /** Creates an administrator and returns [id, temporary password]; the password is shown once. */
    public function create(array $actor, string $username, string $display, string $email, string $role, string $ip): array
    {
        $username = strtolower(trim($username));
        if (!preg_match('/^[a-z][a-z0-9._-]{1,63}$/', $username)) {
            throw new HttpError(400, 'A username is 2 to 64 characters: lower-case letters, digits, dots, hyphens and underscores, starting with a letter.');
        }
        if (!filter_var($email, FILTER_VALIDATE_EMAIL) || mb_strlen($email) > 254) {
            throw new HttpError(400, 'Please give a valid email address.');
        }
        if (!isset(self::ROLES[$role])) {
            throw new HttpError(400, 'Unknown role.');
        }
        $display = trim($display) === '' ? $username : mb_substr(trim($display), 0, 200);
        $password = self::temporaryPassword();
        $id = Util::uuid();
        $this->db->beginTransaction();
        try {
            $this->db->prepare('INSERT INTO admins (id, tenant_id, username, display_name, email, role, password_hash, must_change_password, created_at)
                                VALUES (?,?,?,?,?,?,?,1,?)')
                ->execute([$id, $this->tenantId, $username, $display, $email, $role, Passwords::hash($password), Util::sql()]);
        } catch (\PDOException) {
            $this->db->rollBack();
            throw new HttpError(409, 'An administrator with that username already exists.');
        }
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'admin.created', 'admin', $id,
            ['username' => $username, 'role' => $role], $ip);
        $this->db->commit();
        return [$id, $password];
    }

    private function activeGlobalAdmins(): int
    {
        $st = $this->db->prepare("SELECT COUNT(*) FROM admins WHERE tenant_id = ? AND role = 'global_admin' AND status = 'active' FOR UPDATE");
        $st->execute([$this->tenantId]);
        return (int) $st->fetchColumn();
    }

    private function guardOthers(array $actor, array $target): void
    {
        if ($actor['id'] === $target['id']) {
            throw new HttpError(409, 'You cannot make this change to your own account. Ask another global administrator.');
        }
    }

    /** Throws if the change would leave no active global administrator. */
    private function guardLastGlobal(array $target): void
    {
        if ($target['role'] === 'global_admin' && $target['status'] === 'active' && $this->activeGlobalAdmins() <= 1) {
            throw new HttpError(409, 'This is the only active global administrator. Appoint another first.');
        }
    }

    public function setRole(array $actor, string $id, string $role, string $ip): void
    {
        if (!isset(self::ROLES[$role])) {
            throw new HttpError(400, 'Unknown role.');
        }
        $this->db->beginTransaction();
        try {
            $t = $this->get($id);
            $this->guardOthers($actor, $t);
            if ($role !== 'global_admin') {
                $this->guardLastGlobal($t);
            }
            $this->db->prepare('UPDATE admins SET role = ? WHERE id = ?')->execute([$role, $id]);
            Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'admin.role_changed', 'admin', $id,
                ['username' => $t['username'], 'from' => $t['role'], 'to' => $role], $ip);
            $this->db->commit();
        } catch (\Throwable $e) {
            $this->db->rollBack();
            throw $e;
        }
    }

    public function setStatus(array $actor, string $id, bool $active, string $ip): void
    {
        $this->db->beginTransaction();
        try {
            $t = $this->get($id);
            $this->guardOthers($actor, $t);
            if (!$active) {
                $this->guardLastGlobal($t);
                $this->db->prepare('DELETE FROM admin_sessions WHERE admin_id = ?')->execute([$id]);
            }
            $this->db->prepare('UPDATE admins SET status = ? WHERE id = ?')->execute([$active ? 'active' : 'disabled', $id]);
            Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], $active ? 'admin.enabled' : 'admin.disabled', 'admin', $id,
                ['username' => $t['username']], $ip);
            $this->db->commit();
        } catch (\Throwable $e) {
            $this->db->rollBack();
            throw $e;
        }
    }

    public function unlock(array $actor, string $id, string $ip): void
    {
        $t = $this->get($id);
        $this->db->beginTransaction();
        $this->db->prepare('UPDATE admins SET failed_attempts = 0, locked_until = NULL WHERE id = ?')->execute([$id]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'admin.unlocked', 'admin', $id, ['username' => $t['username']], $ip);
        $this->db->commit();
    }

    /**
     * Clears the second factors, the authenticator and every security key;
     * the administrator enrols again at next sign-in. Ends their sessions.
     */
    public function resetSecondFactor(array $actor, string $id, string $ip): void
    {
        $t = $this->get($id);
        $this->guardOthers($actor, $t);
        $this->db->beginTransaction();
        $this->db->prepare('UPDATE admins SET totp_secret_enc = NULL, totp_last_counter = NULL WHERE id = ?')->execute([$id]);
        $this->db->prepare("UPDATE webauthn_credentials SET revoked_at = ? WHERE owner_type = 'admin' AND owner_id = ? AND revoked_at IS NULL")->execute([Util::sql(), $id]);
        $this->db->prepare('DELETE FROM admin_sessions WHERE admin_id = ?')->execute([$id]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'admin.mfa_reset', 'admin', $id, ['username' => $t['username']], $ip);
        $this->db->commit();
    }

    /** Sets a new temporary password, returned to be shown once, and ends the administrator's sessions. */
    public function resetPassword(array $actor, string $id, string $ip): string
    {
        $t = $this->get($id);
        $this->guardOthers($actor, $t);
        $password = self::temporaryPassword();
        $this->db->beginTransaction();
        $this->db->prepare('UPDATE admins SET password_hash = ?, must_change_password = 1, failed_attempts = 0, locked_until = NULL WHERE id = ?')
            ->execute([Passwords::hash($password), $id]);
        $this->db->prepare('DELETE FROM admin_sessions WHERE admin_id = ?')->execute([$id]);
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], 'admin.password_reset', 'admin', $id, ['username' => $t['username']], $ip);
        $this->db->commit();
        return $password;
    }
}
