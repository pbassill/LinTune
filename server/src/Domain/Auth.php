<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\Config;
use LinTune\Core\HttpError;
use LinTune\Core\Passwords;
use LinTune\Core\RateLimit;
use LinTune\Core\Request;
use LinTune\Core\SecretBox;
use LinTune\Core\Totp;
use LinTune\Core\Util;
use PDO;

/**
 * Console sign-in. Every session needs two factors: a password, then a code
 * from an authenticator. A session that has passed only the first factor can
 * do nothing but complete the second.
 */
final class Auth
{
    public const COOKIE = '__Host-lintune_console';
    public const MAX_FAILURES = 10;          // Cyber Essentials: lock after no more than 10
    public const LOCK_SECONDS = 900;

    public ?array $admin = null;
    public ?array $session = null;

    public function __construct(private PDO $db)
    {
    }

    private static function hashToken(string $t): string
    {
        return hash('sha256', $t);
    }

    /** Loads the session named by the cookie, enforcing idle and absolute limits. */
    public function load(Request $req): void
    {
        $token = $req->cookies[self::COOKIE] ?? '';
        if (!is_string($token) || strlen($token) < 40) {
            return;
        }
        $st = $this->db->prepare('SELECT s.*, a.id AS a_id FROM admin_sessions s JOIN admins a ON a.id = s.admin_id WHERE s.token_hash = ?');
        $st->execute([self::hashToken($token)]);
        $s = $st->fetch();
        if (!$s) {
            return;
        }
        $now = Util::now();
        $idle = (int) Config::get('session_idle', 1800);
        if (Util::fromSql($s['expires_at']) < $now
            || $now->getTimestamp() - Util::fromSql($s['last_seen_at'])->getTimestamp() > $idle
            || !hash_equals($s['ua_hash'], hash('sha256', $req->userAgent()))) {
            $this->db->prepare('DELETE FROM admin_sessions WHERE token_hash = ?')->execute([$s['token_hash']]);
            return;
        }
        $a = $this->db->prepare("SELECT a.*, t.slug AS tenant_slug, t.name AS tenant_name FROM admins a JOIN tenants t ON t.id = a.tenant_id WHERE a.id = ? AND a.status = 'active'");
        $a->execute([$s['admin_id']]);
        $admin = $a->fetch();
        if (!$admin) {
            return;
        }
        $this->db->prepare('UPDATE admin_sessions SET last_seen_at = ? WHERE token_hash = ?')->execute([Util::sql(), $s['token_hash']]);
        $this->session = $s;
        $this->admin = $admin;
    }

    public function fullyAuthenticated(): bool
    {
        return $this->admin !== null && (int) $this->session['mfa_passed'] === 1;
    }

    /** First factor. Returns the new session token, or throws with a generic message. */
    public function passwordStep(Request $req, string $tenantSlug, string $username, string $password): string
    {
        $generic = new HttpError(401, 'The username or password is not correct, or the account is locked.');
        if (RateLimit::exceeded('login-ip:' . $req->ip(), 30, 300)) {
            throw new HttpError(429, 'Too many sign-in attempts from this address. Wait a few minutes and try again.');
        }
        $st = $this->db->prepare("SELECT a.* FROM admins a JOIN tenants t ON t.id = a.tenant_id WHERE t.slug = ? AND a.username = ?");
        $st->execute([$tenantSlug, $username]);
        $a = $st->fetch();
        if (!$a) {
            password_verify($password, '$argon2id$v=19$m=65536,t=4,p=1$c29tZXNhbHRzb21lc2FsdA$0000000000000000000000000000000000000000000'); // even out timing
            throw $generic;
        }
        $now = Util::now();
        if ($a['status'] !== 'active' || ($a['locked_until'] !== null && Util::fromSql($a['locked_until']) > $now)) {
            throw $generic;
        }
        if (!password_verify($password, $a['password_hash'])) {
            $fails = (int) $a['failed_attempts'] + 1;
            $lock = $fails >= self::MAX_FAILURES ? Util::sql($now->modify('+' . self::LOCK_SECONDS . ' seconds')) : null;
            $this->db->prepare('UPDATE admins SET failed_attempts = ?, locked_until = ? WHERE id = ?')
                ->execute([$lock ? 0 : $fails, $lock, $a['id']]);
            Audit::record($this->db, $a['tenant_id'], 'admin', $a['id'], $a['username'], $lock ? 'auth.locked' : 'auth.password_failed', 'admin', $a['id'], [], $req->ip());
            throw $generic;
        }
        if (password_needs_rehash($a['password_hash'], PASSWORD_ARGON2ID)) {
            $this->db->prepare('UPDATE admins SET password_hash = ? WHERE id = ?')->execute([Passwords::hash($password), $a['id']]);
        }
        $this->db->prepare('UPDATE admins SET failed_attempts = 0, locked_until = NULL WHERE id = ?')->execute([$a['id']]);
        return $this->newSession($req, $a['id'], false);
    }

    private function newSession(Request $req, string $adminId, bool $mfa): string
    {
        $token = Util::token(32);
        $now = Util::now();
        $abs = (int) Config::get('session_absolute', 28800);
        $this->db->prepare('INSERT INTO admin_sessions (token_hash, admin_id, created_at, last_seen_at, expires_at, ip, ua_hash, mfa_passed, csrf_token)
                            VALUES (?,?,?,?,?,?,?,?,?)')
            ->execute([self::hashToken($token), $adminId, Util::sql($now), Util::sql($now), Util::sql($now->modify("+{$abs} seconds")),
                       $req->ip(), hash('sha256', $req->userAgent()), $mfa ? 1 : 0, bin2hex(random_bytes(32))]);
        return $token;
    }

    /** The signed-in administrator's security keys (WebAuthn). */
    public function passkeys(): Passkeys
    {
        return new Passkeys($this->db, $this->admin['tenant_id'], 'admin', $this->admin['id']);
    }

    /**
     * Second factor by security key. Once an administrator has a key, it is
     * the only second factor accepted: the authenticator app no longer is.
     */
    public function keyStep(Request $req, array $response): string
    {
        $this->passkeys()->verify('signin', $response);
        $this->db->beginTransaction();
        $this->db->prepare('UPDATE admins SET last_login_at = ? WHERE id = ?')->execute([Util::sql(), $this->admin['id']]);
        $this->db->prepare('DELETE FROM admin_sessions WHERE token_hash = ?')->execute([$this->session['token_hash']]);
        $token = $this->newSession($req, $this->admin['id'], true);
        Audit::record($this->db, $this->admin['tenant_id'], 'admin', $this->admin['id'], $this->admin['username'], 'auth.signed_in', 'admin', $this->admin['id'],
            ['second_factor' => 'security key'], $req->ip());
        $this->db->commit();
        return $token;
    }

    /** True if the signed-in administrator has an authenticator enrolled. */
    public function hasAuthenticator(): bool
    {
        return $this->admin !== null && $this->admin['totp_secret_enc'] !== null;
    }

    /** Starts authenticator enrolment; returns the secret to show once. */
    public function beginEnrolment(): string
    {
        $secret = Totp::newSecret();
        $this->db->prepare('UPDATE admin_sessions SET pending_totp_enc = ? WHERE token_hash = ?')
            ->execute([SecretBox::seal($secret), $this->session['token_hash']]);
        return $secret;
    }

    public function pendingSecret(): ?string
    {
        return $this->session['pending_totp_enc'] !== null ? SecretBox::open($this->session['pending_totp_enc']) : null;
    }

    /**
     * Second factor. On success the session is replaced by a fresh one that
     * has passed both factors, and the new token is returned.
     */
    public function codeStep(Request $req, string $code): ?string
    {
        if ($this->admin === null) {
            return null;
        }
        if (RateLimit::exceeded('mfa:' . $this->admin['id'], 10, 300)) {
            throw new HttpError(429, 'Too many codes tried. Wait a few minutes and sign in again.');
        }
        if ($this->passkeys()->has()) {
            return null; // a security key is required
        }
        $enrolling = !$this->hasAuthenticator();
        $secret = $enrolling ? $this->pendingSecret() : SecretBox::open($this->admin['totp_secret_enc']);
        if ($secret === null) {
            return null;
        }
        $last = $this->admin['totp_last_counter'] !== null ? (int) $this->admin['totp_last_counter'] : null;
        $counter = Totp::verify($secret, $code, $last);
        if ($counter === null) {
            Audit::record($this->db, $this->admin['tenant_id'], 'admin', $this->admin['id'], $this->admin['username'], 'auth.code_failed', 'admin', $this->admin['id'], [], $req->ip());
            return null;
        }
        $this->db->beginTransaction();
        if ($enrolling) {
            $this->db->prepare('UPDATE admins SET totp_secret_enc = ?, totp_last_counter = ? WHERE id = ?')
                ->execute([SecretBox::seal($secret), $counter, $this->admin['id']]);
            Audit::record($this->db, $this->admin['tenant_id'], 'admin', $this->admin['id'], $this->admin['username'], 'auth.authenticator_enrolled', 'admin', $this->admin['id'], [], $req->ip());
        } else {
            $this->db->prepare('UPDATE admins SET totp_last_counter = ? WHERE id = ?')->execute([$counter, $this->admin['id']]);
        }
        $this->db->prepare('UPDATE admins SET last_login_at = ? WHERE id = ?')->execute([Util::sql(), $this->admin['id']]);
        $this->db->prepare('DELETE FROM admin_sessions WHERE token_hash = ?')->execute([$this->session['token_hash']]);
        $token = $this->newSession($req, $this->admin['id'], true);
        Audit::record($this->db, $this->admin['tenant_id'], 'admin', $this->admin['id'], $this->admin['username'], 'auth.signed_in', 'admin', $this->admin['id'], [], $req->ip());
        $this->db->commit();
        return $token;
    }

    public function logout(): void
    {
        if ($this->session) {
            $this->db->prepare('DELETE FROM admin_sessions WHERE token_hash = ?')->execute([$this->session['token_hash']]);
        }
    }

    public function csrf(): string
    {
        return $this->session['csrf_token'] ?? '';
    }

    public function checkCsrf(Request $req): void
    {
        $t = $req->input('_csrf');
        if ($this->session === null || $t === '' || !hash_equals($this->session['csrf_token'], $t)) {
            throw new HttpError(400, 'This form has expired. Go back, reload the page and try again.');
        }
    }

    /** Roles and what each may do in this release. */
    public const PERMISSIONS = [
        'global_admin'  => ['view', 'systems.manage', 'tokens.manage', 'groups.manage', 'admins.manage', 'audit.view', 'users.manage', 'access.manage', 'access.approve', 'keys.manage', 'breakglass.request', 'apps.manage', 'config.manage', 'support.open', 'help.answer', 'recordings.view', 'recordings.manage', 'scripts.approve'],
        'systems_admin' => ['view', 'systems.manage', 'tokens.manage', 'groups.manage', 'breakglass.request', 'apps.manage', 'config.manage', 'support.open', 'help.answer'],
        'user_admin'    => ['view', 'users.manage', 'keys.manage', 'help.answer'],
        'auditor'       => ['view', 'audit.view', 'recordings.view'],
    ];

    public function can(string $permission): bool
    {
        return $this->admin !== null && in_array($permission, self::PERMISSIONS[$this->admin['role']] ?? [], true);
    }

    public function require(string $permission): void
    {
        if (!$this->can($permission)) {
            throw new HttpError(403, 'Your role does not allow this.');
        }
    }

    public static function cookie(string $token, int $lifetime): string
    {
        return self::COOKIE . '=' . $token . '; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=' . $lifetime;
    }
}
