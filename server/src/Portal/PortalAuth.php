<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Portal;

use LinTune\Core\Audit;
use LinTune\Core\Config;
use LinTune\Core\HttpError;
use LinTune\Core\Passwords;
use LinTune\Core\RateLimit;
use LinTune\Core\Request;
use LinTune\Core\SecretBox;
use LinTune\Core\Totp;
use LinTune\Core\Util;
use LinTune\Domain\Directory;
use LinTune\Domain\Identity;
use LinTune\Domain\Mail;
use LinTune\Domain\Passkeys;
use LinTune\Domain\SecurityKeys;
use PDO;

/**
 * Sign-in to the self-service portal. People sign in with their username,
 * their password and a code from their authenticator, or one of their
 * recovery codes. Ten failures lock the account for fifteen minutes, which
 * is what Cyber Essentials asks of an internet-facing service. The portal
 * never says whether a username exists.
 */
final class PortalAuth
{
    public const COOKIE = '__Host-lintune_portal';
    public const MAX_FAILURES = 10;
    public const LOCK_SECONDS = 900;
    public const RECOVERY_CODES = 10;
    public const IDLE = 900;
    public const ABSOLUTE = 3600;

    public ?array $user = null;
    public ?array $session = null;

    public function __construct(private PDO $db)
    {
    }

    private static function hashToken(string $t): string
    {
        return hash('sha256', $t);
    }

    public function load(Request $req): void
    {
        $token = $req->cookies[self::COOKIE] ?? '';
        if (!is_string($token) || strlen($token) < 40) {
            return;
        }
        $st = $this->db->prepare('SELECT * FROM portal_sessions WHERE token_hash = ?');
        $st->execute([self::hashToken($token)]);
        $s = $st->fetch();
        if (!$s) {
            return;
        }
        $now = Util::now();
        if (Util::fromSql($s['expires_at']) < $now || $now->getTimestamp() - Util::fromSql($s['last_seen_at'])->getTimestamp() > self::IDLE
            || !hash_equals($s['ua_hash'], hash('sha256', $req->userAgent()))) {
            $this->db->prepare('DELETE FROM portal_sessions WHERE token_hash = ?')->execute([$s['token_hash']]);
            return;
        }
        $u = $this->db->prepare("SELECT u.*, t.slug AS tenant_slug, t.name AS tenant_name FROM users u JOIN tenants t ON t.id = u.tenant_id
                                 WHERE u.id = ? AND u.kind = 'person' AND u.status IN ('staged','active')");
        $u->execute([$s['user_id']]);
        $user = $u->fetch();
        if (!$user) {
            $this->db->prepare('DELETE FROM portal_sessions WHERE token_hash = ?')->execute([$s['token_hash']]);
            return;
        }
        $this->db->prepare('UPDATE portal_sessions SET last_seen_at = ? WHERE token_hash = ?')->execute([Util::sql(), $s['token_hash']]);
        $this->session = $s;
        $this->user = $user;
    }

    public function signedIn(): bool
    {
        return $this->user !== null && $this->session['purpose'] === 'signin' && (int) $this->session['mfa_passed'] === 1;
    }

    public function enrolling(): bool
    {
        return $this->user !== null && $this->session['purpose'] === 'enrol';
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

    private function find(string $tenant, string $username): ?array
    {
        $st = $this->db->prepare("SELECT u.*, t.slug AS tenant_slug FROM users u JOIN tenants t ON t.id = u.tenant_id
                                  WHERE t.slug = ? AND u.username = ? AND u.kind = 'person'");
        $st->execute([$tenant, strtolower(trim($username))]);
        return $st->fetch() ?: null;
    }

    private function locked(array $u): bool
    {
        return $u['locked_until'] !== null && Util::fromSql($u['locked_until']) > Util::now();
    }

    private function fail(array $u, string $action, string $ip): void
    {
        $fails = (int) $u['failed_attempts'] + 1;
        $lock = $fails >= self::MAX_FAILURES ? Util::sql(Util::now()->modify('+' . self::LOCK_SECONDS . ' seconds')) : null;
        $this->db->prepare('UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?')->execute([$lock ? 0 : $fails, $lock, $u['id']]);
        Audit::record($this->db, $u['tenant_id'], 'user', $u['id'], $u['username'], $lock ? 'portal.locked' : $action, 'user', $u['id'], [], $ip);
    }

    private function limit(Request $req, string $what): void
    {
        if (RateLimit::exceeded('portal-' . $what . ':' . $req->ip(), 30, 300)) {
            throw new HttpError(429, 'Too many attempts from this address. Wait a few minutes and try again.');
        }
    }

    private function newSession(Request $req, string $userId, string $purpose, bool $mfa): string
    {
        $token = Util::token(32);
        $now = Util::now();
        $this->db->prepare('INSERT INTO portal_sessions (token_hash, user_id, created_at, last_seen_at, expires_at, ua_hash, csrf_token, purpose, mfa_passed)
                            VALUES (?,?,?,?,?,?,?,?,?)')
            ->execute([self::hashToken($token), $userId, Util::sql($now), Util::sql($now), Util::sql($now->modify('+' . self::ABSOLUTE . ' seconds')),
                       hash('sha256', $req->userAgent()), bin2hex(random_bytes(32)), $purpose, $mfa ? 1 : 0]);
        return $token;
    }

    public function logout(): void
    {
        if ($this->session) {
            $this->db->prepare('DELETE FROM portal_sessions WHERE token_hash = ?')->execute([$this->session['token_hash']]);
        }
    }

    public static function cookie(string $token, int $lifetime = self::ABSOLUTE): string
    {
        return self::COOKIE . '=' . $token . '; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=' . $lifetime;
    }

    // --- sign-in ---

    public function passwordStep(Request $req, string $tenant, string $username, string $password): string
    {
        $this->limit($req, 'login');
        $generic = new HttpError(401, 'The username or password is not correct, or the account is locked.');
        $u = $this->find($tenant, $username);
        if ($u === null || $u['status'] !== 'active' || $this->locked($u) || $u['totp_secret_enc'] === null) {
            Passwords::systemVerify($password, null);
            throw $generic;
        }
        if (!Passwords::systemVerify($password, $u['password_hash'])) {
            $this->fail($u, 'portal.password_failed', $req->ip());
            throw $generic;
        }
        $this->db->prepare('UPDATE users SET failed_attempts = 0 WHERE id = ?')->execute([$u['id']]);
        return $this->newSession($req, $u['id'], 'signin', false);
    }

    /**
     * Checks a code from the authenticator, or failing that a recovery code,
     * which is then spent. Returns 'totp', 'recovery' or null.
     */
    private function checkSecondFactor(array $u, string $code, string $ip): ?string
    {
        if ($u['totp_secret_enc'] !== null) {
            $counter = Totp::verify(SecretBox::open($u['totp_secret_enc']), $code, $u['totp_last_counter'] !== null ? (int) $u['totp_last_counter'] : null);
            if ($counter !== null) {
                $this->db->prepare('UPDATE users SET totp_last_counter = ? WHERE id = ?')->execute([$counter, $u['id']]);
                return 'totp';
            }
        }
        // A touch of the person's YubiKey types a one-time password.
        $otp = strtolower(trim($code));
        if (strlen($otp) === 44) {
            $key = (new SecurityKeys($this->db, $u['tenant_id']))->verifyOtp($u, $otp, (string) Config::get('otp_secret_key', ''));
            return $key !== null ? 'security key' : null;
        }
        $norm = strtoupper(preg_replace('/[^A-Za-z0-9]/', '', $code));
        if (strlen($norm) === 16) {
            $st = $this->db->prepare('UPDATE user_recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL');
            $st->execute([Util::sql(), $u['id'], Directory::hashCode($norm)]);
            if ($st->rowCount() === 1) {
                Audit::record($this->db, $u['tenant_id'], 'user', $u['id'], $u['username'], 'portal.recovery_code_used', 'user', $u['id'], [], $ip);
                return 'recovery';
            }
        }
        return null;
    }

    public function codeStep(Request $req, string $code): ?string
    {
        if ($this->user === null || $this->session['purpose'] !== 'signin') {
            return null;
        }
        if (RateLimit::exceeded('portal-mfa:' . $this->user['id'], 10, 300)) {
            throw new HttpError(429, 'Too many codes tried. Wait a few minutes and sign in again.');
        }
        $this->db->beginTransaction();
        $how = $this->checkSecondFactor($this->user, $code, $req->ip());
        if ($how === null) {
            $this->db->commit();
            $this->fail($this->user, 'portal.code_failed', $req->ip());
            return null;
        }
        $this->db->prepare('UPDATE users SET failed_attempts = 0, last_portal_at = ? WHERE id = ?')->execute([Util::sql(), $this->user['id']]);
        $this->db->prepare('DELETE FROM portal_sessions WHERE token_hash = ?')->execute([$this->session['token_hash']]);
        $token = $this->newSession($req, $this->user['id'], 'signin', true);
        Audit::record($this->db, $this->user['tenant_id'], 'user', $this->user['id'], $this->user['username'], 'portal.signed_in', 'user', $this->user['id'],
            ['second_factor' => $how], $req->ip());
        $this->db->commit();
        return $token;
    }

    public function passkeys(?array $u = null): Passkeys
    {
        $u ??= $this->user;
        return new Passkeys($this->db, $u['tenant_id'], 'user', $u['id']);
    }

    /** Second factor by security key (WebAuthn). */
    public function keyStep(Request $req, array $response): string
    {
        if ($this->user === null || $this->session['purpose'] !== 'signin') {
            throw new HttpError(400, 'Sign in again.');
        }
        try {
            $this->passkeys()->verify('signin', $response);
        } catch (HttpError $e) {
            $this->fail($this->user, 'portal.key_failed', $req->ip());
            throw $e;
        }
        $this->db->beginTransaction();
        $this->db->prepare('UPDATE users SET failed_attempts = 0, last_portal_at = ? WHERE id = ?')->execute([Util::sql(), $this->user['id']]);
        $this->db->prepare('DELETE FROM portal_sessions WHERE token_hash = ?')->execute([$this->session['token_hash']]);
        $token = $this->newSession($req, $this->user['id'], 'signin', true);
        Audit::record($this->db, $this->user['tenant_id'], 'user', $this->user['id'], $this->user['username'], 'portal.signed_in', 'user', $this->user['id'],
            ['second_factor' => 'security key'], $req->ip());
        $this->db->commit();
        return $token;
    }

    // --- enrolment ---

    /** First step of enrolment: the code an administrator gave the person. */
    public function enrolStep(Request $req, string $tenant, string $username, string $code): string
    {
        $this->limit($req, 'enrol');
        $generic = new HttpError(401, 'That username and enrolment code do not match, the code has expired, or the account is locked.');
        $u = $this->find($tenant, $username);
        if ($u === null || !in_array($u['status'], ['staged', 'active'], true) || $this->locked($u) || $u['enrolment_code_hash'] === null) {
            throw $generic;
        }
        if (Util::fromSql($u['enrolment_expires_at']) < Util::now() || !hash_equals($u['enrolment_code_hash'], Directory::hashCode($code))) {
            $this->fail($u, 'portal.enrolment_failed', $req->ip());
            throw $generic;
        }
        $token = $this->newSession($req, $u['id'], 'enrol', false);
        $this->db->prepare('UPDATE portal_sessions SET pending_totp_enc = ? WHERE token_hash = ?')
            ->execute([SecretBox::seal(Totp::newSecret()), self::hashToken($token)]);
        return $token;
    }

    public function pendingSecret(): ?string
    {
        return $this->session['pending_totp_enc'] !== null ? SecretBox::open($this->session['pending_totp_enc']) : null;
    }

    /**
     * Completes enrolment: sets the password and authenticator, spends the
     * enrolment code, and returns [new session token, recovery codes].
     */
    public function completeEnrolment(Request $req, string $password, string $again, string $code): array
    {
        if (!$this->enrolling()) {
            throw new HttpError(400, 'Start again with your enrolment code.');
        }
        $u = $this->user;
        if ($password !== $again) {
            throw new HttpError(400, 'The two passwords do not match.');
        }
        if (($p = Passwords::problem($password, $u['username'])) !== null) {
            throw new HttpError(400, $p);
        }
        $secret = $this->pendingSecret() ?? throw new HttpError(400, 'Start again with your enrolment code.');
        $counter = Totp::verify($secret, $code, null);
        if ($counter === null) {
            throw new HttpError(400, 'The authenticator code was not accepted. Check the time on your phone and enter the code it shows now.');
        }
        $codes = self::recoveryCodes();
        $this->db->beginTransaction();
        $this->db->prepare("UPDATE users SET password_hash = ?, password_changed_at = ?, totp_secret_enc = ?, totp_last_counter = ?, enrolment_code_hash = NULL,
                                             enrolment_expires_at = NULL, failed_attempts = 0, locked_until = NULL, last_portal_at = ?,
                                             status = IF(status = 'staged', 'active', status) WHERE id = ?")
            ->execute([Passwords::systemHash($password), Util::sql(), SecretBox::seal($secret), $counter, Util::sql(), $u['id']]);
        $this->storeRecoveryCodes($u['id'], $codes);
        $this->db->prepare('DELETE FROM portal_sessions WHERE user_id = ?')->execute([$u['id']]);
        $token = $this->newSession($req, $u['id'], 'signin', true);
        Audit::record($this->db, $u['tenant_id'], 'user', $u['id'], $u['username'], 'portal.enrolled', 'user', $u['id'], [], $req->ip());
        Identity::touch($this->db, $u['tenant_id']);
        $this->db->commit();
        return [$token, $codes];
    }

    public static function recoveryCodes(): array
    {
        $alphabet = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
        $out = [];
        for ($n = 0; $n < self::RECOVERY_CODES; $n++) {
            $c = '';
            for ($i = 0; $i < 16; $i++) {
                $c .= $alphabet[random_int(0, strlen($alphabet) - 1)];
            }
            $out[] = implode('-', str_split($c, 4));
        }
        return $out;
    }

    private function storeRecoveryCodes(string $userId, array $codes): void
    {
        $this->db->prepare('DELETE FROM user_recovery_codes WHERE user_id = ?')->execute([$userId]);
        $ins = $this->db->prepare('INSERT INTO user_recovery_codes (user_id, code_hash, created_at) VALUES (?,?,?)');
        foreach ($codes as $c) {
            $ins->execute([$userId, Directory::hashCode($c), Util::sql()]);
        }
    }

    public function recoveryRemaining(): int
    {
        $st = $this->db->prepare('SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = ? AND used_at IS NULL');
        $st->execute([$this->user['id']]);
        return (int) $st->fetchColumn();
    }

    public function newRecoveryCodes(Request $req, string $code): array
    {
        $u = $this->user;
        $this->db->beginTransaction();
        if ($this->checkSecondFactor($u, $code, $req->ip()) !== 'totp') {
            $this->db->commit();
            throw new HttpError(400, 'Enter a code from your authenticator to make new recovery codes.');
        }
        $codes = self::recoveryCodes();
        $this->storeRecoveryCodes($u['id'], $codes);
        Audit::record($this->db, $u['tenant_id'], 'user', $u['id'], $u['username'], 'portal.recovery_codes_renewed', 'user', $u['id'], [], $req->ip());
        $this->db->commit();
        return $codes;
    }

    // --- passwords ---

    /**
     * Sets a new password for the person, or for their administrative
     * account, after checking their second factor. With $current the person
     * is changing it while signed in; without it they have forgotten it.
     */
    public function setPassword(Request $req, array $u, array $target, ?string $current, string $code, string $new, string $again): void
    {
        if ($current !== null && !Passwords::systemVerify($current, $target['password_hash'])) {
            $this->fail($u, 'portal.password_failed', $req->ip());
            throw new HttpError(400, 'Your current password was not correct.');
        }
        // The second factor is checked before anything is said about the new
        // password, so that the answers cannot be used to test passwords.
        $this->db->beginTransaction();
        $how = $this->checkSecondFactor($u, $code, $req->ip());
        if ($how === null) {
            $this->db->commit();
            $this->fail($u, 'portal.code_failed', $req->ip());
            throw new HttpError(400, 'The authenticator or recovery code was not accepted.');
        }
        $problem = match (true) {
            $new !== $again => 'The two new passwords do not match.',
            ($p = Passwords::problem($new, $target['username'])) !== null => $p,
            $target['id'] !== $u['id'] && Passwords::systemVerify($new, $u['password_hash']) => 'Your administrative account needs a different password from your everyday one.',
            Passwords::systemVerify($new, $target['password_hash']) => 'The new password must differ from the old one.',
            default => null,
        };
        if ($problem !== null) {
            $this->db->rollBack(); // the code is not spent
            throw new HttpError(400, $problem);
        }
        $this->db->prepare('UPDATE users SET password_hash = ?, password_changed_at = ?, failed_attempts = 0, locked_until = NULL WHERE id = ?')
            ->execute([Passwords::systemHash($new), Util::sql(), $target['id']]);
        if ($target['id'] === $u['id']) {
            // End every other session of this person.
            $this->db->prepare('DELETE FROM portal_sessions WHERE user_id = ? AND token_hash <> ?')->execute([$u['id'], $this->session['token_hash'] ?? '']);
        }
        $action = $target['id'] !== $u['id'] ? ($current === null ? 'portal.admin_password_set' : 'portal.admin_password_changed')
            : ($current === null ? 'portal.password_reset' : 'portal.password_changed');
        Audit::record($this->db, $u['tenant_id'], 'user', $u['id'], $u['username'], $action, 'user', $target['id'],
            ['account' => $target['username'], 'second_factor' => $how], $req->ip());
        Identity::touch($this->db, $u['tenant_id']);
        if ($u['email'] !== '') {
            Mail::queue($this->db, $u['email'], 'Your password was changed',
                "Hello {$u['display_name']},\n\nThe password of your account {$target['username']} was " . ($current === null ? 'reset' : 'changed')
                . ' in the LinTune self-service portal at ' . gmdate('Y-m-d H:i') . " UTC. It takes effect on each computer and server at its next check-in, usually within a few minutes.\n\nIf this was not you, tell your IT team straight away.\n");
        }
        $this->db->commit();
    }

    /** The forgotten-password route: username, second factor, new password. */
    public function reset(Request $req, string $tenant, string $username, string $code, string $new, string $again): void
    {
        $this->limit($req, 'reset');
        $u = $this->find($tenant, $username);
        $generic = new HttpError(401, 'The username or code is not correct, or the account is locked.');
        if ($u === null || $u['status'] !== 'active' || $this->locked($u) || $u['totp_secret_enc'] === null) {
            throw $generic;
        }
        try {
            $this->setPassword($req, $u, $u, null, $code, $new, $again);
        } catch (HttpError $e) {
            throw str_contains($e->getMessage(), 'code was not accepted') ? $generic : $e;
        }
        $this->db->prepare('DELETE FROM portal_sessions WHERE user_id = ?')->execute([$u['id']]);
    }

    public static function config(string $key, mixed $default = null): mixed
    {
        return Config::get($key, $default);
    }
}
