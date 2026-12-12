<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Portal;

use LinTune\Core\Config;
use LinTune\Core\HttpError;
use LinTune\Core\Request;
use LinTune\Core\Response;
use LinTune\Core\Router;
use LinTune\Core\Totp;
use LinTune\Core\Util;
use LinTune\Core\View;
use LinTune\Domain\Directory;
use LinTune\Domain\SshKeys;
use PDO;

/**
 * The self-service portal, where people set up their sign-in, change or
 * reset their password, and where administrators keep their SSH keys and
 * collect their daily certificates. It runs as its own Apache instance and
 * account, holds no key, and cannot reach the signing service.
 */
final class Portal
{
    private const PRE_COOKIE = '__Host-lintune_portal_pre';
    private const THEME_COOKIE = '__Host-lintune_portal_theme';

    public const MESSAGES = [
        'signed_out' => 'You have signed out.',
        'password' => 'Your password has been changed. It reaches each computer and server at its next check-in, usually within a few minutes.',
        'admin_password' => 'The password of your administrative account has been changed. It reaches each server at its next check-in.',
        'reset' => 'Your password has been reset. Sign in with the new one.',
        'key_added' => 'The key has been registered.',
        'key_revoked' => 'The key has been revoked. Certificates already issued for it expire within a day.',
        'certificate' => 'Your certificate has been requested. It is issued within a few seconds; reload this page to collect it.',
        'theme' => 'Your display preference has been saved on this device.',
    ];

    private PortalAuth $auth;
    private array $theme;

    public function __construct(private PDO $db, private Request $req)
    {
        $this->auth = new PortalAuth($db);
        $t = explode('.', (string) ($req->cookies[self::THEME_COOKIE] ?? 'auto.green'));
        $this->theme = [in_array($t[0] ?? '', ['auto', 'light', 'dark', 'vt100'], true) ? $t[0] : 'auto',
                        in_array($t[1] ?? '', ['green', 'amber', 'white'], true) ? $t[1] : 'green'];
        View::$area = 'portal';
    }

    public function handle(): Response
    {
        $this->auth->load($this->req);
        $r = new Router();
        $r->add('GET', '/', fn() => $this->home());
        $r->add('GET', '/login', fn() => $this->loginForm());
        $r->add('POST', '/login', fn() => $this->login());
        $r->add('GET', '/mfa', fn() => $this->mfaForm());
        $r->add('POST', '/mfa', fn() => $this->mfa());
        $r->add('POST', '/logout', fn() => $this->logout());
        $r->add('GET', '/enrol', fn() => $this->enrolForm());
        $r->add('POST', '/enrol', fn() => $this->enrol());
        $r->add('GET', '/enrol/setup', fn() => $this->setupForm());
        $r->add('POST', '/enrol/setup', fn() => $this->setup());
        $r->add('GET', '/reset', fn() => $this->resetForm());
        $r->add('POST', '/reset', fn() => $this->reset());
        $r->add('POST', '/password', fn() => $this->password(false));
        $r->add('POST', '/admin-password', fn() => $this->password(true));
        $r->add('POST', '/recovery-codes', fn() => $this->recoveryCodes());
        $r->add('POST', '/keys', fn() => $this->addKey());
        $r->add('POST', '/keys/{id}/revoke', fn($q, $p) => $this->keyAction($p['id'], 'revoke'));
        $r->add('POST', '/keys/{id}/certificate', fn($q, $p) => $this->keyAction($p['id'], 'certificate'));
        $r->add('GET', '/certificates/{id}', fn($q, $p) => $this->certificate($p['id']));
        $r->add('POST', '/theme', fn() => $this->saveTheme());
        return $r->dispatch($this->req);
    }

    private function page(string $template, string $title, array $vars = [], int $status = 200): Response
    {
        $m = $this->req->q('m');
        $r = new Response(View::render($template, $vars + [
            'title' => $title, 'auth' => $this->auth, 'user' => $this->auth->user, 'csrf' => $this->auth->csrf(),
            'flash' => self::MESSAGES[$m] ?? null, 'theme' => $this->theme[0], 'variant' => $this->theme[1],
            'tenant' => $this->req->input('tenant', (string) Config::get('default_tenant', '')),
        ]), $status);
        return $r;
    }

    private function withSession(Response $r, string $token): Response
    {
        $r->headers['Set-Cookie'] = PortalAuth::cookie($token);
        return $r;
    }

    /** A pre-session token for forms shown before sign-in, so that they cannot be submitted from elsewhere. */
    private function preForm(string $template, string $title, array $vars = [], int $status = 200): Response
    {
        $pre = Util::token(24);
        $r = $this->page($template, $title, $vars + ['pre' => $pre], $status);
        $r->headers['Set-Cookie'] = self::PRE_COOKIE . '=' . $pre . '; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=900';
        return $r;
    }

    private function checkPre(): bool
    {
        $pre = $this->req->cookies[self::PRE_COOKIE] ?? '';
        return is_string($pre) && $pre !== '' && hash_equals($pre, $this->req->input('_pre'));
    }

    private function gate(bool $post = false): array
    {
        if (!$this->auth->signedIn()) {
            throw new PortalRedirect($this->auth->user !== null && $this->auth->session['purpose'] === 'signin' ? '/mfa' : '/login');
        }
        if ($post) {
            $this->auth->checkCsrf($this->req);
        }
        return $this->auth->user;
    }

    private function adminAccount(array $u): ?array
    {
        return (new Directory($this->db, $u['tenant_id']))->adminOf($u['id']);
    }

    // --- signing in ---

    private function loginForm(?string $error = null, int $status = 200): Response
    {
        if ($this->auth->signedIn()) {
            return Response::redirect('/');
        }
        return $this->preForm('login', 'Sign in', ['error' => $error], $status);
    }

    private function login(): Response
    {
        if (!$this->checkPre()) {
            return $this->loginForm('The form expired. Please try again.', 400);
        }
        try {
            $token = $this->auth->passwordStep($this->req, $this->req->input('tenant'), $this->req->input('username'), (string) ($this->req->post['password'] ?? ''));
        } catch (HttpError $e) {
            return $this->loginForm($e->getMessage(), $e->status);
        }
        return $this->withSession(Response::redirect('/mfa'), $token);
    }

    private function mfaForm(?string $error = null): Response
    {
        if ($this->auth->user === null || $this->auth->session['purpose'] !== 'signin') {
            return Response::redirect('/login');
        }
        if ($this->auth->signedIn()) {
            return Response::redirect('/');
        }
        return $this->page('mfa', 'Enter your code', ['error' => $error]);
    }

    private function mfa(): Response
    {
        if ($this->auth->user === null) {
            return Response::redirect('/login');
        }
        $this->auth->checkCsrf($this->req);
        try {
            $token = $this->auth->codeStep($this->req, $this->req->input('code'));
        } catch (HttpError) {
            $this->auth->logout();
            return Response::redirect('/login');
        }
        if ($token === null) {
            return $this->mfaForm('That code was not accepted. Codes change every 30 seconds and each can be used once.');
        }
        return $this->withSession(Response::redirect('/'), $token);
    }

    private function logout(): Response
    {
        $this->auth->checkCsrf($this->req);
        $this->auth->logout();
        $r = Response::redirect('/login?m=signed_out');
        $r->headers['Set-Cookie'] = PortalAuth::COOKIE . '=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0';
        return $r;
    }

    // --- enrolment ---

    private function enrolForm(?string $error = null, int $status = 200): Response
    {
        return $this->preForm('enrol', 'Set up your account', ['error' => $error], $status);
    }

    private function enrol(): Response
    {
        if (!$this->checkPre()) {
            return $this->enrolForm('The form expired. Please try again.', 400);
        }
        try {
            $token = $this->auth->enrolStep($this->req, $this->req->input('tenant'), $this->req->input('username'), $this->req->input('code'));
        } catch (HttpError $e) {
            return $this->enrolForm($e->getMessage(), $e->status);
        }
        return $this->withSession(Response::redirect('/enrol/setup'), $token);
    }

    private function setupForm(?string $error = null, int $status = 200): Response
    {
        if (!$this->auth->enrolling()) {
            return Response::redirect('/enrol');
        }
        $secret = $this->auth->pendingSecret();
        $u = $this->auth->user;
        return $this->page('setup', 'Choose a password and set up your authenticator', ['error' => $error, 'secret' => $secret,
            'uri' => Totp::uri($secret, $u['username'] . '@' . $u['tenant_slug'], 'LinTune portal')], $status);
    }

    private function setup(): Response
    {
        if (!$this->auth->enrolling()) {
            return Response::redirect('/enrol');
        }
        $this->auth->checkCsrf($this->req);
        try {
            [$token, $codes] = $this->auth->completeEnrolment($this->req, (string) ($this->req->post['password'] ?? ''),
                (string) ($this->req->post['again'] ?? ''), $this->req->input('code'));
        } catch (HttpError $e) {
            return $this->setupForm($e->getMessage(), $e->status);
        }
        // The recovery codes are shown once, in this response.
        return $this->withSession($this->page('codes', 'Your recovery codes', ['codes' => $codes, 'first' => true]), $token);
    }

    // --- forgotten password ---

    private function resetForm(?string $error = null, int $status = 200): Response
    {
        return $this->preForm('reset', 'Reset your password', ['error' => $error], $status);
    }

    private function reset(): Response
    {
        if (!$this->checkPre()) {
            return $this->resetForm('The form expired. Please try again.', 400);
        }
        try {
            $this->auth->reset($this->req, $this->req->input('tenant'), $this->req->input('username'), $this->req->input('code'),
                (string) ($this->req->post['new'] ?? ''), (string) ($this->req->post['again'] ?? ''));
        } catch (HttpError $e) {
            return $this->resetForm($e->getMessage(), $e->status);
        }
        return Response::redirect('/login?m=reset');
    }

    // --- signed in ---

    private function home(?string $error = null, ?string $section = null, int $status = 200): Response
    {
        $u = $this->gate();
        $admin = $this->adminAccount($u);
        $keys = new SshKeys($this->db, $u['tenant_id']);
        return $this->page('home', 'Your account', ['error' => $error, 'section' => $section, 'admin' => $admin,
            'keys' => $admin ? $keys->keys($admin['id']) : [], 'certs' => $admin ? $keys->certificates($admin['id']) : [],
            'recovery' => $this->auth->recoveryRemaining(), 'groups' => (new Directory($this->db, $u['tenant_id']))->groupsOf($u['id'])], $status);
    }

    private function password(bool $forAdmin): Response
    {
        $u = $this->gate(true);
        $target = $forAdmin ? $this->adminAccount($u) : $u;
        if ($target === null || ($forAdmin && $target['status'] !== 'active')) {
            throw new HttpError(404, 'You have no active administrative account.');
        }
        try {
            $this->auth->setPassword($this->req, $u, $target, $forAdmin ? null : (string) ($this->req->post['current'] ?? ''),
                $this->req->input('code'), (string) ($this->req->post['new'] ?? ''), (string) ($this->req->post['again'] ?? ''));
        } catch (HttpError $e) {
            return $this->home($e->getMessage(), $forAdmin ? 'admin' : 'password', $e->status);
        }
        return Response::redirect('/?m=' . ($forAdmin ? 'admin_password' : 'password'));
    }

    private function recoveryCodes(): Response
    {
        $this->gate(true);
        try {
            $codes = $this->auth->newRecoveryCodes($this->req, $this->req->input('code'));
        } catch (HttpError $e) {
            return $this->home($e->getMessage(), 'recovery', $e->status);
        }
        return $this->page('codes', 'Your new recovery codes', ['codes' => $codes, 'first' => false]);
    }

    private function addKey(): Response
    {
        $u = $this->gate(true);
        $admin = $this->adminAccount($u) ?? throw new HttpError(404, 'You have no administrative account.');
        try {
            (new SshKeys($this->db, $u['tenant_id']))->add($admin, $u, (string) ($this->req->post['key'] ?? ''), $this->req->input('label'), $this->req->ip());
        } catch (HttpError $e) {
            return $this->home($e->getMessage(), 'keys', $e->status);
        }
        return Response::redirect('/?m=key_added#keys');
    }

    private function keyAction(string $id, string $op): Response
    {
        $u = $this->gate(true);
        $admin = $this->adminAccount($u) ?? throw new HttpError(404, 'You have no administrative account.');
        if (!Util::isUuid($id)) {
            throw new HttpError(404, 'No such key.');
        }
        $keys = new SshKeys($this->db, $u['tenant_id']);
        try {
            if ($op === 'revoke') {
                $keys->revoke($admin, $u, $id, $this->req->ip());
            } else {
                $keys->request($admin, $u, $id, $this->req->ip());
            }
        } catch (HttpError $e) {
            return $this->home($e->getMessage(), 'keys', $e->status);
        }
        return Response::redirect('/?m=' . ($op === 'revoke' ? 'key_revoked' : 'certificate') . '#keys');
    }

    private function certificate(string $id): Response
    {
        $u = $this->gate();
        $admin = $this->adminAccount($u) ?? throw new HttpError(404, 'No such certificate.');
        $st = $this->db->prepare("SELECT * FROM ssh_certificates WHERE id = ? AND user_id = ? AND status = 'issued' AND valid_before > UTC_TIMESTAMP()");
        $st->execute([ctype_digit($id) ? (int) $id : 0, $admin['id']]);
        $c = $st->fetch() ?: throw new HttpError(404, 'No such certificate, or it has expired.');
        return new Response($c['certificate'] . "\n", 200, [
            'Content-Type' => 'text/plain; charset=utf-8',
            'Content-Disposition' => 'attachment; filename="' . $admin['username'] . '-cert.pub"',
        ]);
    }

    private function saveTheme(): Response
    {
        $theme = $this->req->input('theme');
        $variant = $this->req->input('vt100_variant', 'green');
        if (!in_array($theme, ['auto', 'light', 'dark', 'vt100'], true) || !in_array($variant, ['green', 'amber', 'white'], true)) {
            throw new HttpError(400, 'Unknown display preference.');
        }
        $back = $this->auth->signedIn() ? '/' : '/login';
        $r = Response::redirect($back . '?m=theme');
        $r->headers['Set-Cookie'] = self::THEME_COOKIE . '=' . $theme . '.' . $variant . '; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=31536000';
        return $r;
    }
}

/** Thrown to send the browser elsewhere, for example to sign in. */
final class PortalRedirect extends \RuntimeException
{
    public function __construct(public readonly string $to)
    {
        parent::__construct('redirect');
    }
}
