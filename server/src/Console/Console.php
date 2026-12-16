<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Console;

use LinTune\Core\Audit;
use LinTune\Core\Config;
use LinTune\Core\HttpError;
use LinTune\Core\Passwords;
use LinTune\Core\Request;
use LinTune\Core\Response;
use LinTune\Core\Router;
use LinTune\Core\SecretBox;
use LinTune\Core\Totp;
use LinTune\Core\Util;
use LinTune\Core\View;
use LinTune\Domain\Admins;
use LinTune\Domain\Assets;
use LinTune\Domain\Auth;
use LinTune\Domain\Passkeys;
use LinTune\Domain\Builds;
use LinTune\Domain\Discovery;
use LinTune\Domain\Events;
use LinTune\Domain\Notifier;
use LinTune\Domain\Estate;
use PDO;

/** The administrator console. */
final class Console
{
    use IdentityPages;
    use KeyPages;
    use AppPages;
    use PatchPages;
    use VulnPages;
    use ConfigPages;
    use StandardPages;
    use DiskPages;
    use AppConfigPages;
    use SupportPages;
    use RolePages;
    use PrinterPages;
    use HelpPages;
    use RecordingPages;
    use SessionPages;

    private const PRE_COOKIE = '__Host-lintune_pre';

    /** Fixed confirmation messages, chosen by key so nothing from the URL is echoed. */
    public const MESSAGES = [
        'approved' => 'The system has been approved. Its first manifest will be signed within a minute.',
        'retired' => 'The system has been retired and its certificates revoked.',
        'class' => 'The system class has been changed.',
        'inventory' => 'A fresh inventory has been requested; it arrives at the next heartbeat.',
        'group_created' => 'The group has been created.',
        'group_deleted' => 'The group has been deleted.',
        'member_added' => 'The system has been added to the group.',
        'member_removed' => 'The system has been removed from the group.',
        'token_revoked' => 'The token has been revoked.',
        'theme' => 'Your display preference has been saved.',
        'password' => 'Your password has been changed.',
        'admin_role' => 'The role has been changed.',
        'admin_disabled' => 'The administrator has been disabled and signed out.',
        'admin_enabled' => 'The administrator has been enabled.',
        'admin_unlocked' => 'The account has been unlocked.',
        'admin_mfa' => 'The second factor has been reset. They will enrol a new authenticator at their next sign-in.',
        'asset_created' => 'The asset has been registered.',
        'asset_deleted' => 'The asset record has been deleted.',
        'label' => 'The labels have been updated.',
        'mode' => 'The mode has been changed. The system receives a newly signed manifest at its next check-in.',
        'acknowledged' => 'The alert has been acknowledged.',
        'rule_created' => 'The notification rule has been created.',
        'rule_deleted' => 'The notification rule has been deleted.',
        'rule_test' => 'A test notification has been queued; the worker sends it within a minute. Its result appears under recent deliveries.',
        'signed_out' => 'You have signed out.',
    ];

    private Auth $auth;

    public function __construct(private PDO $db, private Request $req)
    {
        $this->auth = new Auth($db);
    }

    public function handle(): Response
    {
        $this->auth->load($this->req);
        $r = new Router();
        $r->add('GET', '/login', fn() => $this->loginForm());
        $r->add('POST', '/login', fn() => $this->login());
        $r->add('GET', '/mfa', fn() => $this->mfaForm());
        $r->add('POST', '/mfa', fn() => $this->mfa());
        $r->add('POST', '/logout', fn() => $this->logout());

        $r->add('GET', '/', fn() => $this->dashboard());
        $r->add('GET', '/systems', fn() => $this->systems());
        $r->add('GET', '/systems/{id}', fn($q, $p) => $this->system($p['id']));
        $r->add('POST', '/systems/{id}/approve', fn($q, $p) => $this->systemAction($p['id'], 'approve'));
        $r->add('POST', '/systems/{id}/retire', fn($q, $p) => $this->systemAction($p['id'], 'retire'));
        $r->add('POST', '/systems/{id}/class', fn($q, $p) => $this->systemAction($p['id'], 'class'));
        $r->add('POST', '/systems/{id}/inventory', fn($q, $p) => $this->systemAction($p['id'], 'inventory'));
        $r->add('POST', '/systems/{id}/mode', fn($q, $p) => $this->systemAction($p['id'], 'mode'));
        $r->add('GET', '/systems/{id}/discovery', fn($q, $p) => $this->discovery($p['id']));
        $r->add('POST', '/systems/{id}/groups', fn($q, $p) => $this->systemGroups($p['id']));

        $r->add('GET', '/tokens', fn() => $this->tokens());
        $r->add('POST', '/tokens', fn() => $this->createToken());
        $r->add('POST', '/tokens/{id}/revoke', fn($q, $p) => $this->revokeToken($p['id']));

        $r->add('GET', '/groups', fn() => $this->groups());
        $r->add('POST', '/groups', fn() => $this->createGroup());
        $r->add('GET', '/groups/{id}', fn($q, $p) => $this->group($p['id']));
        $r->add('POST', '/groups/{id}/delete', fn($q, $p) => $this->deleteGroup($p['id']));

        $r->add('GET', '/audit', fn() => $this->audit());
        $r->add('GET', '/admins', fn() => $this->admins());
        $r->add('POST', '/admins', fn() => $this->createAdmin());
        $r->add('GET', '/admins/{id}', fn($q, $p) => $this->admin($p['id']));
        foreach (['role', 'disable', 'enable', 'unlock', 'reset-mfa', 'reset-password'] as $op) {
            $r->add('POST', '/admins/{id}/' . $op, fn($q, $p) => $this->adminAction($p['id'], $op));
        }
        $r->add('GET', '/alerts', fn() => $this->alerts());
        $r->add('POST', '/alerts/{id}/acknowledge', fn($q, $p) => $this->acknowledge($p['id']));
        $r->add('POST', '/alerts/rules', fn() => $this->createRule());
        $r->add('POST', '/alerts/rules/{id}/delete', fn($q, $p) => $this->ruleAction($p['id'], 'delete'));
        $r->add('POST', '/alerts/rules/{id}/test', fn($q, $p) => $this->ruleAction($p['id'], 'test'));
        $r->add('GET', '/health', fn() => $this->health());
        $r->add('GET', '/builds', fn() => $this->builds());
        $r->add('POST', '/builds', fn() => $this->generateBuild());
        $r->add('GET', '/asset-register', fn() => $this->assets());
        $r->add('POST', '/asset-register', fn() => $this->createAsset());
        $r->add('POST', '/asset-register/import', fn() => $this->importAssets());
        $r->add('POST', '/asset-register/{id}/delete', fn($q, $p) => $this->deleteAsset($p['id']));
        $r->add('POST', '/systems/{id}/labels', fn($q, $p) => $this->systemLabels($p['id']));
        $this->identityRoutes($r);
        $this->keyRoutes($r);
        $this->appRoutes($r);
        $this->patchRoutes($r);
        $this->vulnRoutes($r);
        $this->configRoutes($r);
        $this->standardRoutes($r);
        $this->diskRoutes($r);
        $this->appConfigRoutes($r);
        $this->supportRoutes($r);
        $this->roleRoutes($r);
        $this->printerRoutes($r);
        $this->helpRoutes($r);
        $this->recordingRoutes($r);
        $this->sessionRoutes($r);
        $r->add('GET', '/profile', fn() => $this->profile());
        $r->add('POST', '/profile/theme', fn() => $this->saveTheme());
        $r->add('POST', '/profile/password', fn() => $this->changePassword());

        return $r->dispatch($this->req);
    }

    // --- helpers ---

    private function page(string $template, string $title, array $vars = [], string $nav = ''): Response
    {
        // Forms that confirm a sensitive action ask for the security key, for
        // administrators who have one; the challenge is made only if needed.
        Ui::$stepUpOptions = null;
        if ($this->auth->fullyAuthenticated()) {
            $keys = $this->auth->passkeys();
            Ui::$stepUpOptions = fn() => $keys->has() ? $keys->requestOptions('stepup') : null;
        }
        $m = $this->req->q('m');
        $alerts = $this->auth->fullyAuthenticated() ? (new Events($this->db))->openCounts($this->auth->admin['tenant_id']) : null;
        return new Response(View::render($template, $vars + [
            'alertCounts' => $alerts,
            'title' => $title, 'nav' => $nav, 'auth' => $this->auth, 'admin' => $this->auth->admin,
            'csrf' => $this->auth->csrf(), 'flash' => self::MESSAGES[$m] ?? self::IDENTITY_MESSAGES[$m] ?? self::KEY_MESSAGES[$m] ?? self::APP_MESSAGES[$m] ?? self::PATCH_MESSAGES[$m] ?? self::VULN_MESSAGES[$m] ?? self::CONFIG_MESSAGES[$m] ?? self::STANDARD_MESSAGES[$m] ?? self::DISK_MESSAGES[$m] ?? self::APPCFG_MESSAGES[$m] ?? self::SUPPORT_MESSAGES[$m] ?? self::PRINTER_MESSAGES[$m] ?? self::HELP_MESSAGES[$m] ?? self::RECORDING_MESSAGES[$m] ?? self::SESSION_MESSAGES[$m] ?? null,
            'pendingApprovals' => $this->auth->fullyAuthenticated() ? $this->access()->pendingCount() : 0,
            'openHelp' => $this->auth->fullyAuthenticated() ? (new \LinTune\Domain\HelpDesk($this->db, $this->auth->admin['tenant_id']))->openCount() : 0,
        ]));
    }

    /** Requires a fully signed-in administrator who has no password change outstanding. */
    private function gate(string $permission = 'view', bool $post = false): Estate
    {
        if ($this->auth->admin === null) {
            throw new Redirect('/login');
        }
        if (!$this->auth->fullyAuthenticated()) {
            throw new Redirect('/mfa');
        }
        if ((int) $this->auth->admin['must_change_password'] === 1) {
            throw new Redirect('/profile?must=1');
        }
        if ($post) {
            $this->auth->checkCsrf($this->req);
        }
        $this->auth->require($permission);
        return new Estate($this->db, $this->auth->admin['tenant_id']);
    }

    private function sessionResponse(Response $r, string $token): Response
    {
        $r->headers['Set-Cookie'] = Auth::cookie($token, (int) Config::get('session_absolute', 28800));
        return $r;
    }

    private function ip(): string
    {
        return $this->req->ip();
    }

    // --- sign-in ---

    private function loginForm(?string $error = null, int $status = 200): Response
    {
        if ($this->auth->fullyAuthenticated()) {
            return Response::redirect('/');
        }
        $pre = Util::token(24);
        $r = $this->page('login', 'Sign in', ['error' => $error, 'pre' => $pre, 'tenant' => $this->req->input('tenant', (string) Config::get('default_tenant', ''))]);
        $r->status = $status;
        $r->headers['Set-Cookie'] = self::PRE_COOKIE . '=' . $pre . '; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=900';
        return $r;
    }

    private function login(): Response
    {
        $pre = $this->req->cookies[self::PRE_COOKIE] ?? '';
        if (!is_string($pre) || $pre === '' || !hash_equals($pre, $this->req->input('_pre'))) {
            return $this->loginForm('The sign-in form expired. Please try again.', 400);
        }
        try {
            $token = $this->auth->passwordStep($this->req, $this->req->input('tenant'), $this->req->input('username'), (string) ($this->req->post['password'] ?? ''));
        } catch (HttpError $e) {
            return $this->loginForm($e->getMessage(), $e->status);
        }
        return $this->sessionResponse(Response::redirect('/mfa'), $token);
    }

    private function mfaForm(?string $error = null): Response
    {
        if ($this->auth->admin === null) {
            return Response::redirect('/login');
        }
        if ($this->auth->fullyAuthenticated()) {
            return Response::redirect('/');
        }
        $keys = $this->auth->passkeys();
        if ($keys->has()) {
            return $this->page('mfa', 'Use your security key', ['error' => $error, 'enrolling' => false, 'secret' => null, 'uri' => null,
                'keyOptions' => $keys->requestOptions('signin')]);
        }
        $enrolling = !$this->auth->hasAuthenticator();
        $secret = null;
        if ($enrolling) {
            $secret = $this->auth->pendingSecret() ?? $this->auth->beginEnrolment();
        }
        return $this->page('mfa', $enrolling ? 'Set up your authenticator' : 'Enter your code', [
            'error' => $error, 'enrolling' => $enrolling, 'secret' => $secret,
            'uri' => $secret !== null ? Totp::uri($secret, $this->auth->admin['username'] . '@' . $this->auth->admin['tenant_slug']) : null,
            'keyOptions' => null,
        ]);
    }

    private function mfa(): Response
    {
        if ($this->auth->admin === null) {
            return Response::redirect('/login');
        }
        $this->auth->checkCsrf($this->req);
        if (($response = Passkeys::posted($this->req)) !== null) {
            try {
                return $this->sessionResponse(Response::redirect('/'), $this->auth->keyStep($this->req, $response));
            } catch (HttpError $e) {
                Audit::record($this->db, $this->auth->admin['tenant_id'], 'admin', $this->auth->admin['id'], $this->auth->admin['username'], 'auth.key_failed',
                    'admin', $this->auth->admin['id'], [], $this->ip());
                return $this->mfaForm($e->getMessage());
            }
        }
        try {
            $token = $this->auth->codeStep($this->req, $this->req->input('code'));
        } catch (HttpError $e) {
            $this->auth->logout();
            return Response::redirect('/login');
        }
        if ($token === null) {
            return $this->mfaForm('That code was not accepted. Codes change every 30 seconds and each can be used once.');
        }
        return $this->sessionResponse(Response::redirect('/'), $token);
    }

    private function logout(): Response
    {
        $this->auth->checkCsrf($this->req);
        if ($this->auth->admin !== null) {
            Audit::record($this->db, $this->auth->admin['tenant_id'], 'admin', $this->auth->admin['id'], $this->auth->admin['username'], 'auth.signed_out', 'admin', $this->auth->admin['id'], [], $this->ip());
        }
        $this->auth->logout();
        $r = Response::redirect('/login?m=signed_out');
        $r->headers['Set-Cookie'] = Auth::COOKIE . '=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0';
        return $r;
    }

    // --- pages ---

    private function dashboard(): Response
    {
        $e = $this->gate();
        $st = $this->db->prepare('SELECT * FROM audit_log WHERE tenant_id = ? ORDER BY seq DESC LIMIT 10');
        $st->execute([$this->auth->admin['tenant_id']]);
        $pending = array_slice($e->systems('pending'), 0, 10);
        return $this->page('dashboard', 'Overview', ['counts' => $e->counts(), 'recent' => $st->fetchAll(), 'pending' => $pending], 'dashboard');
    }

    private function systems(): Response
    {
        $e = $this->gate();
        $filter = $this->req->q('filter');
        if (!in_array($filter, ['', 'pending', 'workstation', 'server', 'silent', 'retired'], true)) {
            $filter = '';
        }
        $q = mb_substr(trim($this->req->q('q')), 0, 100);
        return $this->page('systems', 'Systems', ['systems' => $e->systems($filter, $q), 'filter' => $filter, 'q' => $q], 'systems');
    }

    private function system(string $id): Response
    {
        $e = $this->gate();
        $s = $e->system($id);
        $pkgq = mb_substr(trim($this->req->q('pkg')), 0, 100);
        $audit = $this->db->prepare("SELECT * FROM audit_log WHERE tenant_id = ? AND target_type = 'system' AND target_id = ? ORDER BY seq DESC LIMIT 25");
        $audit->execute([$this->auth->admin['tenant_id'], $s['id']]);
        $memberOf = $e->groupsOf($s['id']);
        $memberIds = array_column($memberOf, 'id');
        $available = array_values(array_filter($e->groups(), fn($g) => $g['kind'] === 'static' && !in_array($g['id'], $memberIds, true)));
        return $this->page('system', $s['hostname'] !== '' ? $s['hostname'] : 'System', [
            's' => $s, 'facts' => $e->facts($s['id']), 'packages' => $e->packages($s['id'], $pkgq), 'pkgq' => $pkgq,
            'package_count' => $e->packageCount($s['id']), 'report' => $e->latestReport($s['id']),
            'certificates' => $e->certificates($s['id']), 'memberOf' => $memberOf, 'available' => $available,
            'audit' => $audit->fetchAll(),
            'labels' => (new Assets($this->db, $this->auth->admin['tenant_id']))->labels($s['id']),
            'asset' => (new Assets($this->db, $this->auth->admin['tenant_id']))->forSystem($s['id']),
            'breakglass' => (new \LinTune\Domain\Breakglass($this->db, $this->auth->admin['tenant_id']))->latest($s['id']),
            'retrievals' => (new \LinTune\Domain\Breakglass($this->db, $this->auth->admin['tenant_id']))->retrievals($s['id'], 5),
        ], 'systems');
    }

    private function systemAction(string $id, string $action): Response
    {
        $e = $this->gate('systems.manage', true);
        $a = $this->auth->admin;
        match ($action) {
            'approve' => $e->approve($a, $id, $this->ip()),
            'retire' => $this->req->input('confirm') === 'retire' ? $e->retire($a, $id, $this->ip())
                : throw new HttpError(400, 'Type “retire” to confirm.'),
            'class' => $e->setClass($a, $id, $this->req->input('class'), $this->ip()),
            'inventory' => $e->requestInventory($a, $id, $this->ip()),
            'mode' => $e->setMode($a, $id, $this->req->input('mode'), $this->ip()),
        };
        $m = ['approve' => 'approved', 'retire' => 'retired', 'class' => 'class', 'inventory' => 'inventory', 'mode' => 'mode'][$action];
        return Response::redirect('/systems/' . rawurlencode($id) . '?m=' . $m);
    }

    private function systemGroups(string $id): Response
    {
        $e = $this->gate('groups.manage', true);
        $add = $this->req->input('op') === 'add';
        $e->setMembership($this->auth->admin, $this->req->input('group_id'), $id, $add, $this->ip());
        return Response::redirect('/systems/' . rawurlencode($id) . '?m=' . ($add ? 'member_added' : 'member_removed'));
    }

    private function tokens(?string $created = null): Response
    {
        $e = $this->gate('view');
        $groups = array_values(array_filter($e->groups(), fn($g) => $g['kind'] === 'static'));
        return $this->page('tokens', 'Enrolment tokens', ['tokens' => $e->tokens(), 'groups' => $groups, 'created' => $created], 'tokens');
    }

    private function createToken(): Response
    {
        $e = $this->gate('tokens.manage', true);
        $token = $e->createToken($this->auth->admin, $this->req->input('name'), $this->req->input('group_id') ?: null,
            (int) $this->req->input('max_uses', '1'), (int) $this->req->input('hours', '24'), $this->req->input('pre_approved') === '1', $this->ip(),
            'manual', $this->req->input('mode') === 'observe' ? 'observe' : 'enforce');
        // The token is shown once, in this response, and is never stored.
        return $this->tokens($token);
    }

    private function revokeToken(string $id): Response
    {
        $e = $this->gate('tokens.manage', true);
        $e->revokeToken($this->auth->admin, $id, $this->ip());
        return Response::redirect('/tokens?m=token_revoked');
    }

    private function groups(): Response
    {
        $e = $this->gate();
        return $this->page('groups', 'Groups', ['groups' => $e->groups()], 'groups');
    }

    private function createGroup(): Response
    {
        $e = $this->gate('groups.manage', true);
        $id = $e->createGroup($this->auth->admin, $this->req->input('name'), $this->req->input('description'), $this->ip());
        return Response::redirect('/groups/' . $id . '?m=group_created');
    }

    private function group(string $id): Response
    {
        $e = $this->gate();
        $g = $e->group($id);
        $members = $e->groupMembers($g);
        return $this->page('group', $g['name'], ['g' => $g, 'members' => $members,
            'spread' => Discovery::groupSpread($this->db, array_column($members, 'id'))], 'groups');
    }

    private function deleteGroup(string $id): Response
    {
        $e = $this->gate('groups.manage', true);
        $e->deleteGroup($this->auth->admin, $id, $this->ip());
        return Response::redirect('/groups?m=group_deleted');
    }

    private function audit(): Response
    {
        $this->gate('audit.view');
        $action = preg_replace('/[^a-z_.]/', '', $this->req->q('action'));
        $before = ctype_digit($this->req->q('before')) ? (int) $this->req->q('before') : PHP_INT_MAX;
        $sql = 'SELECT * FROM audit_log WHERE tenant_id = ? AND seq < ?';
        $args = [$this->auth->admin['tenant_id'], $before];
        if ($action !== '') {
            $sql .= ' AND action LIKE ?';
            $args[] = $action . '%';
        }
        $st = $this->db->prepare($sql . ' ORDER BY seq DESC LIMIT 100');
        $st->execute($args);
        $rows = $st->fetchAll();
        $verify = $this->req->q('verify') === '1' ? Audit::verify($this->db) : null;
        return $this->page('audit', 'Audit record', ['rows' => $rows, 'action' => $action, 'verify' => $verify], 'audit');
    }

    /**
     * Asks again for the acting administrator's authenticator code before a
     * change to another administrator, so that an unattended session cannot
     * be used to create or alter privileged accounts.
     */
    /**
     * Asks again for the second factor before a sensitive action: the
     * security key, for an administrator who has one, or else a fresh code
     * from the authenticator.
     */
    private function stepUp(): void
    {
        $keys = $this->auth->passkeys();
        if (($response = Passkeys::posted($this->req)) !== null) {
            $keys->verify('stepup', $response);
            return;
        }
        if ($keys->has()) {
            throw new HttpError(400, 'Confirm this with your security key.');
        }
        $this->totpStepUp();
    }

    /** A fresh authenticator code, for an administrator who has no security key. */
    private function totpStepUp(): void
    {
        $a = $this->auth->admin;
        $counter = Totp::verify(SecretBox::open($a['totp_secret_enc']), $this->req->input('code'),
            $a['totp_last_counter'] !== null ? (int) $a['totp_last_counter'] : null);
        if ($counter === null) {
            throw new HttpError(400, 'Your authenticator code was not accepted. Each code can be used once; wait for the next one and try again.');
        }
        $this->db->prepare('UPDATE admins SET totp_last_counter = ? WHERE id = ?')->execute([$counter, $a['id']]);
        $this->auth->admin['totp_last_counter'] = $counter;
    }

    private function admins(?array $created = null): Response
    {
        $e = $this->gate('admins.manage');
        return $this->page('admins', 'Administrators', ['admins' => $e->admins(), 'created' => $created, 'roles' => Admins::ROLES], 'admins');
    }

    private function createAdmin(): Response
    {
        $this->gate('admins.manage', true);
        $this->stepUp();
        $admins = new Admins($this->db, $this->auth->admin['tenant_id']);
        [$id, $password] = $admins->create($this->auth->admin, $this->req->input('username'), $this->req->input('display_name'),
            $this->req->input('email'), $this->req->input('role'), $this->ip());
        return $this->admins(['username' => strtolower($this->req->input('username')), 'password' => $password, 'id' => $id]);
    }

    private function admin(string $id, ?string $password = null): Response
    {
        $this->gate('admins.manage');
        $t = (new Admins($this->db, $this->auth->admin['tenant_id']))->get($id);
        $st = $this->db->prepare("SELECT * FROM audit_log WHERE tenant_id = ? AND ((target_type = 'admin' AND target_id = ?) OR (actor_type = 'admin' AND actor_id = ?)) ORDER BY seq DESC LIMIT 30");
        $st->execute([$this->auth->admin['tenant_id'], $id, $id]);
        return $this->page('admin', $t['display_name'], ['t' => $t, 'roles' => Admins::ROLES, 'password' => $password,
            'self' => $t['id'] === $this->auth->admin['id'], 'history' => $st->fetchAll()], 'admins');
    }

    private function adminAction(string $id, string $op): Response
    {
        $this->gate('admins.manage', true);
        $this->stepUp();
        $admins = new Admins($this->db, $this->auth->admin['tenant_id']);
        $a = $this->auth->admin;
        $m = match ($op) {
            'role' => [$admins->setRole($a, $id, $this->req->input('role'), $this->ip()), 'admin_role'][1],
            'disable' => [$admins->setStatus($a, $id, false, $this->ip()), 'admin_disabled'][1],
            'enable' => [$admins->setStatus($a, $id, true, $this->ip()), 'admin_enabled'][1],
            'unlock' => [$admins->unlock($a, $id, $this->ip()), 'admin_unlocked'][1],
            'reset-mfa' => [$admins->resetSecondFactor($a, $id, $this->ip()), 'admin_mfa'][1],
            'reset-password' => null,
        };
        if ($m === null) {
            // The new temporary password is shown once, in this response.
            return $this->admin($id, $admins->resetPassword($a, $id, $this->ip()));
        }
        return Response::redirect('/admins/' . rawurlencode($id) . '?m=' . $m);
    }

    private function discovery(string $id): Response
    {
        $e = $this->gate();
        $s = $e->system($id);
        return $this->page('discovery', 'Discovery: ' . ($s['hostname'] ?: $s['id']), ['s' => $s, 'r' => Discovery::report($e->facts($s['id'])),
            'ranges' => ['users' => Discovery::MANAGED_USERS, 'admin' => Discovery::ADMIN_ACCOUNTS]], 'systems');
    }

    private function alerts(): Response
    {
        $this->gate();
        $t = $this->auth->admin['tenant_id'];
        $ev = new Events($this->db);
        $n = new Notifier($this->db);
        $rules = $this->auth->can('admins.manage') ? $n->rules($t) : [];
        return $this->page('alerts', 'Alerts', ['open' => $ev->list($t, 'open'), 'cleared' => $ev->list($t, 'cleared', 30),
            'rules' => $rules, 'deliveries' => $this->auth->can('admins.manage') ? $n->deliveries($t) : [],
            'types' => Events::TYPES, 'channels' => Notifier::CHANNELS], 'alerts');
    }

    private function acknowledge(string $id): Response
    {
        $this->gate('systems.manage', true);
        (new Events($this->db))->acknowledge($this->auth->admin, (int) $id, $this->ip());
        return Response::redirect('/alerts?m=acknowledged');
    }

    private function createRule(): Response
    {
        $this->gate('admins.manage', true);
        $in = array_map(fn($v) => is_string($v) ? $v : '', $this->req->post);
        $in['types'] = array_values(array_filter((array) ($this->req->post['types'] ?? []), 'is_string'));
        (new Notifier($this->db))->createRule($this->auth->admin, $in, $this->ip());
        return Response::redirect('/alerts?m=rule_created#rules');
    }

    private function ruleAction(string $id, string $op): Response
    {
        $this->gate('admins.manage', true);
        if (!Util::isUuid($id)) {
            throw new HttpError(404, 'No such rule.');
        }
        $n = new Notifier($this->db);
        if ($op === 'delete') {
            $n->deleteRule($this->auth->admin, $id, $this->ip());
            return Response::redirect('/alerts?m=rule_deleted#rules');
        }
        $n->queueTest($this->auth->admin, $id);
        return Response::redirect('/alerts?m=rule_test#rules');
    }

    private function health(): Response
    {
        $this->gate();
        $beat = json_decode((string) \LinTune\Core\Valkey::instance()->get('worker:heartbeat'), true) ?: [];
        $backups = $this->db->query('SELECT * FROM backups ORDER BY id DESC LIMIT 10')->fetchAll();
        $drills = $this->db->query('SELECT * FROM restore_drills ORDER BY id DESC LIMIT 10')->fetchAll();
        return $this->page('health', 'Health', ['beat' => $beat, 'backups' => $backups, 'drills' => $drills], 'health');
    }

    private function builds(): Response
    {
        $e = $this->gate('tokens.manage');
        $b = new Builds($this->db, $this->auth->admin['tenant_id']);
        $systems = array_map(fn($s) => $s + ['progress' => $b->progress($s)], $b->recent());
        $groups = array_values(array_filter($e->groups(), fn($g) => $g['kind'] === 'static'));
        return $this->page('builds', 'Builds', ['systems' => $systems, 'groups' => $groups, 'targets' => Builds::TARGETS, 'stages' => Builds::STAGES], 'builds');
    }

    private function generateBuild(): Response
    {
        $e = $this->gate('tokens.manage', true);
        $b = new Builds($this->db, $this->auth->admin['tenant_id']);
        [$file, $yaml] = $b->generate($this->auth->admin, $e, array_map(fn($v) => is_string($v) ? $v : '', $this->req->post), $this->ip());
        return new Response($yaml, 200, [
            'Content-Type' => 'application/yaml; charset=utf-8',
            'Content-Disposition' => 'attachment; filename="' . $file . '"',
        ]);
    }

    private function assets(?array $import = null): Response
    {
        $e = $this->gate();
        $groups = array_values(array_filter($e->groups(), fn($g) => $g['kind'] === 'static'));
        return $this->page('assets', 'Assets', ['assets' => (new Assets($this->db, $this->auth->admin['tenant_id']))->all(),
            'groups' => $groups, 'import' => $import], 'assets');
    }

    private function createAsset(): Response
    {
        $this->gate('systems.manage', true);
        (new Assets($this->db, $this->auth->admin['tenant_id']))->create($this->auth->admin, $this->req->input('serial'), $this->req->input('group_id'),
            $this->req->input('hostname'), $this->req->input('primary_user'), $this->req->input('notes'), $this->ip());
        return Response::redirect('/asset-register?m=asset_created');
    }

    private function importAssets(): Response
    {
        $this->gate('systems.manage', true);
        $csv = (string) ($this->req->post['csv'] ?? '');
        if (strlen($csv) > 1024 * 1024) {
            throw new HttpError(413, 'Import at most 1 MB at a time.');
        }
        return $this->assets((new Assets($this->db, $this->auth->admin['tenant_id']))->import($this->auth->admin, $csv, $this->ip()));
    }

    private function deleteAsset(string $id): Response
    {
        $this->gate('systems.manage', true);
        (new Assets($this->db, $this->auth->admin['tenant_id']))->delete($this->auth->admin, $id, $this->ip());
        return Response::redirect('/asset-register?m=asset_deleted');
    }

    private function systemLabels(string $id): Response
    {
        $e = $this->gate('systems.manage', true);
        $s = $e->system($id);
        $assets = new Assets($this->db, $this->auth->admin['tenant_id']);
        if ($this->req->input('op') === 'remove') {
            $assets->removeLabel($this->auth->admin, $s, $this->req->input('key'), $this->ip());
        } else {
            $assets->setLabel($this->auth->admin, $s, $this->req->input('key'), $this->req->input('value'), $this->ip());
        }
        return Response::redirect('/systems/' . rawurlencode($id) . '?m=label');
    }

    private function profile(?string $error = null): Response
    {
        if ($this->auth->admin === null) {
            return Response::redirect('/login');
        }
        if (!$this->auth->fullyAuthenticated()) {
            return Response::redirect('/mfa');
        }
        $keys = $this->auth->passkeys();
        return $this->page('profile', 'Your profile', ['error' => $error, 'must' => (int) $this->auth->admin['must_change_password'] === 1,
            'keys' => $keys->credentials(), 'keyOptions' => $keys->creationOptions('register', $this->auth->admin['username'] . '@' . $this->auth->admin['tenant_slug'],
                $this->auth->admin['display_name'] ?? $this->auth->admin['username'])], 'profile');
    }

    private function saveTheme(): Response
    {
        if (!$this->auth->fullyAuthenticated()) {
            return Response::redirect('/login');
        }
        $this->auth->checkCsrf($this->req);
        $theme = $this->req->input('theme');
        $variant = $this->req->input('vt100_variant');
        if (!in_array($theme, ['auto', 'light', 'dark', 'vt100'], true) || !in_array($variant, ['green', 'amber', 'white'], true)) {
            throw new HttpError(400, 'Unknown display preference.');
        }
        $this->db->prepare('UPDATE admins SET theme = ?, vt100_variant = ? WHERE id = ?')->execute([$theme, $variant, $this->auth->admin['id']]);
        return Response::redirect('/profile?m=theme');
    }

    private function changePassword(): Response
    {
        if (!$this->auth->fullyAuthenticated()) {
            return Response::redirect('/login');
        }
        $this->auth->checkCsrf($this->req);
        $a = $this->auth->admin;
        $current = (string) ($this->req->post['current'] ?? '');
        $new = (string) ($this->req->post['new'] ?? '');
        $again = (string) ($this->req->post['again'] ?? '');
        if (!password_verify($current, $a['password_hash'])) {
            return $this->profile('Your current password was not correct.');
        }
        try {
            $this->stepUp();
        } catch (HttpError $e) {
            return $this->profile($e->getMessage());
        }
        if ($new !== $again) {
            return $this->profile('The two new passwords do not match.');
        }
        if (hash_equals($current, $new)) {
            return $this->profile('The new password must differ from the current one.');
        }
        if (($p = Passwords::problem($new, $a['username'])) !== null) {
            return $this->profile($p);
        }
        $this->db->beginTransaction();
        $this->db->prepare('UPDATE admins SET password_hash = ?, must_change_password = 0 WHERE id = ?')
            ->execute([Passwords::hash($new), $a['id']]);
        // End every other session of this administrator.
        $this->db->prepare('DELETE FROM admin_sessions WHERE admin_id = ? AND token_hash <> ?')->execute([$a['id'], $this->auth->session['token_hash']]);
        Audit::record($this->db, $a['tenant_id'], 'admin', $a['id'], $a['username'], 'admin.password_changed', 'admin', $a['id'], [], $this->ip());
        $this->db->commit();
        return Response::redirect('/profile?m=password');
    }
}

/** Thrown to send the browser elsewhere, for example to sign in. */
final class Redirect extends \RuntimeException
{
    public function __construct(public readonly string $to)
    {
        parent::__construct('redirect');
    }
}
