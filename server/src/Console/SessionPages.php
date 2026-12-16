<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Console;

use LinTune\Core\HttpError;
use LinTune\Core\Response;
use LinTune\Core\Router;
use LinTune\Domain\Sessions;

/**
 * The console's pages for what people find set up when they sign in: session
 * profiles with the mail service and shares, where each profile applies, the
 * login and logout scripts with their revisions and approvals, and what each
 * person's helper reported.
 */
trait SessionPages
{
    public const SESSION_MESSAGES = [
        'session-saved' => 'The profile is saved. Workstations pick the change up at their next check-in, and people at their next sign-in.',
        'session-deleted' => 'The profile is deleted.',
        'session-assigned' => 'The profile applies there now.',
        'session-unassigned' => 'The profile no longer applies there.',
        'script-proposed' => 'The revision waits for another administrator to approve it. Until then, nothing is sent.',
        'script-approved' => 'The revision is approved. Workstations pick it up at their next check-in.',
        'script-rejected' => 'The revision is rejected, and is not sent.',
        'script-withdrawn' => 'The script is withdrawn from every workstation.',
        'scripts-on' => 'Login and logout scripts are switched on. Approved revisions are sent to workstations.',
        'scripts-off' => 'Login and logout scripts are switched off. Workstations stop running them at their next check-in.',
    ];

    private function sessionRoutes(Router $r): void
    {
        $r->add('GET', '/session-profiles', fn() => $this->sessionList());
        $r->add('POST', '/session-profiles', fn() => $this->sessionSave(null));
        $r->add('POST', '/session-scripts-switch', fn() => $this->sessionScriptsSwitch());
        $r->add('GET', '/session-profiles/{id}', fn($q, $p) => $this->sessionView($p['id']));
        $r->add('POST', '/session-profiles/{id}', fn($q, $p) => $this->sessionSave($p['id']));
        $r->add('POST', '/session-profiles/{id}/delete', fn($q, $p) => $this->sessionDelete($p['id']));
        $r->add('POST', '/session-profiles/{id}/assignments', fn($q, $p) => $this->sessionAssign($p['id']));
        $r->add('POST', '/session-assignments/{id}/delete', fn($q, $p) => $this->sessionUnassign($p['id']));
        $r->add('POST', '/session-profiles/{id}/scripts', fn($q, $p) => $this->sessionPropose($p['id']));
        $r->add('POST', '/session-profiles/{id}/scripts/withdraw', fn($q, $p) => $this->sessionWithdraw($p['id']));
        $r->add('POST', '/session-scripts/{id}/decide', fn($q, $p) => $this->sessionDecide($p['id']));
        $r->add('GET', '/systems/{id}/sessions', fn($q, $p) => $this->systemSessions($p['id']));
    }

    private function sessions(): Sessions
    {
        return new Sessions($this->db, $this->auth->admin['tenant_id']);
    }

    private function sessionList(?string $error = null, int $status = 200): Response
    {
        $this->gate();
        $s = $this->sessions();
        $resp = $this->page('session_profiles', 'Sign-in and shares', ['profiles' => $s->profiles(), 'scriptsOn' => $s->scriptsEnabled(), 'runs' => $s->runs(null, 50),
            'mayEdit' => $this->auth->can('config.manage'), 'mayApprove' => $this->auth->can('scripts.approve'), 'error' => $error, 'old' => $this->req->post], 'sessions');
        $resp->status = $status;
        return $resp;
    }

    private function sessionView(string $id, ?string $error = null, int $status = 200): Response
    {
        $this->gate();
        $s = $this->sessions();
        $p = $s->profile($id);
        $groups = $this->db->prepare('SELECT id, name FROM system_groups WHERE tenant_id = ? ORDER BY name');
        $groups->execute([$this->auth->admin['tenant_id']]);
        $resp = $this->page('session_profile', $p['name'], ['p' => $p, 'assignments' => $s->assignments($id), 'groups' => $groups->fetchAll(), 'scripts' => $s->scripts($id),
            'scriptsOn' => $s->scriptsEnabled(), 'mayEdit' => $this->auth->can('config.manage'), 'mayApprove' => $this->auth->can('scripts.approve'),
            'error' => $error, 'old' => $error !== null ? $this->req->post : []], 'sessions');
        $resp->status = $status;
        return $resp;
    }

    private function sessionSave(?string $id): Response
    {
        $this->gate('config.manage', true);
        try {
            $id = $this->sessions()->save($this->auth->admin, $id, $this->req->post, $this->ip());
        } catch (HttpError $e) {
            if ($e->status === 404) {
                throw $e;
            }
            return $id === null ? $this->sessionList($e->getMessage(), $e->status) : $this->sessionView($id, $e->getMessage(), $e->status);
        }
        return Response::redirect('/session-profiles/' . $id . '?m=session-saved');
    }

    private function sessionDelete(string $id): Response
    {
        $this->gate('config.manage', true);
        $this->sessions()->delete($this->auth->admin, $id, $this->ip());
        return Response::redirect('/session-profiles?m=session-deleted');
    }

    private function sessionAssign(string $id): Response
    {
        $this->gate('config.manage', true);
        try {
            $this->sessions()->assign($this->auth->admin, $id, (string) ($this->req->post['target'] ?? ''), $this->ip());
        } catch (HttpError $e) {
            return $this->sessionView($id, $e->getMessage(), $e->status);
        }
        return Response::redirect('/session-profiles/' . $id . '?m=session-assigned');
    }

    private function sessionUnassign(string $assignmentId): Response
    {
        $this->gate('config.manage', true);
        $id = $this->sessions()->unassign($this->auth->admin, $assignmentId, $this->ip());
        return Response::redirect('/session-profiles/' . $id . '?m=session-unassigned');
    }

    private function sessionPropose(string $id): Response
    {
        $this->gate('config.manage', true);
        try {
            $this->stepUp();
            $this->sessions()->propose($this->auth->admin, $id, $this->req->post, $this->ip());
        } catch (HttpError $e) {
            if ($e->status === 404) {
                throw $e;
            }
            return $this->sessionView($id, $e->getMessage(), $e->status);
        }
        return Response::redirect('/session-profiles/' . $id . '?m=script-proposed');
    }

    private function sessionWithdraw(string $id): Response
    {
        $this->gate('config.manage', true);
        $this->sessions()->profile($id);
        $this->sessions()->withdraw($this->auth->admin, $id, (string) ($this->req->post['phase'] ?? ''), (string) ($this->req->post['name'] ?? ''), $this->ip());
        return Response::redirect('/session-profiles/' . $id . '?m=script-withdrawn');
    }

    private function sessionDecide(string $scriptId): Response
    {
        $this->gate('scripts.approve', true);
        $approve = ($this->req->post['decision'] ?? '') === 'approve';
        $profile = (string) ($this->req->post['profile'] ?? '');
        try {
            $this->stepUp();
            $profile = $this->sessions()->decide($this->auth->admin, $scriptId, $approve, (string) ($this->req->post['reason'] ?? ''), $this->ip());
        } catch (HttpError $e) {
            if ($e->status === 404 || $profile === '') {
                throw $e;
            }
            return $this->sessionView($profile, $e->getMessage(), $e->status);
        }
        return Response::redirect('/session-profiles/' . $profile . '?m=' . ($approve ? 'script-approved' : 'script-rejected'));
    }

    private function sessionScriptsSwitch(): Response
    {
        $this->gate('scripts.approve', true);
        try {
            $this->stepUp();
        } catch (HttpError $e) {
            return $this->sessionList($e->getMessage(), $e->status);
        }
        $on = ($this->req->post['on'] ?? '') === '1';
        $this->sessions()->enableScripts($this->auth->admin, $on, $this->ip());
        return Response::redirect('/session-profiles?m=' . ($on ? 'scripts-on' : 'scripts-off'));
    }

    private function systemSessions(string $id): Response
    {
        $e = $this->gate();
        $s = $e->system($id);
        return $this->page('system_sessions', ($s['hostname'] ?: 'System') . ' · sign-ins', ['s' => $s, 'runs' => $this->sessions()->runs($id, 200)], 'systems');
    }
}
