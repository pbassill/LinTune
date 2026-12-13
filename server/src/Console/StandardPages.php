<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Console;

use LinTune\Core\HttpError;
use LinTune\Core\Response;
use LinTune\Core\Router;
use LinTune\Domain\Configuration;
use LinTune\Domain\Standards;

/**
 * The console's pages for the standard configurations: what each contains
 * and the requirement each setting serves, assignment in audit mode, the
 * readiness view from which enforcement is a deliberate second step, the
 * variables an organisation may set, newer versions offered with their
 * differences, and exceptions with their owners and expiry.
 */
trait StandardPages
{
    public const STANDARD_MESSAGES = [
        'std_assigned' => 'The standard has been assigned in audit mode. Agents report what it would change at their next check-in; nothing is changed until you enforce it.',
        'std_enforced' => 'The standard is now enforced. Agents apply it at their next check-in.',
        'std_audited' => 'The standard is back in audit mode. Settings LinTune applied stay as they are, and are no longer corrected.',
        'std_variables' => 'The values have been saved. They reach the systems at their next check-in.',
        'std_upgraded' => 'The assignment now follows the newest version of the standard.',
        'std_unassigned' => 'The assignment has been removed. LinTune takes its settings out at each system\'s next check-in.',
        'exception_requested' => 'The exception has been asked for. It takes effect once a second administrator approves it on the approvals page.',
        'exception_revoked' => 'The exception has ended. The setting is enforced again at the next check-in.',
    ];

    private function standardRoutes(Router $r): void
    {
        $r->add('GET', '/configuration/standards', fn() => $this->standardList());
        $r->add('GET', '/configuration/standards/{id}', fn($q, $p) => $this->standardPage($p['id']));
        $r->add('POST', '/configuration/standards/{id}/assignments', fn($q, $p) => $this->standardAssign($p['id']));
        $r->add('GET', '/configuration/standard-assignments/{id}', fn($q, $p) => $this->standardReadiness($p['id']));
        $r->add('POST', '/configuration/standard-assignments/{id}/mode', fn($q, $p) => $this->standardMode($p['id']));
        $r->add('POST', '/configuration/standard-assignments/{id}/variables', fn($q, $p) => $this->standardVariables($p['id']));
        $r->add('POST', '/configuration/standard-assignments/{id}/upgrade', fn($q, $p) => $this->standardUpgrade($p['id']));
        $r->add('POST', '/configuration/standard-assignments/{id}/delete', fn($q, $p) => $this->standardUnassign($p['id']));
        $r->add('GET', '/configuration/exceptions', fn() => $this->exceptionList());
        $r->add('GET', '/configuration/exceptions/new', fn() => $this->exceptionForm());
        $r->add('POST', '/configuration/exceptions', fn() => $this->exceptionRequest());
        $r->add('POST', '/configuration/exceptions/{id}/revoke', fn($q, $p) => $this->exceptionRevoke($p['id']));
    }

    private function standards(): Standards
    {
        return new Standards($this->db, $this->auth->admin['tenant_id']);
    }

    private function standardList(): Response
    {
        $this->gate();
        $s = $this->standards();
        $pending = count(array_filter($s->exceptions(), fn($x) => $x['state'] === 'pending'));
        return $this->page('standards', 'Standard configurations', ['standards' => Standards::all(), 'assignments' => $s->assignments(), 'pending' => $pending], 'standards');
    }

    private function standardPage(string $id, ?string $error = null, int $status = 200): Response
    {
        $e = $this->gate();
        $std = Standards::get($id);
        $v = Standards::latest($std);
        $variants = [];
        foreach (Standards::VARIANTS as $variant) {
            $variants[$variant] = Standards::expand($id, $v['version'], $variant);
        }
        $resp = $this->page('standard', $std['name'], ['std' => $std, 'version' => $v, 'variants' => $variants, 'assignments' => $this->standards()->assignments($id),
            'groups' => $e->groups(), 'systems' => $e->systems(), 'error' => $error], 'standards');
        $resp->status = $status;
        return $resp;
    }

    private function standardAssign(string $id): Response
    {
        $this->gate('config.manage', true);
        try {
            $aid = $this->standards()->assign($this->auth->admin, $id, $this->req->post, $this->ip());
        } catch (HttpError $e) {
            if ($e->status === 404) {
                throw $e;
            }
            return $this->standardPage($id, $e->getMessage(), $e->status);
        }
        return Response::redirect('/configuration/standard-assignments/' . $aid . '?m=std_assigned');
    }

    private function standardReadiness(string $id, ?string $error = null, int $status = 200): Response
    {
        $this->gate();
        $s = $this->standards();
        $r = $s->readiness($id);
        $resp = $this->page('standard_readiness', $r['standard']['name'] . ' · readiness', $r + [
            'variables' => Standards::variables($r['assignment']['standard'], $r['assignment']['version']),
            'catalogue' => Configuration::catalogue(), 'error' => $error], 'standards');
        $resp->status = $status;
        return $resp;
    }

    private function standardMode(string $id): Response
    {
        $this->gate('config.manage', true);
        $mode = $this->req->input('mode');
        $this->standards()->setMode($this->auth->admin, $id, $mode, $this->ip());
        return Response::redirect('/configuration/standard-assignments/' . $id . '?m=' . ($mode === 'enforce' ? 'std_enforced' : 'std_audited'));
    }

    private function standardVariables(string $id): Response
    {
        $this->gate('config.manage', true);
        try {
            $this->standards()->setVariables($this->auth->admin, $id, $this->req->post, $this->ip());
        } catch (HttpError $e) {
            if ($e->status === 404) {
                throw $e;
            }
            return $this->standardReadiness($id, $e->getMessage(), $e->status);
        }
        return Response::redirect('/configuration/standard-assignments/' . $id . '?m=std_variables#variables');
    }

    private function standardUpgrade(string $id): Response
    {
        $this->gate('config.manage', true);
        $this->standards()->upgrade($this->auth->admin, $id, $this->ip());
        return Response::redirect('/configuration/standard-assignments/' . $id . '?m=std_upgraded');
    }

    private function standardUnassign(string $id): Response
    {
        $this->gate('config.manage', true);
        $std = $this->standards()->unassign($this->auth->admin, $id, $this->ip());
        return Response::redirect('/configuration/standards/' . $std . '?m=std_unassigned');
    }

    private function exceptionList(): Response
    {
        $this->gate();
        return $this->page('exceptions', 'Exceptions', ['exceptions' => $this->standards()->exceptions(), 'standards' => Standards::all(),
            'catalogue' => Configuration::catalogue()], 'exceptions');
    }

    /** The form asking for an exception, filled in from the readiness view. */
    private function exceptionForm(?string $error = null, int $status = 200, ?array $in = null): Response
    {
        $e = $this->gate('config.manage');
        $in ??= $this->req->query;
        $std = Standards::get((string) ($in['standard'] ?? ''));
        $sid = (string) ($in['setting_id'] ?? '');
        $def = Configuration::catalogue()[$sid] ?? throw new HttpError(404, 'No such setting.');
        $system = null;
        $groups = $e->groups();
        if (($in['system_id'] ?? '') !== '') {
            $system = $e->system((string) $in['system_id']);
            $mine = \LinTune\Domain\Identity::systemGroupsOf($this->db, $this->auth->admin['tenant_id'], $system['id'], $system['class']);
            $groups = array_values(array_filter($groups, fn($g) => in_array($g['id'], $mine, true)));
        }
        $resp = $this->page('exception_new', 'Ask for an exception', ['std' => $std, 'sid' => $sid, 'def' => $def, 'system' => $system, 'groups' => $groups,
            'owners' => $this->standards()->owners(), 'in' => $in, 'back' => (string) ($in['back'] ?? ''), 'error' => $error,
            'max' => gmdate('Y-m-d', time() + Standards::EXCEPTION_MAX_DAYS * 86400)], 'exceptions');
        $resp->status = $status;
        return $resp;
    }

    private function exceptionRequest(): Response
    {
        $this->gate('config.manage', true);
        try {
            $this->standards()->requestException($this->auth->admin, $this->req->post, $this->ip());
        } catch (HttpError $e) {
            if ($e->status === 404) {
                throw $e;
            }
            return $this->exceptionForm($e->getMessage(), $e->status, $this->req->post);
        }
        return Response::redirect('/configuration/exceptions?m=exception_requested');
    }

    private function exceptionRevoke(string $id): Response
    {
        $this->gate('config.manage', true);
        $this->standards()->revokeException($this->auth->admin, $id, $this->ip());
        return Response::redirect('/configuration/exceptions?m=exception_revoked');
    }
}
