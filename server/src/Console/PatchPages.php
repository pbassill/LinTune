<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Console;

use LinTune\Core\HttpError;
use LinTune\Core\Response;
use LinTune\Core\Router;
use LinTune\Domain\Patching;

/**
 * The console's pages for patching: snapshots and the health gate, policies
 * and their assignments, the estate's patch state, the expedited lane, and
 * each system's runs.
 */
trait PatchPages
{
    public const PATCH_MESSAGES = [
        'patch_policy_created' => 'The patching policy has been created. Assign it to systems for them to patch under it.',
        'patch_policy_saved' => 'The policy has been saved. Systems under it receive the change at their next check-in.',
        'patch_policy_deleted' => 'The policy has been removed, with its assignments.',
        'patch_assigned' => 'The policy has been assigned.',
        'patch_unassigned' => 'The assignment has been removed.',
        'snapshot_promoted' => 'The snapshot has been promoted. Broad systems install from it in their next window.',
        'snapshot_halted' => 'The snapshot has been halted. Broad systems keep the last promoted snapshot.',
        'expedite_requested' => 'The expedited update waits for a second administrator’s approval under Approvals. Once approved, systems apply it at their next check-in.',
    ];

    private function patchRoutes(Router $r): void
    {
        $r->add('GET', '/patching', fn() => $this->patchOverview());
        $r->add('POST', '/patching/policies', fn() => $this->patchPolicyCreate());
        $r->add('GET', '/patching/policies/{id}', fn($q, $p) => $this->patchPolicyPage($p['id']));
        $r->add('POST', '/patching/policies/{id}', fn($q, $p) => $this->patchPolicySave($p['id']));
        $r->add('POST', '/patching/policies/{id}/delete', fn($q, $p) => $this->patchPolicyDelete($p['id']));
        $r->add('POST', '/patching/policies/{id}/assignments', fn($q, $p) => $this->patchAssign($p['id']));
        $r->add('POST', '/patch-assignments/{id}/delete', fn($q, $p) => $this->patchUnassign($p['id']));
        $r->add('POST', '/patching/snapshots/{id}/promote', fn($q, $p) => $this->snapshotDecide($p['id'], true));
        $r->add('POST', '/patching/snapshots/{id}/halt', fn($q, $p) => $this->snapshotDecide($p['id'], false));
        $r->add('POST', '/patching/expedite', fn() => $this->expedite());
        $r->add('GET', '/systems/{id}/patching', fn($q, $p) => $this->systemPatching($p['id']));
    }

    private function patching(): Patching
    {
        return new Patching($this->db, $this->auth->admin['tenant_id']);
    }

    private function patchOverview(?string $error = null, int $status = 200): Response
    {
        $e = $this->gate();
        $p = $this->patching();
        $resp = $this->page('patching', 'Patching', [
            'snapshots' => $p->snapshots(), 'policies' => $p->policies(), 'estate' => $p->estate(), 'expedites' => $p->expedites(),
            'groups' => $e->groups(), 'systems' => $e->systems(), 'error' => $error,
        ], 'patching');
        $resp->status = $status;
        return $resp;
    }

    private function patchPolicyCreate(): Response
    {
        $this->gate('apps.manage', true);
        try {
            $id = $this->patching()->addPolicy($this->auth->admin, $this->req->post, $this->ip());
        } catch (HttpError $e) {
            return $this->patchOverview($e->getMessage(), $e->status);
        }
        return Response::redirect('/patching/policies/' . $id . '?m=patch_policy_created');
    }

    private function patchPolicyPage(string $id, ?string $error = null, int $status = 200): Response
    {
        $e = $this->gate();
        $p = $this->patching();
        $pol = $p->policy($id);
        $resp = $this->page('patch_policy', $pol['name'], ['p' => $pol, 'assignments' => $p->assignments($id), 'groups' => $e->groups(),
            'systems' => $e->systems(), 'error' => $error], 'patching');
        $resp->status = $status;
        return $resp;
    }

    private function patchPolicySave(string $id): Response
    {
        $this->gate('apps.manage', true);
        try {
            $this->patching()->updatePolicy($this->auth->admin, $id, $this->req->post, $this->ip());
        } catch (HttpError $e) {
            return $this->patchPolicyPage($id, $e->getMessage(), $e->status);
        }
        return Response::redirect('/patching/policies/' . $id . '?m=patch_policy_saved');
    }

    private function patchPolicyDelete(string $id): Response
    {
        $this->gate('apps.manage', true);
        $this->patching()->deletePolicy($this->auth->admin, $id, $this->ip());
        return Response::redirect('/patching?m=patch_policy_deleted');
    }

    private function patchAssign(string $id): Response
    {
        $this->gate('apps.manage', true);
        try {
            $this->patching()->assign($this->auth->admin, $id, $this->req->post, $this->ip());
        } catch (HttpError $e) {
            return $this->patchPolicyPage($id, $e->getMessage(), $e->status);
        }
        return Response::redirect('/patching/policies/' . $id . '?m=patch_assigned');
    }

    private function patchUnassign(string $id): Response
    {
        $this->gate('apps.manage', true);
        $policy = $this->patching()->unassign($this->auth->admin, $id, $this->ip());
        return Response::redirect('/patching/policies/' . $policy . '?m=patch_unassigned');
    }

    /** Overruling the gate changes what the whole estate installs, so it is confirmed. */
    private function snapshotDecide(string $id, bool $promote): Response
    {
        $this->gate('apps.manage', true);
        try {
            $this->stepUp();
            $this->patching()->decide($this->auth->admin, (int) $id, $promote, $this->ip());
        } catch (HttpError $e) {
            return $this->patchOverview($e->getMessage(), $e->status);
        }
        return Response::redirect('/patching?m=' . ($promote ? 'snapshot_promoted' : 'snapshot_halted'));
    }

    private function expedite(): Response
    {
        $this->gate('apps.manage', true);
        try {
            $this->patching()->requestExpedite($this->auth->admin, $this->req->post, $this->ip());
        } catch (HttpError $e) {
            return $this->patchOverview($e->getMessage(), $e->status);
        }
        return Response::redirect('/patching?m=expedite_requested#expedite');
    }

    private function systemPatching(string $id): Response
    {
        $e = $this->gate();
        $s = $e->system($id);
        return $this->page('system_patching', ($s['hostname'] ?: 'System') . ' · patching', ['s' => $s, 'runs' => $this->patching()->runs($s['id'])], 'systems');
    }
}
