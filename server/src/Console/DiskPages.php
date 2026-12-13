<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Console;

use LinTune\Core\HttpError;
use LinTune\Core\Response;
use LinTune\Core\Router;
use LinTune\Domain\Disks;

/**
 * The console's pages for disk encryption: policies and their assignments,
 * the estate's volumes, each system's volumes and key slots, and the
 * retrieval of a recovery key, which a second administrator approves and
 * which is shown once.
 */
trait DiskPages
{
    public const DISK_MESSAGES = [
        'disk_created' => 'The policy has been created. Assign it to a group or to every system.',
        'disk_saved' => 'The policy has been saved. It reaches the systems it is assigned to at their next check-in.',
        'disk_deleted' => 'The policy has been deleted. Systems keep their volumes and recovery keys as they are.',
        'disk_assigned' => 'The policy has been assigned.',
        'disk_unassigned' => 'The assignment has been removed.',
        'disk_requested' => 'The retrieval waits for a second global administrator’s approval. Once approved, open it here to see the recovery key, once.',
    ];

    private function diskRoutes(Router $r): void
    {
        $r->add('GET', '/disk-encryption', fn() => $this->diskList());
        $r->add('POST', '/disk-encryption/policies', fn() => $this->diskCreate());
        $r->add('GET', '/disk-encryption/policies/{id}', fn($q, $p) => $this->diskPolicy($p['id']));
        $r->add('POST', '/disk-encryption/policies/{id}', fn($q, $p) => $this->diskSave($p['id']));
        $r->add('POST', '/disk-encryption/policies/{id}/delete', fn($q, $p) => $this->diskDelete($p['id']));
        $r->add('POST', '/disk-encryption/policies/{id}/assignments', fn($q, $p) => $this->diskAssign($p['id']));
        $r->add('POST', '/disk-assignments/{id}/delete', fn($q, $p) => $this->diskUnassign($p['id']));
        $r->add('GET', '/systems/{id}/disks', fn($q, $p) => $this->systemDisks($p['id']));
        $r->add('POST', '/systems/{id}/disks/retrieve', fn($q, $p) => $this->diskRetrieve($p['id']));
        $r->add('GET', '/disk-retrievals/{id}', fn($q, $p) => $this->diskRetrieval($p['id']));
        $r->add('POST', '/disk-retrievals/{id}/collect', fn($q, $p) => $this->diskCollect($p['id']));
    }

    private function disks(): Disks
    {
        return new Disks($this->db, $this->auth->admin['tenant_id']);
    }

    private function diskList(?string $error = null, int $status = 200): Response
    {
        $this->gate();
        $d = $this->disks();
        $resp = $this->page('disk_encryption', 'Disk encryption', ['policies' => $d->policies(), 'estate' => $d->estate(), 'error' => $error], 'disks');
        $resp->status = $status;
        return $resp;
    }

    private function diskCreate(): Response
    {
        $this->gate('config.manage', true);
        try {
            $id = $this->disks()->create($this->auth->admin, $this->req->post, $this->ip());
        } catch (HttpError $e) {
            return $this->diskList($e->getMessage(), $e->status);
        }
        return Response::redirect('/disk-encryption/policies/' . $id . '?m=disk_created');
    }

    private function diskPolicy(string $id, ?string $error = null, int $status = 200): Response
    {
        $e = $this->gate();
        $d = $this->disks();
        $resp = $this->page('disk_policy', 'Disk encryption policy', ['p' => $d->policy($id), 'assignments' => $d->assignments($id),
            'groups' => $e->groups(), 'systems' => $e->systems(), 'error' => $error], 'disks');
        $resp->status = $status;
        return $resp;
    }

    private function diskSave(string $id): Response
    {
        $this->gate('config.manage', true);
        try {
            $this->disks()->update($this->auth->admin, $id, $this->req->post, $this->ip());
        } catch (HttpError $e) {
            if ($e->status === 404) {
                throw $e;
            }
            return $this->diskPolicy($id, $e->getMessage(), $e->status);
        }
        return Response::redirect('/disk-encryption/policies/' . $id . '?m=disk_saved');
    }

    private function diskDelete(string $id): Response
    {
        $this->gate('config.manage', true);
        $this->disks()->delete($this->auth->admin, $id, $this->ip());
        return Response::redirect('/disk-encryption?m=disk_deleted');
    }

    private function diskAssign(string $id): Response
    {
        $this->gate('config.manage', true);
        try {
            $this->disks()->assign($this->auth->admin, $id, $this->req->post, $this->ip());
        } catch (HttpError $e) {
            if ($e->status === 404) {
                throw $e;
            }
            return $this->diskPolicy($id, $e->getMessage(), $e->status);
        }
        return Response::redirect('/disk-encryption/policies/' . $id . '?m=disk_assigned#assignments');
    }

    private function diskUnassign(string $id): Response
    {
        $this->gate('config.manage', true);
        $policy = $this->disks()->unassign($this->auth->admin, $id, $this->ip());
        return Response::redirect('/disk-encryption/policies/' . $policy . '?m=disk_unassigned#assignments');
    }

    private function systemDisks(string $id, ?string $error = null, int $status = 200): Response
    {
        $e = $this->gate();
        $s = $e->system($id);
        $resp = $this->page('system_disks', ($s['hostname'] ?: 'System') . ' · disks', ['s' => $s, 'error' => $error] + $this->disks()->forSystem($s), 'systems');
        $resp->status = $status;
        return $resp;
    }

    private function diskRetrieve(string $systemId): Response
    {
        $this->gate('breakglass.request', true);
        try {
            $id = $this->disks()->request($this->auth->admin, $systemId, $this->req->input('uuid'), $this->req->input('reason'), $this->ip());
        } catch (HttpError $e) {
            if ($e->status === 404) {
                throw $e;
            }
            return $this->systemDisks($systemId, $e->getMessage(), $e->status);
        }
        return Response::redirect('/disk-retrievals/' . $id . '?m=disk_requested');
    }

    private function diskRetrieval(string $id, ?array $revealed = null): Response
    {
        $this->gate('breakglass.request');
        $r = $this->disks()->retrieval($id);
        return $this->page('disk_retrieval', 'Recovery key', ['r' => $r, 'revealed' => $revealed, 'mine' => $r['requested_by'] === $this->auth->admin['id']], 'systems');
    }

    private function diskCollect(string $id): Response
    {
        $this->gate('breakglass.request', true);
        $this->stepUp();
        $revealed = $this->disks()->collect($this->auth->admin, $id, $this->ip());
        $resp = $this->diskRetrieval($id, $revealed);
        $resp->headers['Cache-Control'] = 'no-store';
        return $resp;
    }
}
