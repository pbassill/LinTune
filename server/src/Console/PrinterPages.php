<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Console;

use LinTune\Core\HttpError;
use LinTune\Core\Response;
use LinTune\Core\Router;
use LinTune\Domain\Estate;
use LinTune\Domain\Identity;
use LinTune\Domain\Printers;

/**
 * The console's pages for print queues: the tenant's printers, where each is
 * offered and whether it is the default there, and what one system has.
 */
trait PrinterPages
{
    public const PRINTER_MESSAGES = [
        'printer-saved' => 'The printer is saved. Systems that are offered it pick the change up at their next check-in.',
        'printer-deleted' => 'The printer is deleted. LinTune removes its queue from every system.',
        'printer-assigned' => 'The printer is offered there now.',
        'printer-unassigned' => 'The printer is no longer offered there; LinTune removes its queue from the systems concerned.',
    ];

    private function printerRoutes(Router $r): void
    {
        $r->add('GET', '/printers', fn() => $this->printerList());
        $r->add('POST', '/printers', fn() => $this->printerSave(null));
        $r->add('GET', '/printers/{id}', fn($q, $p) => $this->printerView($p['id']));
        $r->add('POST', '/printers/{id}', fn($q, $p) => $this->printerSave($p['id']));
        $r->add('POST', '/printers/{id}/delete', fn($q, $p) => $this->printerDelete($p['id']));
        $r->add('POST', '/printers/{id}/assignments', fn($q, $p) => $this->printerAssign($p['id']));
        $r->add('POST', '/printer-assignments/{id}/delete', fn($q, $p) => $this->printerUnassign($p['id']));
        $r->add('GET', '/systems/{id}/printers', fn($q, $p) => $this->systemPrinters($p['id']));
    }

    private function printers(): Printers
    {
        return new Printers($this->db, $this->auth->admin['tenant_id']);
    }

    private function printerList(?string $error = null, array $old = [], int $status = 200): Response
    {
        $this->gate();
        $resp = $this->page('printers', 'Printers', ['printers' => $this->printers()->all(), 'error' => $error, 'old' => $old,
            'mayEdit' => $this->auth->can('config.manage')], 'printers');
        $resp->status = $status;
        return $resp;
    }

    private function printerView(string $id, ?string $error = null, array $old = [], int $status = 200): Response
    {
        $this->gate();
        $p = $this->printers()->printer($id);
        $groups = $this->db->prepare('SELECT id, name FROM system_groups WHERE tenant_id = ? ORDER BY name');
        $groups->execute([$this->auth->admin['tenant_id']]);
        $resp = $this->page('printer', $p['name'], ['p' => $p, 'assignments' => $this->printers()->assignments($id), 'groups' => $groups->fetchAll(),
            'systems' => (new Estate($this->db, $this->auth->admin['tenant_id']))->systems(), 'error' => $error, 'old' => $old,
            'mayEdit' => $this->auth->can('config.manage')], 'printers');
        $resp->status = $status;
        return $resp;
    }

    private function printerSave(?string $id): Response
    {
        $this->gate('config.manage', true);
        try {
            $id = $this->printers()->save($this->auth->admin, $id, $_POST, $this->ip());
        } catch (HttpError $e) {
            if ($e->status === 404) {
                throw $e;
            }
            return $id === null ? $this->printerList($e->getMessage(), $_POST, $e->status) : $this->printerView($id, $e->getMessage(), $_POST, $e->status);
        }
        return Response::redirect('/printers/' . $id . '?m=printer-saved');
    }

    private function printerDelete(string $id): Response
    {
        $this->gate('config.manage', true);
        $this->printers()->delete($this->auth->admin, $id, $this->ip());
        return Response::redirect('/printers?m=printer-deleted');
    }

    private function printerAssign(string $id): Response
    {
        $this->gate('config.manage', true);
        try {
            $this->printers()->assign($this->auth->admin, $id, $_POST, $this->ip());
        } catch (HttpError $e) {
            if ($e->status === 404) {
                throw $e;
            }
            return $this->printerView($id, $e->getMessage(), [], $e->status);
        }
        return Response::redirect('/printers/' . $id . '?m=printer-assigned');
    }

    private function printerUnassign(string $assignmentId): Response
    {
        $this->gate('config.manage', true);
        $printerId = $this->printers()->unassign($this->auth->admin, $assignmentId, $this->ip());
        return Response::redirect('/printers/' . $printerId . '?m=printer-unassigned');
    }

    private function systemPrinters(string $id): Response
    {
        $this->gate();
        $tenant = $this->auth->admin['tenant_id'];
        $s = (new Estate($this->db, $tenant))->system($id);
        $groups = Identity::systemGroupsOf($this->db, $tenant, $s['id'], $s['class']);
        [$queues, $default] = Printers::resolve(Printers::load($this->db, $tenant), $s['id'], $groups);
        return $this->page('system_printers', $s['hostname'] . ': printers', ['s' => $s, 'queues' => $queues, 'default' => $default,
            'reported' => $this->printers()->reported($s['id']), 'supported' => Printers::agentSupports($s['agent_version'])], 'systems');
    }
}
