<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Console;

use LinTune\Core\HttpError;
use LinTune\Core\Response;
use LinTune\Core\Router;
use LinTune\Domain\Roles;

/**
 * The console's pages for roles: the roles LinTune supplies as examples,
 * what adopting each would do here, and adoption itself.
 */
trait RolePages
{
    private function roleRoutes(Router $r): void
    {
        $r->add('GET', '/roles', fn() => $this->roleList());
        $r->add('GET', '/roles/{id}', fn($q, $p) => $this->roleView($p['id']));
        $r->add('POST', '/roles/{id}/adopt', fn($q, $p) => $this->roleAdopt($p['id']));
    }

    private function roles(): Roles
    {
        return new Roles($this->db, $this->auth->admin['tenant_id']);
    }

    private function roleList(): Response
    {
        $this->gate();
        return $this->page('roles', 'Roles and standard tooling', ['roles' => $this->roles()->overview()], 'roles');
    }

    /** Adoption changes the catalogue, assignments, profiles and standards at once. */
    private function mayAdopt(): bool
    {
        foreach (['groups.manage', 'apps.manage', 'config.manage'] as $perm) {
            if (!$this->auth->can($perm)) {
                return false;
            }
        }
        return true;
    }

    private function roleView(string $id, ?array $done = null, ?string $error = null, int $status = 200): Response
    {
        $this->gate();
        $plan = $this->roles()->plan($id);
        $resp = $this->page('role', $plan['role']['name'], ['plan' => $plan, 'done' => $done, 'error' => $error, 'mayAdopt' => $this->mayAdopt(),
            'mayGrant' => $this->auth->can('access.manage'), 'sources' => Roles::SOURCES], 'roles');
        $resp->status = $status;
        return $resp;
    }

    private function roleAdopt(string $id): Response
    {
        $this->gate('view', true);
        Roles::role($id);
        if (!$this->mayAdopt()) {
            throw new HttpError(403, 'Adopting a role needs the permissions to manage groups, applications and configuration.');
        }
        try {
            $this->stepUp();
            $done = $this->roles()->adopt($this->auth->admin, $id, $this->auth->can('access.manage'), $this->ip());
        } catch (HttpError $e) {
            if ($e->status === 404) {
                throw $e;
            }
            return $this->roleView($id, null, $e->getMessage(), $e->status);
        }
        return $this->roleView($id, $done === [] ? ['Nothing was missing: the role is in place.'] : $done);
    }
}
