<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Console;

use LinTune\Core\HttpError;
use LinTune\Core\Response;
use LinTune\Core\Router;
use LinTune\Domain\Applications;

/**
 * The console's pages for applications: the catalogue, its assignments,
 * repositories, the component policy, and each system's effective policy.
 */
trait AppPages
{
    public const APP_MESSAGES = [
        'app_created' => 'The application is in the catalogue. Assign it to systems to deploy it.',
        'app_saved' => 'The application has been saved. Systems it reaches receive the change at their next check-in.',
        'app_deleted' => 'The application has been removed from the catalogue.',
        'rollout_released' => 'The rollout has been released. Systems beyond the pilot ring install it in their next maintenance window.',
        'rollout_halted' => 'The rollout has been halted. Only pilot systems keep it.',
        'assigned' => 'The assignment has been made. Systems it reaches receive it at their next check-in.',
        'unassigned' => 'The assignment has been removed.',
        'repo_created' => 'The repository has been added. Systems are given it when an application they receive comes from it.',
        'repo_deleted' => 'The repository has been removed, and is withdrawn from systems at their next check-in.',
        'policy_saved' => 'The component policy has been saved.',
        'priority_saved' => 'The group’s priority has been saved.',
    ];

    private function appRoutes(Router $r): void
    {
        $r->add('GET', '/applications', fn() => $this->appCatalogue());
        $r->add('POST', '/applications', fn() => $this->appCreate());
        $r->add('POST', '/applications/policy', fn() => $this->appPolicy());
        $r->add('GET', '/applications/{id}', fn($q, $p) => $this->appPage($p['id']));
        $r->add('POST', '/applications/{id}', fn($q, $p) => $this->appSave($p['id']));
        $r->add('POST', '/applications/{id}/delete', fn($q, $p) => $this->appDelete($p['id']));
        $r->add('POST', '/applications/{id}/assignments', fn($q, $p) => $this->appAssign($p['id']));
        $r->add('POST', '/assignments/{id}/delete', fn($q, $p) => $this->appUnassign($p['id']));
        $r->add('POST', '/assignments/{id}/release', fn($q, $p) => $this->appRollout($p['id'], true));
        $r->add('POST', '/assignments/{id}/halt', fn($q, $p) => $this->appRollout($p['id'], false));
        $r->add('GET', '/repositories', fn() => $this->repoList());
        $r->add('POST', '/repositories', fn() => $this->repoCreate());
        $r->add('POST', '/repositories/{id}/delete', fn($q, $p) => $this->repoDelete($p['id']));
        $r->add('GET', '/systems/{id}/applications', fn($q, $p) => $this->systemApps($p['id']));
        $r->add('POST', '/groups/{id}/priority', fn($q, $p) => $this->groupPriority($p['id']));
    }

    private function apps(): Applications
    {
        return new Applications($this->db, $this->auth->admin['tenant_id']);
    }

    private function tenantSlug(): string
    {
        $st = $this->db->prepare('SELECT slug FROM tenants WHERE id = ?');
        $st->execute([$this->auth->admin['tenant_id']]);
        return (string) $st->fetchColumn();
    }

    private function appCatalogue(?string $error = null, int $status = 200): Response
    {
        $e = $this->gate();
        $apps = $this->apps();
        $resp = $this->page('applications', 'Applications', [
            'apps' => $apps->apps(), 'repos' => $apps->repositories(), 'policy' => $apps->componentPolicy(),
            'components' => $apps->componentSummary(), 'error' => $error,
        ], 'applications');
        $resp->status = $status;
        return $resp;
    }

    private function appCreate(): Response
    {
        $this->gate('apps.manage', true);
        try {
            $id = $this->apps()->addApp($this->auth->admin, $this->req->post, $this->ip());
        } catch (HttpError $e) {
            return $this->appCatalogue($e->getMessage(), $e->status);
        }
        return Response::redirect('/applications/' . $id . '?m=app_created');
    }

    private function appPolicy(): Response
    {
        $this->gate('apps.manage', true);
        $this->apps()->saveComponentPolicy($this->auth->admin, $this->req->input('mode'), (string) ($this->req->post['exceptions'] ?? ''), $this->ip());
        return Response::redirect('/applications?m=policy_saved');
    }

    private function appPage(string $id, ?string $error = null, int $status = 200): Response
    {
        $e = $this->gate();
        $apps = $this->apps();
        $a = $apps->app($id);
        $allow = Applications::allowLists($this->tenantSlug());
        $warning = null;
        if ($a['kind'] === 'snap' && (int) $a['classic'] && $allow !== null && !in_array($a['package'], $allow['classic_snaps'], true)) {
            $warning = 'The signing service does not list ' . $a['package'] . ' among the snaps allowed classic confinement, so manifests that install it will not be signed. Its operator adds it under classic_snaps.';
        }
        $resp = $this->page('application', $a['name'], [
            'a' => $a, 'assignments' => $apps->assignments($id), 'repos' => $apps->repositories(),
            'groups' => $e->groups(), 'systems' => $e->systems(), 'error' => $error, 'warning' => $warning,
        ], 'applications');
        $resp->status = $status;
        return $resp;
    }

    private function appSave(string $id): Response
    {
        $this->gate('apps.manage', true);
        try {
            $this->apps()->updateApp($this->auth->admin, $id, $this->req->post, $this->ip());
        } catch (HttpError $e) {
            return $this->appPage($id, $e->getMessage(), $e->status);
        }
        return Response::redirect('/applications/' . $id . '?m=app_saved');
    }

    private function appDelete(string $id): Response
    {
        $this->gate('apps.manage', true);
        try {
            $this->apps()->deleteApp($this->auth->admin, $id, $this->ip());
        } catch (HttpError $e) {
            return $this->appPage($id, $e->getMessage(), $e->status);
        }
        return Response::redirect('/applications?m=app_deleted');
    }

    private function appAssign(string $id): Response
    {
        $this->gate('apps.manage', true);
        try {
            $this->apps()->assign($this->auth->admin, $id, $this->req->post, $this->ip());
        } catch (HttpError $e) {
            return $this->appPage($id, $e->getMessage(), $e->status);
        }
        return Response::redirect('/applications/' . $id . '?m=assigned#assignments');
    }

    private function appUnassign(string $id): Response
    {
        $this->gate('apps.manage', true);
        $app = $this->apps()->unassign($this->auth->admin, $id, $this->ip());
        return Response::redirect('/applications/' . $app . '?m=unassigned#assignments');
    }

    private function appRollout(string $id, bool $release): Response
    {
        $this->gate('apps.manage', true);
        $st = $this->db->prepare('SELECT application_id FROM app_assignments WHERE id = ? AND tenant_id = ?');
        $st->execute([$id, $this->auth->admin['tenant_id']]);
        $app = $st->fetchColumn();
        $this->apps()->decideRollout($this->auth->admin, $id, $release, $this->ip());
        return Response::redirect('/applications/' . $app . '?m=' . ($release ? 'rollout_released' : 'rollout_halted') . '#assignments');
    }

    private function repoList(?string $error = null, int $status = 200): Response
    {
        $this->gate();
        $allow = Applications::allowLists($this->tenantSlug());
        $resp = $this->page('repositories', 'Repositories', ['repos' => $this->apps()->repositories(), 'allow' => $allow, 'error' => $error], 'repositories');
        $resp->status = $status;
        return $resp;
    }

    private function repoCreate(): Response
    {
        $this->gate('apps.manage', true);
        try {
            $this->apps()->addRepository($this->auth->admin, $this->req->post, $this->ip());
        } catch (HttpError $e) {
            return $this->repoList($e->getMessage(), $e->status);
        }
        return Response::redirect('/repositories?m=repo_created');
    }

    private function repoDelete(string $id): Response
    {
        $this->gate('apps.manage', true);
        try {
            $this->apps()->deleteRepository($this->auth->admin, $id, $this->ip());
        } catch (HttpError $e) {
            return $this->repoList($e->getMessage(), $e->status);
        }
        return Response::redirect('/repositories?m=repo_deleted');
    }

    private function systemApps(string $id): Response
    {
        $e = $this->gate();
        $s = $e->system($id);
        return $this->page('system_applications', ($s['hostname'] ?: 'System') . ' · applications', ['s' => $s, 'eff' => $this->apps()->effective($s)], 'systems');
    }

    private function groupPriority(string $id): Response
    {
        $this->gate('apps.manage', true);
        $this->apps()->setGroupPriority($this->auth->admin, $id, (int) $this->req->input('priority'), $this->ip());
        return Response::redirect('/groups/' . rawurlencode($id) . '?m=priority_saved');
    }
}
