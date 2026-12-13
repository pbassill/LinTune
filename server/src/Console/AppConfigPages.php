<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Console;

use LinTune\Core\HttpError;
use LinTune\Core\Response;
use LinTune\Core\Router;
use LinTune\Domain\AppConfig;

/**
 * The console's pages for application configuration: the applications
 * LinTune defines, profiles and their items, assignments and revisions,
 * variables and secrets, and each system's applications as its agent last
 * reported them.
 */
trait AppConfigPages
{
    public const APPCFG_MESSAGES = [
        'appcfg_created' => 'The profile has been created. Add its items, then assign it.',
        'appcfg_saved' => 'The profile has been saved as a new revision. It reaches the systems it is assigned to at their next check-in.',
        'appcfg_reverted' => 'The profile has been returned to the earlier revision, as a new revision.',
        'appcfg_deleted' => 'The profile has been deleted. LinTune takes its files and keys out at each system\'s next check-in.',
        'appcfg_assigned' => 'The profile has been assigned.',
        'appcfg_unassigned' => 'The assignment has been removed. LinTune takes its files and keys out at each system\'s next check-in.',
        'var_saved' => 'The variable has been saved.',
        'secret_saved' => 'The secret has been sealed to the signing service\'s key. It cannot be shown again.',
        'var_deleted' => 'The variable has been deleted.',
    ];

    private function appConfigRoutes(Router $r): void
    {
        $r->add('GET', '/app-config', fn() => $this->appcfgList());
        $r->add('POST', '/app-config', fn() => $this->appcfgCreate());
        $r->add('GET', '/app-config/{id}', fn($q, $p) => $this->appcfgProfile($p['id']));
        $r->add('POST', '/app-config/{id}', fn($q, $p) => $this->appcfgSave($p['id']));
        $r->add('POST', '/app-config/{id}/delete', fn($q, $p) => $this->appcfgDelete($p['id']));
        $r->add('POST', '/app-config/{id}/assignments', fn($q, $p) => $this->appcfgAssign($p['id']));
        $r->add('POST', '/app-config/{id}/revert/{rev}', fn($q, $p) => $this->appcfgRevert($p['id'], (int) $p['rev']));
        $r->add('POST', '/app-assignments/{id}/delete', fn($q, $p) => $this->appcfgUnassign($p['id']));
        $r->add('GET', '/variables', fn() => $this->variablesPage());
        $r->add('POST', '/variables', fn() => $this->variableSave());
        $r->add('POST', '/variables/{id}/delete', fn($q, $p) => $this->variableDelete($p['id']));
        $r->add('GET', '/systems/{id}/apps', fn($q, $p) => $this->systemAppConfig($p['id']));
    }

    private function appcfg(): AppConfig
    {
        return new AppConfig($this->db, $this->auth->admin['tenant_id']);
    }

    private function appcfgList(?string $error = null, int $status = 200): Response
    {
        $this->gate();
        $a = $this->appcfg();
        $resp = $this->page('app_config', 'Application configuration', ['profiles' => $a->profiles(), 'estate' => $a->estate(),
            'definitions' => AppConfig::definitions(), 'error' => $error], 'app_config');
        $resp->status = $status;
        return $resp;
    }

    private function appcfgCreate(): Response
    {
        $this->gate('config.manage', true);
        try {
            $id = $this->appcfg()->create($this->auth->admin, $this->req->post, $this->ip());
        } catch (HttpError $e) {
            if ($e->status === 404) {
                return $this->appcfgList($e->getMessage(), 400);
            }
            return $this->appcfgList($e->getMessage(), $e->status);
        }
        return Response::redirect('/app-config/' . $id . '?m=appcfg_created');
    }

    private function appcfgProfile(string $id, ?string $error = null, int $status = 200, ?array $proposed = null): Response
    {
        $e = $this->gate();
        $a = $this->appcfg();
        $p = $a->profile($id);
        $resp = $this->page('app_profile', $p['name'], ['p' => $p, 'def' => AppConfig::definition($p['app']), 'items' => $proposed ?? $p['items'],
            'assignments' => $a->assignments($id), 'revisions' => $a->revisions($id), 'groups' => $e->groups(), 'systems' => $e->systems(), 'error' => $error], 'app_config');
        $resp->status = $status;
        return $resp;
    }

    private function appcfgSave(string $id): Response
    {
        $this->gate('config.manage', true);
        $a = $this->appcfg();
        $p = $a->profile($id);
        $items = AppConfig::itemsFrom($p['app'], $this->req->post);
        try {
            $a->save($this->auth->admin, $id, $this->req->post, $items, $this->ip());
        } catch (HttpError $e) {
            if ($e->status === 404) {
                throw $e;
            }
            return $this->appcfgProfile($id, $e->getMessage(), $e->status, $items);
        }
        return Response::redirect('/app-config/' . $id . '?m=appcfg_saved');
    }

    private function appcfgRevert(string $id, int $rev): Response
    {
        $this->gate('config.manage', true);
        $this->appcfg()->revert($this->auth->admin, $id, $rev, $this->ip());
        return Response::redirect('/app-config/' . $id . '?m=appcfg_reverted');
    }

    private function appcfgDelete(string $id): Response
    {
        $this->gate('config.manage', true);
        $this->appcfg()->delete($this->auth->admin, $id, $this->ip());
        return Response::redirect('/app-config?m=appcfg_deleted');
    }

    private function appcfgAssign(string $id): Response
    {
        $this->gate('config.manage', true);
        try {
            $this->appcfg()->assign($this->auth->admin, $id, $this->req->post, $this->ip());
        } catch (HttpError $e) {
            if ($e->status === 404) {
                throw $e;
            }
            return $this->appcfgProfile($id, $e->getMessage(), $e->status);
        }
        return Response::redirect('/app-config/' . $id . '?m=appcfg_assigned#assignments');
    }

    private function appcfgUnassign(string $id): Response
    {
        $this->gate('config.manage', true);
        $profile = $this->appcfg()->unassign($this->auth->admin, $id, $this->ip());
        return Response::redirect('/app-config/' . $profile . '?m=appcfg_unassigned#assignments');
    }

    private function variablesPage(?string $error = null, int $status = 200, array $form = []): Response
    {
        $e = $this->gate();
        $st = $this->db->prepare('SELECT slug FROM tenants WHERE id = ?');
        $st->execute([$this->auth->admin['tenant_id']]);
        $resp = $this->page('variables', 'Variables and secrets', ['variables' => $this->appcfg()->variables(), 'groups' => $e->groups(), 'systems' => $e->systems(),
            'secretsKey' => AppConfig::secretsKey((string) $st->fetchColumn()) !== null, 'error' => $error, 'form' => $form], 'variables');
        $resp->status = $status;
        $resp->headers['Cache-Control'] = 'no-store';
        return $resp;
    }

    private function variableSave(): Response
    {
        $this->gate('config.manage', true);
        $post = $this->req->post;
        try {
            $this->appcfg()->setVariable($this->auth->admin, $post, $this->ip());
        } catch (HttpError $e) {
            unset($post['secret']); // never sent back to the browser
            return $this->variablesPage($e->getMessage(), $e->status, $post);
        }
        return Response::redirect('/variables?m=' . (($post['kind'] ?? '') === 'secret' ? 'secret_saved' : 'var_saved'));
    }

    private function variableDelete(string $id): Response
    {
        $this->gate('config.manage', true);
        $this->appcfg()->deleteVariable($this->auth->admin, $id, $this->ip());
        return Response::redirect('/variables?m=var_deleted');
    }

    private function systemAppConfig(string $id): Response
    {
        $e = $this->gate();
        $s = $e->system($id);
        return $this->page('system_apps', ($s['hostname'] ?: 'System') . ' · applications', ['s' => $s] + $this->appcfg()->forSystem($s), 'systems');
    }
}
