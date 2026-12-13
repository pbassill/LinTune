<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Console;

use LinTune\Core\HttpError;
use LinTune\Core\Response;
use LinTune\Core\Router;
use LinTune\Domain\Configuration;

/**
 * The console's pages for operating system configuration: profiles built
 * from the settings catalogue, their revisions and assignments, simulation
 * before anything is saved or assigned, the catalogue itself, and the
 * effective policy of each system.
 */
trait ConfigPages
{
    public const CONFIG_MESSAGES = [
        'config_created' => 'The profile has been created. Choose its settings, then assign it, in audit mode first.',
        'config_saved' => 'A new revision has been saved. It reaches the systems the profile is assigned to at their next check-in.',
        'config_unchanged' => 'Nothing had changed, so no revision was made.',
        'config_reverted' => 'The profile has been returned to an earlier revision, as a new revision.',
        'config_deleted' => 'The profile has been deleted. LinTune takes its settings out at each system\'s next check-in.',
        'config_assigned' => 'The profile has been assigned.',
        'config_unassigned' => 'The assignment has been removed.',
    ];

    private function configRoutes(Router $r): void
    {
        $r->add('GET', '/configuration', fn() => $this->configList());
        $r->add('POST', '/configuration/profiles', fn() => $this->configCreate());
        $r->add('GET', '/configuration/catalogue', fn() => $this->configCatalogue());
        $r->add('GET', '/configuration/profiles/{id}', fn($q, $p) => $this->configProfile($p['id']));
        $r->add('POST', '/configuration/profiles/{id}', fn($q, $p) => $this->configSave($p['id']));
        $r->add('POST', '/configuration/profiles/{id}/revert/{rev}', fn($q, $p) => $this->configRevert($p['id'], $p['rev']));
        $r->add('POST', '/configuration/profiles/{id}/delete', fn($q, $p) => $this->configDelete($p['id']));
        $r->add('POST', '/configuration/profiles/{id}/assignments', fn($q, $p) => $this->configAssign($p['id']));
        $r->add('POST', '/config-assignments/{id}/delete', fn($q, $p) => $this->configUnassign($p['id']));
        $r->add('GET', '/systems/{id}/configuration', fn($q, $p) => $this->systemConfiguration($p['id']));
    }

    private function config(): Configuration
    {
        return new Configuration($this->db, $this->auth->admin['tenant_id']);
    }

    private function configList(?string $error = null, int $status = 200): Response
    {
        $this->gate();
        $c = $this->config();
        $resp = $this->page('configuration', 'Configuration', ['profiles' => $c->profiles(), 'assignments' => $c->assignments(), 'error' => $error], 'configuration');
        $resp->status = $status;
        return $resp;
    }

    private function configCreate(): Response
    {
        $this->gate('config.manage', true);
        try {
            $id = $this->config()->create($this->auth->admin, $this->req->post, $this->ip());
        } catch (HttpError $e) {
            return $this->configList($e->getMessage(), $e->status);
        }
        return Response::redirect('/configuration/profiles/' . $id . '?m=config_created');
    }

    private function configCatalogue(): Response
    {
        $this->gate();
        return $this->page('config_catalogue', 'Settings catalogue', ['domains' => Configuration::byDomain()], 'catalogue');
    }

    /** The profile page, with a proposed revision or assignment and its simulation when given. */
    private function configProfile(string $id, ?string $error = null, int $status = 200, ?array $proposed = null, ?array $simulation = null): Response
    {
        $e = $this->gate();
        $c = $this->config();
        $p = $c->profile($id);
        $resp = $this->page('config_profile', $p['name'], [
            'p' => $p, 'values' => $proposed ?? $p['settings'], 'proposed' => $proposed !== null, 'simulation' => $simulation,
            'revisions' => $c->revisions($id), 'assignments' => $c->assignments($id), 'domains' => Configuration::byDomain(),
            'groups' => $e->groups(), 'systems' => $e->systems(), 'error' => $error,
        ], 'configuration');
        $resp->status = $status;
        return $resp;
    }

    private function configSave(string $id): Response
    {
        $this->gate('config.manage', true);
        $c = $this->config();
        try {
            $settings = Configuration::settingsFrom($this->req->post);
            if ($this->req->input('action') === 'simulate') {
                return $this->configProfile($id, null, 200, $settings, $c->simulate($id, $settings));
            }
            $before = (int) $c->profile($id)['revision'];
            $rev = $c->save($this->auth->admin, $id, $this->req->post, $settings, $this->ip());
        } catch (HttpError $e) {
            return $this->configProfile($id, $e->getMessage(), $e->status);
        }
        return Response::redirect('/configuration/profiles/' . $id . '?m=' . ($rev === $before ? 'config_unchanged' : 'config_saved'));
    }

    private function configRevert(string $id, string $rev): Response
    {
        $this->gate('config.manage', true);
        if (!ctype_digit($rev)) {
            throw new HttpError(404, 'No such revision.');
        }
        $this->config()->revert($this->auth->admin, $id, (int) $rev, $this->ip());
        return Response::redirect('/configuration/profiles/' . $id . '?m=config_reverted');
    }

    private function configDelete(string $id): Response
    {
        $this->gate('config.manage', true);
        $this->config()->delete($this->auth->admin, $id, $this->ip());
        return Response::redirect('/configuration?m=config_deleted');
    }

    private function configAssign(string $id): Response
    {
        $this->gate('config.manage', true);
        $c = $this->config();
        try {
            if ($this->req->input('action') === 'simulate') {
                $a = $c->assignment($id, $this->req->post);
                return $this->configProfile($id, null, 200, null, $c->simulate($id, null, $a) + ['assignment' => $a]);
            }
            $c->assign($this->auth->admin, $id, $this->req->post, $this->ip());
        } catch (HttpError $e) {
            return $this->configProfile($id, $e->getMessage(), $e->status);
        }
        return Response::redirect('/configuration/profiles/' . $id . '?m=config_assigned#assignments');
    }

    private function configUnassign(string $id): Response
    {
        $this->gate('config.manage', true);
        $profile = $this->config()->unassign($this->auth->admin, $id, $this->ip());
        return Response::redirect('/configuration/profiles/' . $profile . '?m=config_unassigned#assignments');
    }

    private function systemConfiguration(string $id): Response
    {
        $e = $this->gate();
        $s = $e->system($id);
        $eff = $this->config()->effective($s);
        $st = $this->db->prepare('SELECT * FROM config_events WHERE system_id = ? ORDER BY at DESC, seq DESC LIMIT 30');
        $st->execute([$s['id']]);
        return $this->page('system_configuration', ($s['hostname'] ?: 'System') . ' · configuration', [
            's' => $s, 'resolved' => $eff['resolved'], 'reported' => $eff['reported'], 'exceptions' => $eff['exceptions'], 'events' => $st->fetchAll(), 'catalogue' => Configuration::catalogue(),
        ], 'systems');
    }
}
