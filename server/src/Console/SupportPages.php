<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Console;

use LinTune\Core\HttpError;
use LinTune\Core\Response;
use LinTune\Core\Router;
use LinTune\Domain\Support;

/**
 * The console's pages for remote support: opening a session on a system,
 * which shows the sysadmin's code once, and the record of every session.
 */
trait SupportPages
{
    public const SUPPORT_MESSAGES = [
        'support_ended' => 'The session has been ended. The system closes its side within half a minute.',
    ];

    private function supportRoutes(Router $r): void
    {
        $r->add('GET', '/systems/{id}/support', fn($q, $p) => $this->systemSupport($p['id']));
        $r->add('POST', '/systems/{id}/support', fn($q, $p) => $this->supportOpen($p['id']));
        $r->add('POST', '/support-sessions/{id}/end', fn($q, $p) => $this->supportEnd($p['id']));
        $r->add('GET', '/support', fn() => $this->supportList());
    }

    private function support(): Support
    {
        return new Support($this->db, $this->auth->admin['tenant_id']);
    }

    private function systemSupport(string $id, ?string $error = null, int $status = 200, ?array $opened = null): Response
    {
        $e = $this->gate();
        $s = $e->system($id);
        $sup = $this->support();
        $sessions = $sup->sessions($id);
        // What the sysadmin connects to a person's desktop with, shown only
        // to the one who opened the session, once the person allows it.
        $creds = [];
        foreach ($sessions as $x) {
            if ($x['kind'] === 'desktop' && $x['opened_by'] === $this->auth->admin['id'] && in_array($x['state'], ['granted', 'connected'], true)) {
                $c = $sup->credentials($this->auth->admin, $x['id']);
                if ($c !== null) {
                    $creds[$x['id']] = $c;
                }
            }
        }
        $resp = $this->page('system_support', ($s['hostname'] ?: 'System') . ' · remote support', ['s' => $s, 'sessions' => $sessions, 'creds' => $creds,
            'people' => ($s['class'] ?? '') === 'workstation' ? $sup->peopleHere($s) : [],
            'relay' => Support::relay(), 'opened' => $opened, 'error' => $error], 'systems');
        $resp->status = $status;
        $resp->headers['Cache-Control'] = 'no-store';
        return $resp;
    }

    private function supportOpen(string $id): Response
    {
        $this->gate('support.open', true);
        try {
            $this->stepUp();
            [$sid, $code] = $this->support()->open($this->auth->admin, $id, $this->req->post, $this->ip());
        } catch (HttpError $e) {
            if ($e->status === 404) {
                throw $e;
            }
            return $this->systemSupport($id, $e->getMessage(), $e->status);
        }
        // The code is shown now, once, and never again.
        return $this->systemSupport($id, null, 200, ['id' => $sid, 'code' => $code, 'kind' => (string) ($this->req->post['kind'] ?? 'ssh')]);
    }

    private function supportEnd(string $id): Response
    {
        $this->gate('support.open', true);
        $system = $this->support()->end($this->auth->admin, $id, $this->ip());
        return Response::redirect('/systems/' . $system . '/support?m=support_ended');
    }

    private function supportList(): Response
    {
        $this->gate();
        return $this->page('support', 'Remote support', ['sessions' => $this->support()->sessions(null, 200), 'relay' => Support::relay()], 'support');
    }
}
