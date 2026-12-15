<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Console;

use LinTune\Core\HttpError;
use LinTune\Core\Response;
use LinTune\Core\Router;
use LinTune\Domain\Companion;
use LinTune\Domain\HelpDesk;

/**
 * The console's pages for requests for help sent from the desktop
 * companion: those waiting, and one request with its answer.
 */
trait HelpPages
{
    public const HELP_MESSAGES = [
        'help.answered' => 'The answer is saved. The person sees it at their computer\'s next check-in, usually within five minutes.',
        'help.answered_closed' => 'The answer is saved and the request closed. The person sees it at their computer\'s next check-in.',
        'help.closed' => 'The request is closed.',
        'help.reopened' => 'The request is open again.',
    ];

    private function helpRoutes(Router $r): void
    {
        $r->add('GET', '/help-requests', fn() => $this->helpList());
        $r->add('GET', '/help-requests/{id}', fn($q, $p) => $this->helpView($p['id']));
        $r->add('POST', '/help-requests/{id}', fn($q, $p) => $this->helpAct($p['id']));
    }

    private function helpDesk(): HelpDesk
    {
        return new HelpDesk($this->db, $this->auth->admin['tenant_id']);
    }

    private function helpList(): Response
    {
        $this->gate();
        $status = $this->req->q('status') ?: 'open';
        $status = isset(HelpDesk::STATUSES[$status]) || $status === 'all' ? $status : 'open';
        return $this->page('help_requests', 'Help requests', ['requests' => $this->helpDesk()->list($status), 'status' => $status,
            'topics' => Companion::HELP_TOPICS], 'help');
    }

    private function helpView(string $id, ?string $error = null, string $draft = '', int $code = 200): Response
    {
        $this->gate();
        $h = $this->helpDesk()->get($id);
        $resp = $this->page('help_request', 'Help request from ' . $h['display_name'], ['h' => $h, 'topics' => Companion::HELP_TOPICS,
            'error' => $error, 'draft' => $draft, 'mayAnswer' => $this->auth->can('help.answer')], 'help');
        $resp->status = $code;
        return $resp;
    }

    private function helpAct(string $id): Response
    {
        $this->gate('help.answer', true);
        $reply = (string) ($_POST['reply'] ?? '');
        try {
            $what = $this->helpDesk()->act($this->auth->admin, $id, (string) ($_POST['action'] ?? ''), $reply, $this->ip());
        } catch (HttpError $e) {
            if ($e->status === 404) {
                throw $e;
            }
            return $this->helpView($id, $e->getMessage(), $reply, $e->status);
        }
        return Response::redirect('/help-requests/' . $id . '?m=' . $what);
    }
}
