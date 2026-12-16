<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Console;

use LinTune\Core\HttpError;
use LinTune\Core\Response;
use LinTune\Core\Router;
use LinTune\Domain\Recordings;

/**
 * The console's pages for session recording: the groups whose systems are
 * recorded, the recordings taken in, and each recording played back.
 * Viewing and downloading a recording are recorded in the audit log.
 */
trait RecordingPages
{
    public const RECORDING_MESSAGES = [
        'recording-on' => 'Recording is on for the group. Its systems begin sending sessions at their next check-in.',
        'recording-off' => 'Recording is off for the group. Its systems stop sending sessions at their next check-in; recordings already taken in are kept.',
    ];

    private function recordingRoutes(Router $r): void
    {
        $r->add('GET', '/recordings', fn() => $this->recordingList());
        $r->add('POST', '/recordings/groups', fn() => $this->recordingGroup());
        $r->add('POST', '/recordings/groups/{id}/stop', fn($q, $p) => $this->recordingStop($p['id']));
        $r->add('GET', '/recordings/{id}', fn($q, $p) => $this->recordingView($p['id']));
        $r->add('GET', '/recordings/{id}/download', fn($q, $p) => $this->recordingDownload($p['id']));
        $r->add('GET', '/systems/{id}/recordings', fn($q, $p) => $this->systemRecordings($p['id']));
    }

    private function recordings(): Recordings
    {
        return new Recordings($this->db, $this->auth->admin['tenant_id']);
    }

    private function recordingList(?string $error = null, int $status = 200): Response
    {
        $this->gate();
        $rec = $this->recordings();
        $canView = $this->auth->can('recordings.view');
        $page = max(1, (int) $this->req->q('page'));
        $resp = $this->page('recordings', 'Session recording', ['groups' => $rec->groups(), 'allGroups' => $rec->allGroups(),
            'recordings' => $canView ? $rec->list(null, 100, ($page - 1) * 100) : [], 'total' => $canView ? $rec->count() : 0, 'pageNo' => $page,
            'canView' => $canView, 'canManage' => $this->auth->can('recordings.manage'), 'recorder' => Recordings::recorder(),
            'retention' => Recordings::retentionDays(), 'error' => $error], 'recordings');
        $resp->status = $status;
        return $resp;
    }

    private function recordingGroup(): Response
    {
        $this->gate('recordings.manage', true);
        try {
            $this->stepUp();
            $this->recordings()->record($this->auth->admin, (string) ($this->req->post['group'] ?? ''), ($this->req->post['input'] ?? '') === '1',
                ($this->req->post['strict'] ?? '1') === '1', $this->ip());
        } catch (HttpError $e) {
            return $this->recordingList($e->getMessage(), $e->status);
        }
        return Response::redirect('/recordings?m=recording-on');
    }

    private function recordingStop(string $groupId): Response
    {
        $this->gate('recordings.manage', true);
        try {
            $this->stepUp();
        } catch (HttpError $e) {
            return $this->recordingList($e->getMessage(), $e->status);
        }
        $this->recordings()->stop($this->auth->admin, $groupId, $this->ip());
        return Response::redirect('/recordings?m=recording-off');
    }

    private function recordingView(string $id): Response
    {
        $this->gate('recordings.view');
        $r = $this->recordings()->open($this->auth->admin, $id, $this->ip());
        $play = Recordings::playback((string) $r['data']);
        unset($r['data']);
        $resp = $this->page('recording', 'Recording on ' . $r['system_hostname'], ['r' => $r, 'play' => $play, 'transcript' => Recordings::transcript($play)], 'recordings');
        $resp->headers['Cache-Control'] = 'no-store';
        return $resp;
    }

    private function recordingDownload(string $id): Response
    {
        $this->gate('recordings.view');
        $r = $this->recordings()->open($this->auth->admin, $id, $this->ip(), 'downloaded');
        $name = 'recording-' . preg_replace('/[^A-Za-z0-9.-]/', '', $r['system_hostname']) . '-' . gmdate('Ymd\THis\Z', strtotime($r['started_at'] . ' UTC')) . '.tar.gz';
        $resp = new Response((string) $r['data']);
        $resp->headers['Content-Type'] = 'application/gzip';
        $resp->headers['Content-Disposition'] = 'attachment; filename="' . $name . '"';
        $resp->headers['Cache-Control'] = 'no-store';
        return $resp;
    }

    private function systemRecordings(string $id): Response
    {
        $e = $this->gate('recordings.view');
        $s = $e->system($id);
        return $this->page('system_recordings', ($s['hostname'] ?: 'System') . ' · recordings', ['s' => $s, 'recordings' => $this->recordings()->list($id, 200)], 'systems');
    }
}
