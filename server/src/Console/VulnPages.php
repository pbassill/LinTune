<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Console;

use LinTune\Core\HttpError;
use LinTune\Core\Response;
use LinTune\Core\Router;
use LinTune\Domain\Lifecycle;
use LinTune\Domain\Vulnerabilities;

/**
 * The console's pages for vulnerability management: the estate's exposure in
 * order of attention, any advisory and the systems it affects, the time
 * allowed for each severity, end of support, and each system's flaws,
 * firmware, listening services and software outside the package manager.
 */
trait VulnPages
{
    public const VULN_MESSAGES = [
        'vuln_policy_saved' => 'The time allowed has been saved. Fixes outstanding beyond it raise an alert.',
    ];

    private function vulnRoutes(Router $r): void
    {
        $r->add('GET', '/vulnerabilities', fn() => $this->vulnOverview());
        $r->add('POST', '/vulnerabilities/policy', fn() => $this->vulnPolicy());
        $r->add('GET', '/vulnerabilities/{id}', fn($q, $p) => $this->vulnAdvisory($p['id']));
        $r->add('GET', '/systems/{id}/vulnerabilities', fn($q, $p) => $this->systemVulnerabilities($p['id']));
    }

    private function vulns(): Vulnerabilities
    {
        return new Vulnerabilities($this->db, $this->auth->admin['tenant_id']);
    }

    private function vulnOverview(?string $error = null, int $status = 200): Response
    {
        $this->gate();
        $q = strtoupper(trim($this->req->q('q')));
        if (preg_match('/^CVE-\d{4}-\d{4,}$/', $q)) {
            return Response::redirect('/vulnerabilities/' . $q); // any advisory: which systems it affects
        }
        $f = ['priority' => $this->req->q('priority'), 'fix' => $this->req->q('fix'), 'kev' => $this->req->q('kev') === '1',
              'exposed' => $this->req->q('exposed') === '1', 'overdue' => $this->req->q('overdue') === '1', 'q' => mb_substr(trim($this->req->q('q')), 0, 100)];
        $v = $this->vulns();
        $resp = $this->page('vulnerabilities', 'Vulnerabilities', [
            'summary' => $v->summary(), 'rows' => $v->estate($f), 'f' => $f, 'policy' => $v->policy(), 'feeds' => $v->feeds(),
            'ttf' => $v->timeToFix(), 'support' => (new Lifecycle($this->db))->estate($this->auth->admin['tenant_id']), 'error' => $error,
        ], 'vulnerabilities');
        $resp->status = $status;
        return $resp;
    }

    private function vulnPolicy(): Response
    {
        $this->gate('apps.manage', true);
        try {
            $this->vulns()->setPolicy($this->auth->admin, $this->req->post, $this->ip());
        } catch (HttpError $e) {
            return $this->vulnOverview($e->getMessage(), $e->status);
        }
        return Response::redirect('/vulnerabilities?m=vuln_policy_saved');
    }

    private function vulnAdvisory(string $id): Response
    {
        $this->gate();
        $id = strtoupper($id);
        if (!preg_match('/^CVE-\d{4}-\d{4,}$/', $id)) {
            throw new HttpError(404, 'That is not a CVE identifier.');
        }
        $d = $this->vulns()->advisory($id);
        return $this->page('vulnerability', $id, ['id' => $id] + $d, 'vulnerabilities');
    }

    private function systemVulnerabilities(string $id): Response
    {
        $e = $this->gate();
        $s = $e->system($id);
        $facts = $e->facts($s['id']);
        $st = $this->db->prepare('SELECT name, version, component FROM system_packages WHERE system_id = ?');
        $st->execute([$s['id']]);
        $v = $this->vulns();
        return $this->page('system_vulnerabilities', ($s['hostname'] ?: 'System') . ' · vulnerabilities', [
            's' => $s, 'rows' => $v->forSystem($s['id']), 'policy' => $v->policy(), 'ttf' => $v->timeToFix($s['id']),
            'support' => $s['os_version'] ? (new Lifecycle($this->db))->forSystem($s, $st->fetchAll()) : ['items' => [], 'community' => 0],
            'priv' => is_array($facts['privileged'] ?? null) ? $facts['privileged'] : [],
        ], 'systems');
    }
}
