<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Agent;

use LinTune\Core\Audit;
use LinTune\Core\HttpError;
use LinTune\Core\RateLimit;
use LinTune\Core\Request;
use LinTune\Core\Response;
use LinTune\Core\Router;
use LinTune\Core\Signer;
use LinTune\Core\Util;
use LinTune\Core\Valkey;
use LinTune\Domain\Breakglass;
use LinTune\Domain\Assets;
use PDO;

/**
 * The agent API. Agents call in; the server never calls out. Two calls are
 * open to any caller (the trust bundle, which is signed data, and enrolment,
 * which needs a token secret). Every other call needs the system's client
 * certificate, verified by Apache against the LinTune agent CA and then
 * matched here against the certificates issued to a system that is not
 * retired.
 */
final class AgentApi
{
    private const MAX_PACKAGES = 30000;

    public function __construct(private PDO $db, private Signer $signer)
    {
    }

    public function routes(): Router
    {
        $r = new Router();
        $r->add('GET', '/agent/v1/trust', fn(Request $q) => $this->trust($q));
        $r->add('POST', '/agent/v1/enrol', fn(Request $q) => $this->enrol($q));
        $r->add('GET', '/agent/v1/heartbeat', fn(Request $q) => $this->heartbeat($q));
        $r->add('GET', '/agent/v1/manifest', fn(Request $q) => $this->manifest($q));
        $r->add('POST', '/agent/v1/inventory', fn(Request $q) => $this->inventory($q));
        $r->add('POST', '/agent/v1/report', fn(Request $q) => $this->report($q));
        $r->add('POST', '/agent/v1/certificate/renew', fn(Request $q) => $this->renew($q));
        $r->add('POST', '/agent/v1/escrow', fn(Request $q) => $this->escrow($q));
        $r->add('POST', '/agent/v1/disks', fn(Request $q) => $this->disks($q));
        $r->add('POST', '/agent/v1/patching', fn(Request $q) => $this->patching($q));
        $r->add('POST', '/agent/v1/settings', fn(Request $q) => $this->settings($q));
        $r->add('POST', '/agent/v1/app-config', fn(Request $q) => $this->appConfig($q));
        $r->add('POST', '/agent/v1/companion', fn(Request $q) => $this->companion($q));
        $r->add('POST', '/agent/v1/support/{id}', fn(Request $q, array $p) => $this->support($q, $p['id']));
        return $r;
    }

    // --- authentication ---

    /** Returns the system row (with tenant slug) for the presented client certificate. */
    private function system(Request $req): array
    {
        if (($req->server['SSL_CLIENT_VERIFY'] ?? '') !== 'SUCCESS' || empty($req->server['SSL_CLIENT_CERT'])) {
            throw new HttpError(401, 'a client certificate is required');
        }
        $der = self::pemToDer((string) $req->server['SSL_CLIENT_CERT']);
        if ($der === null) {
            throw new HttpError(401, 'the client certificate could not be read');
        }
        $st = $this->db->prepare("SELECT s.*, t.slug AS tenant_slug FROM system_certificates c
                                  JOIN systems s ON s.id = c.system_id JOIN tenants t ON t.id = s.tenant_id
                                  WHERE c.sha256 = ? AND c.revoked_at IS NULL AND c.not_after > ? AND s.status <> 'retired'");
        $st->execute([hash('sha256', $der), Util::sql()]);
        $s = $st->fetch();
        if (!$s) {
            throw new HttpError(403, 'this certificate is not recognised, has been revoked or belongs to a retired system');
        }
        if (RateLimit::exceeded('agent:' . $s['id'], 120, 60)) {
            throw new HttpError(429, 'too many requests');
        }
        return $s;
    }

    private static function pemToDer(string $pem): ?string
    {
        if (!preg_match('/-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----/s', $pem, $m)) {
            return null;
        }
        $der = base64_decode(preg_replace('/\s+/', '', $m[1]), true);
        return $der === false ? null : $der;
    }

    // --- open endpoints ---

    private function trust(Request $req): Response
    {
        if (RateLimit::exceeded('trust:' . $req->ip(), 60, 60)) {
            throw new HttpError(429, 'too many requests');
        }
        $cached = Valkey::instance()->get('trust');
        if ($cached !== null) {
            return new Response($cached, 200, ['Content-Type' => 'application/json']);
        }
        $t = $this->signer->trust();
        $body = Util::json(['roots' => $t['roots'], 'trust_statement' => $t['trust_statement'], 'ca_pem' => $t['ca_pem']]);
        Valkey::instance()->setex('trust', 300, $body);
        return new Response($body, 200, ['Content-Type' => 'application/json']);
    }

    private function enrol(Request $req): Response
    {
        if (RateLimit::exceeded('enrol:' . $req->ip(), 20, 300)) {
            throw new HttpError(429, 'too many enrolment attempts from this address');
        }
        $in = $req->json();
        $secret = is_string($in['token'] ?? null) ? $in['token'] : '';
        $systemId = is_string($in['system_id'] ?? null) ? $in['system_id'] : '';
        $csr = is_string($in['csr_pem'] ?? null) ? $in['csr_pem'] : '';
        $facts = is_array($in['facts'] ?? null) ? $in['facts'] : [];
        if ($secret === '' || strlen($secret) > 128 || !Util::isUuid($systemId) || $csr === '' || strlen($csr) > 8192) {
            throw new HttpError(400, 'the enrolment request is incomplete');
        }

        $this->db->beginTransaction();
        try {
            $st = $this->db->prepare('SELECT t.*, n.slug AS tenant_slug FROM enrolment_tokens t JOIN tenants n ON n.id = t.tenant_id WHERE t.secret_hash = ? FOR UPDATE OF t');
            $st->execute([hash('sha256', $secret)]);
            $tok = $st->fetch();
            $now = Util::now();
            if (!$tok || $tok['revoked_at'] !== null || Util::fromSql($tok['expires_at']) <= $now || (int) $tok['uses'] >= (int) $tok['max_uses']) {
                throw new HttpError(403, 'the enrolment token is not valid');
            }
            $exists = $this->db->prepare('SELECT 1 FROM systems WHERE id = ?');
            $exists->execute([$systemId]);
            if ($exists->fetchColumn()) {
                throw new HttpError(409, 'a system with this identifier already exists');
            }

            $cert = $this->signer->issueCertificate($tok['tenant_slug'], $systemId, $csr);

            $str = fn(string $k, int $max) => mb_substr(is_scalar($facts[$k] ?? null) ? (string) $facts[$k] : '', 0, $max);
            $class = ($facts['class'] ?? '') === 'workstation' ? 'workstation' : 'server';
            $status = (int) $tok['pre_approved'] === 1 ? 'active' : 'pending';
            $this->db->prepare('INSERT INTO systems (id, tenant_id, hostname, machine_id, product_serial, status, class, os_pretty, os_version, kernel, agent_version,
                                enrolled_at, enrolled_with, approved_at, desired_generation, mode) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
                ->execute([$systemId, $tok['tenant_id'], $str('hostname', 255), $str('machine_id', 64), $str('product_serial', 128), $status, $class,
                           $str('os_pretty', 200), $str('os_version', 32), $str('kernel', 128), $str('agent_version', 32),
                           Util::sql($now), $tok['id'], $status === 'active' ? Util::sql($now) : null, $status === 'active' ? 1 : 0, $tok['mode']]);
            $this->storeCertificate($systemId, $cert);
            $this->db->prepare('UPDATE enrolment_tokens SET uses = uses + 1 WHERE id = ?')->execute([$tok['id']]);
            if ($tok['group_id'] !== null) {
                $this->db->prepare('INSERT INTO group_members (group_id, system_id, added_at) VALUES (?,?,?)')->execute([$tok['group_id'], $systemId, Util::sql($now)]);
            }
            $asset = Assets::linkAtEnrolment($this->db, $tok['tenant_id'], $systemId, $str('product_serial', 128));
            Audit::record($this->db, $tok['tenant_id'], 'token', $tok['id'], $tok['name'], 'system.enrolled', 'system', $systemId,
                ['hostname' => $str('hostname', 255), 'status' => $status, 'class' => $class] + ($asset ? ['asset' => $asset['serial']] : []), $req->ip());
            $this->db->commit();
        } catch (\Throwable $t) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            if ($t instanceof \RuntimeException && !$t instanceof HttpError && str_contains($t->getMessage(), 'signing service refused')) {
                throw new HttpError(400, 'the certificate request was refused');
            }
            throw $t;
        }

        return Response::json([
            'system_id' => $systemId, 'tenant' => $tok['tenant_slug'], 'status' => $status,
            'certificate_pem' => $cert['certificate_pem'], 'ca_pem' => $cert['ca_pem'],
        ]);
    }

    private function storeCertificate(string $systemId, array $cert): void
    {
        $notAfter = new \DateTimeImmutable((string) $cert['not_after']);
        $this->db->prepare('INSERT INTO system_certificates (sha256, system_id, serial, not_after, issued_at) VALUES (?,?,?,?,?)')
            ->execute([strtolower((string) $cert['sha256']), $systemId, (string) $cert['serial'],
                       Util::sql($notAfter->setTimezone(new \DateTimeZone('UTC'))), Util::sql()]);
    }

    // --- authenticated endpoints ---

    private function heartbeat(Request $req): Response
    {
        $s = $this->system($req);
        $version = preg_match('#^lintune-agent/([0-9A-Za-z.+~-]{1,32})$#', $req->userAgent(), $m) ? $m[1] : $s['agent_version'];
        $this->db->prepare('UPDATE systems SET last_seen_at = ?, agent_version = ? WHERE id = ?')->execute([Util::sql(), $version, $s['id']]);
        return Response::json([
            'status' => $s['status'],
            'generation' => $s['status'] === 'active' ? $this->availableGeneration($s['id']) : 0,
            'inventory_due' => (int) $s['inventory_requested'] === 1,
            'support' => $s['status'] === 'active' ? \LinTune\Domain\Support::waiting($this->db, $s['id']) : [],
            'server_time' => Util::now()->format('Y-m-d\TH:i:s\Z'),
        ]);
    }

    /** The newest generation with a signed manifest that has not expired. */
    private function availableGeneration(string $systemId): int
    {
        $cached = Valkey::instance()->get('gen:' . $systemId);
        if ($cached !== null && ctype_digit($cached)) {
            return (int) $cached;
        }
        $st = $this->db->prepare('SELECT COALESCE(MAX(generation), 0) FROM manifests WHERE system_id = ? AND not_after > ?');
        $st->execute([$systemId, Util::sql()]);
        $g = (int) $st->fetchColumn();
        Valkey::instance()->setex('gen:' . $systemId, 60, (string) $g);
        return $g;
    }

    private function manifest(Request $req): Response
    {
        $s = $this->system($req);
        if ($s['status'] !== 'active') {
            throw new HttpError(409, 'this system has not been approved');
        }
        $st = $this->db->prepare('SELECT signed FROM manifests WHERE system_id = ? AND not_after > ? ORDER BY generation DESC LIMIT 1');
        $st->execute([$s['id'], Util::sql()]);
        $signed = $st->fetchColumn();
        if ($signed === false) {
            throw new HttpError(404, 'no manifest is available yet');
        }
        return new Response((string) $signed, 200, ['Content-Type' => 'application/json']);
    }

    private function inventory(Request $req): Response
    {
        $s = $this->system($req);
        if ($s['status'] !== 'active') {
            throw new HttpError(409, 'this system has not been approved');
        }
        $in = $req->json();
        $facts = is_array($in['facts'] ?? null) ? $in['facts'] : [];
        $packages = is_array($in['packages'] ?? null) ? $in['packages'] : [];
        if (count($packages) > self::MAX_PACKAGES) {
            throw new HttpError(413, 'too many packages');
        }
        $str = fn(string $k, int $max) => mb_substr(is_scalar($facts[$k] ?? null) ? (string) $facts[$k] : '', 0, $max);
        $now = Util::sql();

        $this->db->beginTransaction();
        $this->db->prepare('INSERT INTO system_facts (system_id, facts, updated_at) VALUES (?,?,?) ON DUPLICATE KEY UPDATE facts = VALUES(facts), updated_at = VALUES(updated_at)')
            ->execute([$s['id'], Util::json((object) $facts), $now]);
        $this->db->prepare('DELETE FROM system_packages WHERE system_id = ?')->execute([$s['id']]);
        $ins = null;
        $batch = [];
        $flush = function () use (&$batch, $s) {
            if ($batch === []) {
                return;
            }
            $sql = 'INSERT IGNORE INTO system_packages (system_id, name, arch, version, component, source, source_version) VALUES '
                 . implode(',', array_fill(0, count($batch), '(?,?,?,?,?,?,?)'));
            $args = [];
            foreach ($batch as $p) {
                array_push($args, $s['id'], ...$p);
            }
            $this->db->prepare($sql)->execute($args);
            $batch = [];
        };
        foreach ($packages as $p) {
            if (!is_array($p) || !is_string($p['name'] ?? null) || !is_string($p['version'] ?? null)) {
                continue;
            }
            $comp = $p['component'] ?? null;
            $batch[] = [mb_substr($p['name'], 0, 255), mb_substr(is_string($p['arch'] ?? null) ? $p['arch'] : '', 0, 32), mb_substr($p['version'], 0, 255),
                        in_array($comp, ['main', 'restricted', 'universe', 'multiverse', 'third-party', 'local'], true) ? $comp : null,
                        is_string($p['source'] ?? null) && $p['source'] !== '' ? mb_substr($p['source'], 0, 255) : null,
                        is_string($p['source_version'] ?? null) && $p['source_version'] !== '' ? mb_substr($p['source_version'], 0, 255) : null];
            if (count($batch) >= 500) {
                $flush();
            }
        }
        $flush();
        $this->db->prepare('UPDATE systems SET hostname = ?, machine_id = ?, product_serial = ?, os_pretty = ?, os_version = ?, kernel = ?,
                            last_inventory_at = ?, last_seen_at = ?, inventory_requested = 0 WHERE id = ?')
            ->execute([$str('hostname', 255), $str('machine_id', 64), $str('product_serial', 128), $str('os_pretty', 200),
                       $str('os_version', 32), $str('kernel', 128), $now, $now, $s['id']]);
        $this->db->commit();
        return Response::json(['ok' => true]);
    }

    /** A sealed break-glass password from the system; nobody here can open it. */
    private function settings(Request $q): Response
    {
        $s = $this->system($q);
        if (strlen($q->body) > 2 * 1024 * 1024) {
            throw new HttpError(413, 'report too large');
        }
        \LinTune\Domain\Configuration::report($this->db, $s, $q->json());
        return Response::json(['ok' => true]);
    }

    /** A support session: the agent takes up its grant, and reports what happens. */
    private function support(Request $q, string $id): Response
    {
        $s = $this->system($q);
        if ($s['status'] !== 'active' || !preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/', $id)) {
            throw new HttpError(404, 'no such session');
        }
        return Response::json(\LinTune\Domain\Support::agentEvent($this->db, $s, $id, $q->json()));
    }

    /** The desktop companion's requests, and what each person here is offered. */
    private function companion(Request $q): Response
    {
        $s = $this->system($q);
        // Fifty requests of at most 32 KiB each, as the agent bounds them.
        if (strlen($q->body) > 2 * 1024 * 1024) {
            throw new HttpError(413, 'too many requests at once');
        }
        return Response::json(\LinTune\Domain\Companion::sync($this->db, $s, $q->json(), (string) \LinTune\Core\Config::get('portal_url', '')));
    }

    /** The application configuration report, with the system's key for secrets. */
    private function appConfig(Request $q): Response
    {
        $s = $this->system($q);
        if (strlen($q->body) > 2 * 1024 * 1024) {
            throw new HttpError(413, 'report too large');
        }
        \LinTune\Domain\AppConfig::report($this->db, $s, $q->json());
        return Response::json(['ok' => true]);
    }

    private function patching(Request $q): Response
    {
        $s = $this->system($q);
        if (strlen($q->body) > 512 * 1024) {
            throw new HttpError(413, 'report too large');
        }
        \LinTune\Domain\Patching::report($this->db, $s, $q->json());
        return Response::json(['ok' => true]);
    }

    private function disks(Request $q): Response
    {
        $s = $this->system($q);
        if (strlen($q->body) > 512 * 1024) {
            throw new HttpError(413, 'report too large');
        }
        \LinTune\Domain\Disks::report($this->db, $s, $q->json());
        return Response::json(['ok' => true]);
    }

    private function escrow(Request $q): Response
    {
        $s = $this->system($q);
        if (strlen($q->body) > 16384) {
            throw new HttpError(413, 'deposit too large');
        }
        $in = $q->json();
        if (($in['kind'] ?? '') === 'disk_recovery') {
            \LinTune\Domain\Disks::deposit($this->db, $s, $in);
        } else {
            Breakglass::deposit($this->db, $s, $in);
        }
        return Response::json(['stored' => true]);
    }

    private function report(Request $req): Response
    {
        $s = $this->system($req);
        if (strlen($req->body) > 1024 * 1024) {
            throw new HttpError(413, 'report too large');
        }
        $in = $req->json();
        $gen = $in['generation'] ?? null;
        $status = $in['status'] ?? null;
        if (!is_int($gen) || $gen < 0 || !in_array($status, ['applied', 'observed', 'failed', 'refused'], true)) {
            throw new HttpError(400, 'the report is malformed');
        }
        $this->db->beginTransaction();
        $this->db->prepare('INSERT INTO reports (system_id, generation, status, result, received_at) VALUES (?,?,?,?,?)')
            ->execute([$s['id'], $gen, $status, Util::json($in), Util::sql()]);
        $this->db->prepare('UPDATE systems SET reported_generation = GREATEST(reported_generation, ?) WHERE id = ?')->execute([$gen, $s['id']]);
        $this->db->commit();
        return Response::json(['ok' => true]);
    }

    private function renew(Request $req): Response
    {
        $s = $this->system($req);
        if (RateLimit::exceeded('renew:' . $s['id'], 5, 3600)) {
            throw new HttpError(429, 'too many renewals');
        }
        $in = $req->json();
        $csr = is_string($in['csr_pem'] ?? null) ? $in['csr_pem'] : '';
        if ($csr === '' || strlen($csr) > 8192) {
            throw new HttpError(400, 'a certificate request is required');
        }
        try {
            $cert = $this->signer->issueCertificate($s['tenant_slug'], $s['id'], $csr);
        } catch (\RuntimeException $e) {
            throw new HttpError(400, 'the certificate request was refused');
        }
        $this->db->beginTransaction();
        $this->storeCertificate($s['id'], $cert);
        Audit::record($this->db, $s['tenant_id'], 'system', $s['id'], $s['hostname'], 'system.certificate_renewed', 'system', $s['id'],
            ['serial' => (string) $cert['serial']], $req->ip());
        $this->db->commit();
        return Response::json(['certificate_pem' => $cert['certificate_pem']]);
    }
}
