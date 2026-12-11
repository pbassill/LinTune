<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Signer;
use LinTune\Core\Util;
use LinTune\Core\Valkey;
use PDO;

/**
 * Compiles and signs a manifest for each active system whose desired state
 * has moved on, or whose current manifest is close to expiry. In this release
 * manifests carry no resources: they prove the signing path end to end and
 * keep each agent's anti-replay counter moving. Policy content arrives with
 * the approval workflow (phase 7 of the specification) and the signer refuses
 * resources until then.
 */
final class Compiler
{
    public const LIFETIME_DAYS = 14;
    public const REFRESH_BEFORE_SECONDS = 2 * 86400;
    public const KEEP = 5;

    public function __construct(private PDO $db, private Signer $signer)
    {
    }

    /** Returns the number of manifests signed. */
    public function run(int $limit = 500): int
    {
        $now = Util::now();
        $st = $this->db->prepare("SELECT s.id, s.desired_generation, s.mode, t.slug AS tenant_slug,
                                         (SELECT MAX(m.generation) FROM manifests m WHERE m.system_id = s.id) AS latest,
                                         (SELECT m.not_after FROM manifests m WHERE m.system_id = s.id ORDER BY m.generation DESC LIMIT 1) AS latest_not_after
                                  FROM systems s JOIN tenants t ON t.id = s.tenant_id
                                  WHERE s.status = 'active' LIMIT " . max(1, min($limit, 5000)));
        $st->execute();
        $signed = 0;
        foreach ($st->fetchAll() as $s) {
            $latest = (int) ($s['latest'] ?? 0);
            $desired = (int) $s['desired_generation'];
            $expiring = $s['latest_not_after'] !== null
                && Util::fromSql($s['latest_not_after'])->getTimestamp() - $now->getTimestamp() < self::REFRESH_BEFORE_SECONDS;
            if ($desired > $latest) {
                $gen = $desired;
            } elseif ($latest > 0 && $expiring) {
                $gen = $latest + 1;
            } else {
                continue;
            }
            $this->signOne($s['id'], $s['tenant_slug'], $gen, $s['mode']);
            $signed++;
        }
        return $signed;
    }

    public function signOne(string $systemId, string $tenant, int $generation, string $mode = 'enforce'): void
    {
        $now = Util::now();
        $manifest = [
            'type' => 'lintune.manifest.v1',
            'tenant' => $tenant,
            'system_id' => $systemId,
            'generation' => $generation,
            'issued_at' => $now->format('Y-m-d\TH:i:s\Z'),
            'not_after' => $now->modify('+' . self::LIFETIME_DAYS . ' days')->format('Y-m-d\TH:i:s\Z'),
            'resources' => [],
        ];
        if ($mode === 'observe') {
            // The agent changes nothing while observing; it only reports.
            $manifest['mode'] = 'observe';
        }
        $sm = $this->signer->signManifest($manifest);
        // The signer may shorten the lifetime to that of its key certificate;
        // record what was actually signed.
        $payload = json_decode((string) base64_decode((string) ($sm['manifest']['payload'] ?? ''), true), true);
        if (!is_array($payload) || ($payload['generation'] ?? null) !== $generation || ($payload['system_id'] ?? null) !== $systemId) {
            throw new \RuntimeException('the signing service returned a manifest that does not match the request');
        }
        $notAfter = new \DateTimeImmutable((string) $payload['not_after']);
        $this->db->beginTransaction();
        $this->db->prepare('INSERT INTO manifests (system_id, generation, signed, not_after, created_at) VALUES (?,?,?,?,?)')
            ->execute([$systemId, $generation, Util::json($sm), Util::sql($notAfter->setTimezone(new \DateTimeZone('UTC'))), Util::sql($now)]);
        $this->db->prepare('UPDATE systems SET desired_generation = GREATEST(desired_generation, ?) WHERE id = ?')->execute([$generation, $systemId]);
        $this->db->prepare('DELETE FROM manifests WHERE system_id = ? AND generation <= ?')->execute([$systemId, $generation - self::KEEP]);
        $this->db->commit();
        Valkey::instance()->setex('gen:' . $systemId, 60, (string) $generation);
    }

    /** Housekeeping: expired console sessions. */
    public function tidy(): void
    {
        $this->db->prepare('DELETE FROM admin_sessions WHERE expires_at < ?')->execute([Util::sql()]);
    }
}
