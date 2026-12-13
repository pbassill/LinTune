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
 * has moved on, or whose current manifest is close to expiry. Manifests carry
 * the system's identity resources (see Identity) and its software (see
 * Applications); configuration arrives in later phases.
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
        $st = $this->db->prepare("SELECT s.id, s.tenant_id, s.class, s.desired_generation, s.mode, s.breakglass_rotation, s.disk_rotation, s.agent_version, s.restart_urgent, t.slug AS tenant_slug,
                                         (SELECT MAX(m.generation) FROM manifests m WHERE m.system_id = s.id) AS latest,
                                         (SELECT m.not_after FROM manifests m WHERE m.system_id = s.id ORDER BY m.generation DESC LIMIT 1) AS latest_not_after
                                  FROM systems s JOIN tenants t ON t.id = s.tenant_id
                                  WHERE s.status = 'active' LIMIT " . max(1, min($limit, 5000)));
        $st->execute();
        $signed = 0;
        $tenants = [];
        $apps = [];
        $patch = [];
        $config = [];
        $disks = [];
        $compiled = [];
        $cas = null;
        $escrow = [];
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
            $resources = [];
            if ($s['mode'] !== 'observe') {
                if ($cas === null) {
                    $trust = $this->signer->trust();
                    $cas = (array) ($trust['ssh_user_cas'] ?? []);
                    $escrow = (array) ($trust['escrow_keys'] ?? []);
                }
                $tenants[$s['tenant_id']] ??= Identity::load($this->db, $s['tenant_id'], isset($cas[$s['tenant_slug']]) ? (string) $cas[$s['tenant_slug']] : null,
                    isset($escrow[$s['tenant_slug']]) ? (string) $escrow[$s['tenant_slug']] : null);
                $groups = Identity::systemGroupsOf($this->db, $s['tenant_id'], $s['id'], $s['class']);
                [$resources] = Identity::build($tenants[$s['tenant_id']], $groups, $s);
                // Software, for agents that understand it; an older agent
                // would refuse the whole manifest, identity included.
                if (Applications::agentSupports($s['agent_version'])) {
                    $apps[$s['tenant_id']] ??= Applications::load($this->db, $s['tenant_id']);
                    $ctx = null;
                    if (Applications::hasStaged($apps[$s['tenant_id']])) {
                        $patch[$s['tenant_id']] ??= Patching::load($this->db, $s['tenant_id']);
                        $ctx = Applications::stagedContext($this->db, $apps[$s['tenant_id']], $patch[$s['tenant_id']], $s['id'], $groups);
                    }
                    array_push($resources, ...Applications::build($apps[$s['tenant_id']], $s['id'], $groups, $ctx));
                }
                if (Patching::agentSupports($s['agent_version'])) {
                    $patch[$s['tenant_id']] ??= Patching::load($this->db, $s['tenant_id']);
                    array_push($resources, ...Patching::build($patch[$s['tenant_id']], $s, $groups));
                }
                if (Configuration::agentSupports($s['agent_version'])) {
                    $config[$s['tenant_id']] ??= Configuration::load($this->db, $s['tenant_id']);
                    array_push($resources, ...Configuration::build($config[$s['tenant_id']], $s['id'], $groups, $s['class']));
                }
                if (Disks::agentSupports($s['agent_version'])) {
                    $disks[$s['tenant_id']] ??= Disks::load($this->db, $s['tenant_id']);
                    array_push($resources, ...Disks::build($disks[$s['tenant_id']], $s, $groups,
                        isset($escrow[$s['tenant_slug']]) ? (string) $escrow[$s['tenant_slug']] : null));
                }
            }
            $compiled[$s['tenant_id']] = true;
            $this->signOne($s['id'], $s['tenant_slug'], $gen, $s['mode'], $resources);
            $signed++;
        }
        // What people may install for themselves follows what was compiled.
        foreach (array_keys($compiled) as $tenantId) {
            Applications::refreshSelfService($this->db, $tenantId);
        }
        return $signed;
    }

    public function signOne(string $systemId, string $tenant, int $generation, string $mode = 'enforce', array $resources = []): void
    {
        $now = Util::now();
        $manifest = [
            'type' => 'lintune.manifest.v1',
            'tenant' => $tenant,
            'system_id' => $systemId,
            'generation' => $generation,
            'issued_at' => $now->format('Y-m-d\TH:i:s\Z'),
            'not_after' => $now->modify('+' . self::LIFETIME_DAYS . ' days')->format('Y-m-d\TH:i:s\Z'),
            'resources' => $resources,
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

    /** Housekeeping: expired console and portal sessions. */
    public function tidy(): void
    {
        $this->db->prepare('DELETE FROM admin_sessions WHERE expires_at < ?')->execute([Util::sql()]);
        $this->db->prepare('DELETE FROM portal_sessions WHERE expires_at < ?')->execute([Util::sql()]);
        $this->db->prepare('DELETE FROM webauthn_challenges WHERE expires_at < ?')->execute([Util::sql()]);
    }
}
