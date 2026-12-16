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
        $st = $this->db->prepare("SELECT s.id, s.tenant_id, s.class, s.desired_generation, s.mode, s.breakglass_rotation, s.disk_rotation, s.agent_version, s.restart_urgent, s.hostname, s.os_version, s.secrets_key, t.slug AS tenant_slug,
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
        $appcfg = [];
        $printers = [];
        $recording = [];
        $sessions = [];
        $recorder = Recordings::recorder();
        $refused = [];
        $seen = [];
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
            $seen[$s['tenant_id']] = true;
            try {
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
                    array_push($resources, ...Configuration::build($config[$s['tenant_id']], $s['id'], $groups, $s['class'], $s['agent_version']));
                }
                if (Disks::agentSupports($s['agent_version'])) {
                    $disks[$s['tenant_id']] ??= Disks::load($this->db, $s['tenant_id']);
                    array_push($resources, ...Disks::build($disks[$s['tenant_id']], $s, $groups,
                        isset($escrow[$s['tenant_slug']]) ? (string) $escrow[$s['tenant_slug']] : null));
                }
                // Print queues, for agents that keep them.
                if (Printers::agentSupports($s['agent_version'])) {
                    $printers[$s['tenant_id']] ??= Printers::load($this->db, $s['tenant_id']);
                    array_push($resources, ...Printers::build($printers[$s['tenant_id']], $s['id'], $groups));
                }
                // People's session settings, on workstations whose agents apply them.
                if (Sessions::agentSupports($s['agent_version']) && $s['class'] === 'workstation') {
                    $sessions[$s['tenant_id']] ??= Sessions::load($this->db, $s['tenant_id']);
                    array_push($resources, ...Sessions::build($sessions[$s['tenant_id']], $s, $groups, $resources));
                }
                // Recording of sessions, for agents that send them.
                if (Recordings::agentSupports($s['agent_version'])) {
                    $recording[$s['tenant_id']] ??= Recordings::load($this->db, $s['tenant_id']);
                    array_push($resources, ...Recordings::build($recording[$s['tenant_id']], $groups, $recorder));
                }
                // Applications are configured by agents that understand it.
                if (AppConfig::agentSupports($s['agent_version'])) {
                    $appcfg[$s['tenant_id']] ??= AppConfig::load($this->db, $s['tenant_id']);
                    if ($appcfg[$s['tenant_id']]['assignments'] !== []) {
                        $fst = $this->db->prepare('SELECT facts FROM system_facts WHERE system_id = ?');
                        $fst->execute([$s['id']]);
                        $facts = AppConfig::facts($s, $s['tenant_slug'], json_decode((string) $fst->fetchColumn(), true) ?: []);
                        array_push($resources, ...AppConfig::build($appcfg[$s['tenant_id']], $s, $groups, $facts,
                            AppConfig::sealer($this->db, $this->signer, $s['tenant_slug'], $s)));
                    }
                }
            }
            $compiled[$s['tenant_id']] = true;
            $this->signOne($s['id'], $s['tenant_slug'], $gen, $s['mode'], $resources);
            $signed++;
            } catch (\RuntimeException $e) {
                // One system's manifest refused must not hold up the rest;
                // a signing service that cannot be reached holds up all.
                if ($this->db->inTransaction()) {
                    $this->db->rollBack();
                }
                if (!str_starts_with($e->getMessage(), 'the signing service refused')) {
                    throw $e;
                }
                $refused[$s['tenant_id']][] = $s['id'];
                error_log('lintune: the manifest for ' . $s['id'] . ' was not signed: ' . $e->getMessage());
                (new Events($this->db))->raise($s['tenant_id'], 'manifest.refused', 'critical', 'system', $s['id'],
                    'Generation ' . $gen . ' could not be signed: ' . mb_substr($e->getMessage(), 0, 300));
            }
        }
        foreach (array_keys($seen) as $tenantId) {
            (new Events($this->db))->clearExcept($tenantId, 'manifest.refused', $refused[$tenantId] ?? []);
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
