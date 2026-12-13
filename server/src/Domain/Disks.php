<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\HttpError;
use LinTune\Core\SecretBox;
use LinTune\Core\Signer;
use LinTune\Core\Util;
use PDO;

/**
 * Managed disk encryption. A policy says how each LUKS2 volume unlocks at
 * boot, which filesystems must be encrypted, and whether a machine out of
 * contact stops unlocking itself; it is assigned like a patching policy, one
 * to a target. Each agent keeps a recovery key for every volume it manages,
 * sealed on the system to the tenant's escrow key: the server stores it and
 * cannot read it. Reading one takes a reason, a second administrator's
 * approval and a one-time key, exactly as a break-glass password does, and
 * the system replaces the key afterwards.
 */
final class Disks
{
    public const AGENT_MIN = '0.11.0';
    public const RANK = ['system' => 3, 'group' => 2, 'tenant' => 1];
    public const UNLOCK = ['tpm2' => 'Bound to the TPM', 'keep' => 'As each volume is set up now'];
    public const REQUIRE = ['all' => 'Every mounted filesystem and swap', 'root' => 'The root filesystem', 'none' => 'None: report only'];
    private const VOLUME_STATES = ['managed', 'awaiting_handover', 'unmanaged', 'luks1', 'failed'];
    private const TPM_STATES = ['enrolled', 'at_next_start', 'not_at_boot', 'unavailable', 'withdrawn', 'not_wanted'];
    private const EVENT_KINDS = ['handover', 'recovery_enrolled', 'recovery_rotated', 'recovery_broken', 'tpm_enrolled', 'tpm_withdrawn', 'failed'];

    public function __construct(private PDO $db, private string $tenantId)
    {
    }

    public static function agentSupports(?string $v): bool
    {
        return $v !== null && $v !== '' && version_compare($v, self::AGENT_MIN, '>=');
    }

    private function audit(array $actor, string $action, string $type, string $id, array $detail, string $ip): void
    {
        Audit::record($this->db, $this->tenantId, 'admin', $actor['id'], $actor['username'], $action, $type, $id, $detail, $ip);
    }

    // ------------------------------------------------------------ policies

    public function policies(): array
    {
        $st = $this->db->prepare('SELECT p.*, (SELECT COUNT(*) FROM disk_assignments a WHERE a.policy_id = p.id) AS assignments FROM disk_policies p WHERE p.tenant_id = ? ORDER BY p.name');
        $st->execute([$this->tenantId]);
        return $st->fetchAll();
    }

    public function policy(string $id): array
    {
        if (!Util::isUuid($id)) {
            throw new HttpError(404, 'No such policy.');
        }
        $st = $this->db->prepare('SELECT * FROM disk_policies WHERE id = ? AND tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        return $st->fetch() ?: throw new HttpError(404, 'No such policy.');
    }

    /** Checks a policy from the form. */
    private function fields(array $in): array
    {
        $name = trim((string) ($in['name'] ?? ''));
        if (!preg_match('/^[^\x00-\x1f]{1,80}$/u', $name)) {
            throw new HttpError(400, 'Give the policy a name of up to 80 characters.');
        }
        $unlock = (string) ($in['unlock'] ?? '');
        if (!isset(self::UNLOCK[$unlock])) {
            throw new HttpError(400, 'Choose how volumes unlock at boot.');
        }
        $pcrs = '';
        if ($unlock === 'tpm2') {
            $list = array_values(array_filter(preg_split('/[\s,+]+/', trim((string) ($in['pcrs'] ?? '7'))) ?: [], fn($x) => $x !== ''));
            $seen = [];
            foreach ($list as $p) {
                if (!ctype_digit($p) || (int) $p > 23 || isset($seen[(int) $p])) {
                    throw new HttpError(400, 'PCRs are distinct numbers from 0 to 23, such as 7.');
                }
                $seen[(int) $p] = true;
            }
            if ($seen === [] || count($seen) > 8) {
                throw new HttpError(400, 'Bind to one to eight PCRs; 7, the Secure Boot state, is the usual choice.');
            }
            $pcrs = implode('+', array_keys($seen));
        }
        $require = (string) ($in['require_enc'] ?? 'all');
        if (!isset(self::REQUIRE[$require])) {
            throw new HttpError(400, 'Choose which filesystems must be encrypted.');
        }
        $days = filter_var($in['offline_days'] ?? '0', FILTER_VALIDATE_INT, ['options' => ['min_range' => 0, 'max_range' => 365]]);
        if ($days === false) {
            throw new HttpError(400, 'Days out of contact are a whole number from 0, which switches it off, to 365.');
        }
        return ['name' => $name, 'description' => mb_substr(trim((string) ($in['description'] ?? '')), 0, 300), 'unlock' => $unlock, 'pcrs' => $pcrs,
            'require_enc' => $require, 'offline_days' => $days];
    }

    public function create(array $actor, array $in, string $ip): string
    {
        $f = $this->fields($in);
        $id = Util::uuid();
        try {
            $this->db->prepare('INSERT INTO disk_policies (id, tenant_id, name, description, unlock_method, pcrs, require_enc, offline_days, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)')
                ->execute([$id, $this->tenantId, $f['name'], $f['description'], $f['unlock'], $f['pcrs'], $f['require_enc'], $f['offline_days'], $actor['id'], Util::sql(), Util::sql()]);
        } catch (\PDOException $e) {
            throw $e->getCode() === '23000' ? new HttpError(409, 'A policy with that name exists.') : $e;
        }
        $this->audit($actor, 'disk_policy.created', 'disk_policy', $id, $f, $ip);
        return $id;
    }

    public function update(array $actor, string $id, array $in, string $ip): void
    {
        $this->policy($id);
        $f = $this->fields($in);
        try {
            $this->db->prepare('UPDATE disk_policies SET name = ?, description = ?, unlock_method = ?, pcrs = ?, require_enc = ?, offline_days = ?, updated_at = ? WHERE id = ?')
                ->execute([$f['name'], $f['description'], $f['unlock'], $f['pcrs'], $f['require_enc'], $f['offline_days'], Util::sql(), $id]);
        } catch (\PDOException $e) {
            throw $e->getCode() === '23000' ? new HttpError(409, 'A policy with that name exists.') : $e;
        }
        $this->audit($actor, 'disk_policy.changed', 'disk_policy', $id, $f, $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    public function delete(array $actor, string $id, string $ip): void
    {
        $p = $this->policy($id);
        $this->db->prepare('DELETE FROM disk_policies WHERE id = ?')->execute([$id]);
        $this->audit($actor, 'disk_policy.deleted', 'disk_policy', $id, ['name' => $p['name']], $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    public function assignments(string $policyId): array
    {
        $st = $this->db->prepare("SELECT a.*, CASE a.target_type WHEN 'system' THEN (SELECT COALESCE(NULLIF(s.hostname, ''), s.id) FROM systems s WHERE s.id = a.target_id)
                                  WHEN 'group' THEN (SELECT g.name FROM system_groups g WHERE g.id = a.target_id) ELSE 'Every system' END AS target_name
                                  FROM disk_assignments a WHERE a.policy_id = ? AND a.tenant_id = ? ORDER BY FIELD(a.target_type, 'tenant', 'group', 'system')");
        $st->execute([$policyId, $this->tenantId]);
        return $st->fetchAll();
    }

    public function assign(array $actor, string $policyId, array $in, string $ip): void
    {
        $this->policy($policyId);
        $type = (string) ($in['target_type'] ?? '');
        if (!isset(self::RANK[$type])) {
            throw new HttpError(400, 'Choose a target.');
        }
        $target = null;
        $groups = $this->db->prepare('SELECT id FROM system_groups WHERE tenant_id = ?');
        $groups->execute([$this->tenantId]);
        $groupIds = array_flip($groups->fetchAll(PDO::FETCH_COLUMN));
        if ($type === 'system') {
            $target = (new Estate($this->db, $this->tenantId))->system((string) ($in['system_id'] ?? ''))['id'];
        } elseif ($type === 'group') {
            $target = (string) ($in['group_id'] ?? '');
            if (!isset($groupIds[$target])) {
                throw new HttpError(400, 'Choose a system group.');
            }
        }
        $excl = array_values(array_unique(array_filter((array) ($in['exclusions'] ?? []), fn($g) => is_string($g) && isset($groupIds[$g]) && $g !== $target)));
        $dup = $this->db->prepare('SELECT COUNT(*) FROM disk_assignments WHERE tenant_id = ? AND target_type = ? AND target_id <=> ?');
        $dup->execute([$this->tenantId, $type, $target]);
        if ((int) $dup->fetchColumn() > 0) {
            throw new HttpError(409, 'That target already has a disk encryption policy. Remove that assignment first.');
        }
        $this->db->prepare('INSERT INTO disk_assignments (id, tenant_id, policy_id, target_type, target_id, exclusions, created_by, created_at) VALUES (?,?,?,?,?,?,?,?)')
            ->execute([Util::uuid(), $this->tenantId, $policyId, $type, $target, json_encode($excl), $actor['id'], Util::sql()]);
        $this->audit($actor, 'disk_policy.assigned', 'disk_policy', $policyId, ['target' => $type . ($target ? ':' . $target : ''), 'exclusions' => $excl], $ip);
        Identity::touch($this->db, $this->tenantId);
    }

    public function unassign(array $actor, string $id, string $ip): string
    {
        $st = $this->db->prepare('SELECT * FROM disk_assignments WHERE id = ? AND tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        $a = $st->fetch() ?: throw new HttpError(404, 'No such assignment.');
        $this->db->prepare('DELETE FROM disk_assignments WHERE id = ?')->execute([$id]);
        $this->audit($actor, 'disk_policy.unassigned', 'disk_policy', $a['policy_id'], ['target' => $a['target_type'] . ($a['target_id'] ? ':' . $a['target_id'] : '')], $ip);
        Identity::touch($this->db, $this->tenantId);
        return $a['policy_id'];
    }

    // ----------------------------------------------------------- resolving

    public static function load(PDO $db, string $tenantId): array
    {
        $q = function (string $sql) use ($db, $tenantId) {
            $st = $db->prepare($sql);
            $st->execute([$tenantId]);
            return $st->fetchAll();
        };
        $policies = array_column($q('SELECT * FROM disk_policies WHERE tenant_id = ?'), null, 'id');
        $assign = [];
        foreach ($q('SELECT * FROM disk_assignments WHERE tenant_id = ?') as $a) {
            $a['exclusion_ids'] = json_decode((string) $a['exclusions'], true) ?: [];
            $assign[] = $a;
        }
        return ['policies' => $policies, 'assignments' => $assign,
                'priority' => array_map('intval', array_column($q('SELECT id, priority FROM system_groups WHERE tenant_id = ?'), 'priority', 'id'))];
    }

    /** The policy that governs a system, or null. */
    public static function resolve(array $t, string $systemId, array $groupIds): ?array
    {
        $in = array_flip($groupIds);
        $cands = [];
        foreach ($t['assignments'] as $x) {
            if (!isset($t['policies'][$x['policy_id']]) || array_intersect_key(array_flip($x['exclusion_ids']), $in) !== []) {
                continue;
            }
            $hit = match ($x['target_type']) {
                'system' => $x['target_id'] === $systemId,
                'group' => isset($in[$x['target_id']]),
                default => true,
            };
            if ($hit) {
                $cands[] = $x + ['_rank' => self::RANK[$x['target_type']], '_priority' => $x['target_type'] === 'group' ? ($t['priority'][$x['target_id']] ?? 0) : 0];
            }
        }
        if ($cands === []) {
            return null;
        }
        usort($cands, fn($a, $b) => [$b['_rank'], $b['_priority']] <=> [$a['_rank'], $a['_priority']]);
        return $t['policies'][$cands[0]['policy_id']];
    }

    /** The disk_encryption resource for one system's manifest, or none. */
    public static function build(array $t, array $system, array $groupIds, ?string $escrowKey): array
    {
        $p = self::resolve($t, $system['id'], $groupIds);
        if ($p === null || $escrowKey === null || $escrowKey === '') {
            return [];
        }
        $spec = ['policy' => mb_substr($p['name'], 0, 80), 'unlock' => $p['unlock_method'], 'require' => $p['require_enc'], 'escrow_key' => $escrowKey,
            'rotation' => max(1, (int) ($system['disk_rotation'] ?? 1))];
        if ($p['unlock_method'] === 'tpm2') {
            $spec['pcrs'] = array_map('intval', explode('+', $p['pcrs']));
        }
        if ((int) $p['offline_days'] > 0) {
            $spec['offline_days'] = (int) $p['offline_days'];
        }
        return [['kind' => 'disk_encryption', 'id' => 'disks', 'spec' => $spec]];
    }

    // -------------------------------------------------------------- agents

    /** The disks report an agent sends. */
    public static function report(PDO $db, array $system, array $in): void
    {
        $now = Util::sql();
        $s = fn($v, int $max) => mb_substr(is_string($v) ? $v : '', 0, $max);
        $ts = function ($v): ?string {
            if (!is_string($v) || !preg_match('/^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d{1,9})?(Z|[+-]\d\d:\d\d)$/', $v, $m) || str_starts_with($v, '0001-')) {
                return null;
            }
            return Util::sql((new \DateTimeImmutable($m[1] . substr($m[2] ?? '', 0, 7) . $m[3]))->setTimezone(new \DateTimeZone('UTC')));
        };
        $db->beginTransaction();
        $db->prepare('DELETE FROM system_volumes WHERE system_id = ?')->execute([$system['id']]);
        $ins = $db->prepare('INSERT INTO system_volumes (system_id, uuid, device, mounts, root, luks, cipher, state, slots, detail, recovery_slot, recovery_in_escrow, recovery_proved, recovery_rotation, tpm, tpm_detail, updated_at)
                             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)');
        $seen = [];
        foreach (array_slice((array) ($in['volumes'] ?? []), 0, 64) as $v) {
            $uuid = (string) ($v['uuid'] ?? '');
            if (!preg_match('/^[0-9A-Za-z-]{8,64}$/', $uuid) || isset($seen[$uuid]) || !in_array($v['state'] ?? '', self::VOLUME_STATES, true)) {
                continue;
            }
            $seen[$uuid] = true;
            $slots = [];
            foreach (array_slice((array) ($v['slots'] ?? []), 0, 32) as $k) {
                if (is_int($k['id'] ?? null) && in_array($k['type'] ?? '', ['password', 'recovery', 'tpm2', 'fido2', 'pkcs11', 'lintune'], true)) {
                    $slots[] = ['id' => $k['id'], 'type' => $k['type'], 'owner' => ($k['owner'] ?? '') === 'lintune' ? 'lintune' : 'other'];
                }
            }
            $mounts = array_values(array_map(fn($m) => mb_substr((string) $m, 0, 255), array_filter(array_slice((array) ($v['mounts'] ?? []), 0, 16), 'is_string')));
            $ins->execute([$system['id'], $uuid, $s($v['device'] ?? '', 255), json_encode($mounts), !empty($v['root']) ? 1 : 0, (int) ($v['luks'] ?? 0) === 1 ? 1 : 2,
                $s($v['cipher'] ?? '', 64), $v['state'], json_encode($slots), $s($v['detail'] ?? '', 500), max(0, (int) ($v['recovery_slot'] ?? 0)),
                !empty($v['recovery_in_escrow']) ? 1 : 0, $ts($v['recovery_proved'] ?? null), max(0, (int) ($v['recovery_rotation'] ?? 0)),
                in_array($v['tpm'] ?? '', self::TPM_STATES, true) ? $v['tpm'] : 'not_wanted', $s($v['tpm_detail'] ?? '', 300), $now]);
        }
        $db->prepare('DELETE FROM system_unencrypted WHERE system_id = ?')->execute([$system['id']]);
        $un = $db->prepare('INSERT IGNORE INTO system_unencrypted (system_id, mount, device, fstype) VALUES (?,?,?,?)');
        foreach (array_slice((array) ($in['unencrypted'] ?? []), 0, 64) as $u) {
            $mount = $s($u['mount'] ?? '', 255);
            if ($mount !== '') {
                $un->execute([$system['id'], $mount, $s($u['device'] ?? '', 255), $s($u['fstype'] ?? '', 32)]);
            }
        }
        $ev = $db->prepare('INSERT IGNORE INTO disk_events (system_id, seq, at, kind, uuid, detail, received_at) VALUES (?,?,?,?,?,?,?)');
        foreach (array_slice((array) ($in['events'] ?? []), -100) as $e) {
            $at = $ts($e['at'] ?? null);
            if (!is_int($e['seq'] ?? null) || $at === null || !in_array($e['kind'] ?? '', self::EVENT_KINDS, true)) {
                continue;
            }
            $ev->execute([$system['id'], $e['seq'], min($at, gmdate('Y-m-d H:i:s', time() + 300)), $e['kind'], $s($e['uuid'] ?? '', 64), $s($e['detail'] ?? '', 500), $now]);
        }
        $db->prepare('UPDATE systems SET disks_reported_at = ?, disk_tpm = ?, disk_initrd = ? WHERE id = ?')
            ->execute([$now, !empty($in['tpm']) ? 1 : 0, ($in['initrd'] ?? '') === 'dracut' ? 'dracut' : 'initramfs-tools', $system['id']]);
        $db->commit();
    }

    /** Stores a sealed recovery key from an agent. Called by the agent API. */
    public static function deposit(PDO $db, array $system, array $in): void
    {
        $sealed = (string) ($in['sealed'] ?? '');
        $raw = base64_decode($sealed, true);
        $uuid = (string) ($in['uuid'] ?? '');
        $rotation = $in['rotation'] ?? null;
        $slot = $in['slot'] ?? null;
        $at = (string) ($in['created_at'] ?? '');
        if (!preg_match('/^[0-9A-Za-z-]{8,64}$/', $uuid) || $raw === false || strlen($raw) < 48 || strlen($raw) > 512 || !is_int($rotation) || $rotation < 1
            || !is_int($slot) || $slot < 0 || $slot > 31 || !preg_match('/^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d{1,9})?(Z|[+-]\d\d:\d\d)$/', $at, $m)) {
            throw new HttpError(400, 'Malformed recovery key deposit.');
        }
        $made = Util::sql((new \DateTimeImmutable($m[1] . substr($m[2] ?? '', 0, 7) . $m[3]))->setTimezone(new \DateTimeZone('UTC')));
        $st = $db->prepare('INSERT IGNORE INTO disk_escrow (system_id, uuid, rotation, slot, sealed, made_at, deposited_at) VALUES (?,?,?,?,?,?,?)');
        $st->execute([$system['id'], $uuid, $rotation, $slot, $sealed, $made, Util::sql()]);
        if ($st->rowCount() === 1) {
            Audit::record($db, $system['tenant_id'], 'system', $system['id'], $system['hostname'] ?: $system['id'], 'disk.recovery_deposited', 'system', $system['id'],
                ['volume' => $uuid, 'slot' => $slot, 'rotation' => $rotation]);
        }
    }

    // ------------------------------------------------------------- console

    /** Each system's disks at a glance. */
    public function estate(): array
    {
        $st = $this->db->prepare("SELECT s.id, s.hostname, s.class, s.disks_reported_at, s.disk_tpm, s.agent_version,
                    (SELECT COUNT(*) FROM system_volumes v WHERE v.system_id = s.id) AS volumes,
                    (SELECT COUNT(*) FROM system_volumes v WHERE v.system_id = s.id AND v.state = 'managed') AS managed,
                    (SELECT COUNT(*) FROM system_volumes v WHERE v.system_id = s.id AND v.state = 'awaiting_handover') AS waiting,
                    (SELECT COUNT(*) FROM system_volumes v WHERE v.system_id = s.id AND v.state = 'managed' AND v.recovery_in_escrow = 1) AS escrowed,
                    (SELECT COUNT(*) FROM system_volumes v WHERE v.system_id = s.id AND v.tpm IN ('enrolled','at_next_start')) AS tpm_bound,
                    (SELECT GROUP_CONCAT(u.mount ORDER BY u.mount SEPARATOR ', ') FROM system_unencrypted u WHERE u.system_id = s.id) AS unencrypted
                  FROM systems s WHERE s.tenant_id = ? AND s.status = 'active' ORDER BY s.hostname");
        $st->execute([$this->tenantId]);
        $t = self::load($this->db, $this->tenantId);
        $out = [];
        foreach ($st->fetchAll() as $s) {
            $p = self::resolve($t, $s['id'], Identity::systemGroupsOf($this->db, $this->tenantId, $s['id'], $s['class']));
            $out[] = $s + ['policy' => $p['name'] ?? null, 'policy_id' => $p['id'] ?? null, 'require' => $p['require_enc'] ?? null];
        }
        return $out;
    }

    public function forSystem(array $system): array
    {
        $q = function (string $sql, array $args) {
            $st = $this->db->prepare($sql);
            $st->execute($args);
            return $st->fetchAll();
        };
        $t = self::load($this->db, $this->tenantId);
        $policy = self::resolve($t, $system['id'], Identity::systemGroupsOf($this->db, $this->tenantId, $system['id'], $system['class']));
        $volumes = $q('SELECT * FROM system_volumes WHERE system_id = ? ORDER BY device', [$system['id']]);
        foreach ($volumes as &$v) {
            $v['mounts'] = json_decode((string) $v['mounts'], true) ?: [];
            $v['slots'] = json_decode((string) $v['slots'], true) ?: [];
            $e = $q('SELECT id, rotation, slot, made_at, deposited_at FROM disk_escrow WHERE system_id = ? AND uuid = ? ORDER BY id DESC LIMIT 1', [$system['id'], $v['uuid']]);
            $v['escrow'] = $e[0] ?? null;
        }
        unset($v);
        return ['policy' => $policy, 'volumes' => $volumes,
            'unencrypted' => $q('SELECT * FROM system_unencrypted WHERE system_id = ? ORDER BY mount', [$system['id']]),
            'events' => $q('SELECT * FROM disk_events WHERE system_id = ? ORDER BY at DESC, seq DESC LIMIT 30', [$system['id']]),
            'retrievals' => $q('SELECT r.*, a.username AS requested_by_name FROM disk_retrievals r JOIN admins a ON a.id = r.requested_by WHERE r.system_id = ? ORDER BY r.requested_at DESC LIMIT 10', [$system['id']])];
    }

    // ---------------------------------------------------------- retrievals

    public function retrieval(string $id): array
    {
        if (!Util::isUuid($id)) {
            throw new HttpError(404, 'No such retrieval.');
        }
        $st = $this->db->prepare('SELECT r.*, s.hostname, v.device FROM disk_retrievals r JOIN systems s ON s.id = r.system_id
                                  LEFT JOIN system_volumes v ON v.system_id = r.system_id AND v.uuid = r.uuid WHERE r.id = ? AND r.tenant_id = ?');
        $st->execute([$id, $this->tenantId]);
        return $st->fetch() ?: throw new HttpError(404, 'No such retrieval.');
    }

    /** Asks for a volume's recovery key; a second administrator approves. */
    public function request(array $actor, string $systemId, string $uuid, string $reason, string $ip): string
    {
        $reason = trim($reason);
        if (mb_strlen($reason) < 10 || mb_strlen($reason) > 300) {
            throw new HttpError(400, 'Say why the recovery key is needed, in 10 to 300 characters. The reason is kept with the audit record.');
        }
        $s = (new Estate($this->db, $this->tenantId))->system($systemId);
        $st = $this->db->prepare('SELECT id FROM disk_escrow WHERE system_id = ? AND uuid = ? ORDER BY id DESC LIMIT 1');
        $st->execute([$s['id'], $uuid]);
        $escrow = $st->fetchColumn() ?: throw new HttpError(409, 'No recovery key for that volume is in escrow yet.');
        $busy = $this->db->prepare("SELECT COUNT(*) FROM disk_retrievals WHERE system_id = ? AND uuid = ? AND state IN ('pending','approved','ready')");
        $busy->execute([$s['id'], $uuid]);
        if ((int) $busy->fetchColumn() > 0) {
            throw new HttpError(409, 'A retrieval for this volume is already under way.');
        }
        $pair = sodium_crypto_box_keypair();
        $id = Util::uuid();
        $this->db->beginTransaction(); // Access::request joins it
        $this->db->prepare("INSERT INTO disk_retrievals (id, tenant_id, system_id, uuid, escrow_id, reason, state, requested_by, recipient_public, recipient_secret_enc, requested_at)
                            VALUES (?,?,?,?,?,?, 'pending', ?,?,?,?)")
            ->execute([$id, $this->tenantId, $s['id'], $uuid, $escrow, $reason, $actor['id'], base64_encode(sodium_crypto_box_publickey($pair)),
                       SecretBox::seal(sodium_crypto_box_secretkey($pair)), Util::sql()]);
        sodium_memzero($pair);
        (new Access($this->db, $this->tenantId))->request($actor, 'disk_recovery_retrieval', ['retrieval_id' => $id],
            'Retrieve the recovery key of a volume on ' . ($s['hostname'] ?: $s['id']) . ': ' . $reason, $ip);
        $this->audit($actor, 'disk.recovery_requested', 'system', $s['id'], ['volume' => $uuid, 'reason' => $reason], $ip);
        $this->db->commit();
        return $id;
    }

    public function approve(string $id): void
    {
        $this->db->prepare("UPDATE disk_retrievals SET state = 'approved', approved_at = ? WHERE id = ? AND tenant_id = ? AND state = 'pending'")
            ->execute([Util::sql(), $id, $this->tenantId]);
    }

    public function reject(string $id): void
    {
        $this->db->prepare("UPDATE disk_retrievals SET state = 'rejected', recipient_secret_enc = NULL WHERE id = ? AND tenant_id = ? AND state = 'pending'")
            ->execute([$id, $this->tenantId]);
    }

    /** Has the signer open approved retrievals for their one-time keys. Run by the worker. */
    public static function process(PDO $db, Signer $signer): int
    {
        $st = $db->query("SELECT r.id, r.tenant_id, r.recipient_public, r.system_id, e.sealed, t.slug FROM disk_retrievals r JOIN disk_escrow e ON e.id = r.escrow_id
                          JOIN tenants t ON t.id = r.tenant_id WHERE r.state = 'approved' LIMIT 20");
        $n = 0;
        foreach ($st->fetchAll() as $r) {
            try {
                $out = $signer->escrowOpen($r['slug'], $r['sealed'], $r['recipient_public'], 'disk-' . $r['id']);
                $db->prepare("UPDATE disk_retrievals SET state = 'ready', sealed_result = ? WHERE id = ? AND state = 'approved'")->execute([(string) $out['sealed'], $r['id']]);
                (new Events($db))->raise($r['tenant_id'], 'disk.recovery_retrieved', 'critical', 'system', $r['system_id'],
                    'A disk recovery key was released for retrieval; the system will replace it after use');
                $n++;
            } catch (\Throwable $t) {
                $db->prepare("UPDATE disk_retrievals SET state = 'failed', detail = ?, recipient_secret_enc = NULL WHERE id = ?")
                    ->execute([mb_substr($t->getMessage(), 0, 300), $r['id']]);
            }
        }
        return $n;
    }

    /** Shows the recovery key once, to the administrator who asked, and schedules its replacement. */
    public function collect(array $actor, string $id, string $ip): array
    {
        $this->db->beginTransaction();
        $st = $this->db->prepare('SELECT r.*, s.hostname FROM disk_retrievals r JOIN systems s ON s.id = r.system_id WHERE r.id = ? AND r.tenant_id = ? FOR UPDATE');
        $st->execute([$id, $this->tenantId]);
        $r = $st->fetch() ?: throw new HttpError(404, 'No such retrieval.');
        if ($r['requested_by'] !== $actor['id']) {
            $this->db->rollBack();
            throw new HttpError(403, 'Only the administrator who asked can collect this key.');
        }
        if ($r['state'] !== 'ready') {
            $this->db->rollBack();
            throw new HttpError(409, match ($r['state']) {
                'pending' => 'This retrieval is waiting for a second administrator’s approval.',
                'approved' => 'The signing service is opening it. Reload this page in a few seconds.',
                'collected' => 'This key has already been shown, once, and cannot be shown again.',
                default => 'This retrieval did not go ahead.',
            });
        }
        $secret = SecretBox::open((string) $r['recipient_secret_enc']);
        $pair = sodium_crypto_box_keypair_from_secretkey_and_publickey($secret, base64_decode($r['recipient_public']));
        $key = sodium_crypto_box_seal_open(base64_decode((string) $r['sealed_result']), $pair);
        sodium_memzero($secret);
        sodium_memzero($pair);
        if ($key === false) {
            $this->db->rollBack();
            throw new HttpError(500, 'The key could not be opened.');
        }
        $hours = (int) $this->db->query('SELECT breakglass_rotate_hours FROM tenants WHERE id = ' . $this->db->quote($this->tenantId))->fetchColumn();
        $this->db->prepare("UPDATE disk_retrievals SET state = 'collected', collected_at = ?, recipient_secret_enc = NULL, sealed_result = NULL, rotate_at = ? WHERE id = ?")
            ->execute([Util::sql(), Util::sql(Util::now()->modify('+' . max(1, $hours) . ' hours')), $id]);
        $this->audit($actor, 'disk.recovery_collected', 'system', $r['system_id'], ['retrieval' => $id, 'volume' => $r['uuid'], 'replaced_in_hours' => $hours], $ip);
        $this->db->commit();
        return ['key' => $key, 'hostname' => $r['hostname'], 'hours' => $hours];
    }

    // -------------------------------------------------------------- worker

    /** Replaces keys read out of escrow once their grace has passed, and raises the alerts. */
    public static function watch(PDO $db, string $tenantId): void
    {
        $due = $db->prepare('SELECT id, system_id FROM disk_retrievals WHERE tenant_id = ? AND rotate_at IS NOT NULL AND rotate_at <= ? AND rotated_at IS NULL');
        $due->execute([$tenantId, Util::sql()]);
        foreach ($due->fetchAll() as $r) {
            $db->beginTransaction();
            $db->prepare("UPDATE systems SET disk_rotation = disk_rotation + 1, desired_generation = desired_generation + 1 WHERE id = ? AND status = 'active'")->execute([$r['system_id']]);
            $db->prepare('UPDATE disk_retrievals SET rotated_at = ? WHERE id = ?')->execute([Util::sql(), $r['id']]);
            Audit::record($db, $tenantId, 'system', 'lintune-worker', 'lintune-worker', 'disk.rotation_ordered', 'system', $r['system_id'], ['after' => 'retrieval']);
            $db->commit();
        }
        $events = new Events($db);
        $t = self::load($db, $tenantId);
        $st = $db->prepare("SELECT id, hostname, class, agent_version FROM systems WHERE tenant_id = ? AND status = 'active'");
        $st->execute([$tenantId]);
        $vol = $db->prepare('SELECT * FROM system_volumes WHERE system_id = ?');
        $un = $db->prepare('SELECT mount FROM system_unencrypted WHERE system_id = ? ORDER BY mount');
        $open = ['disk.unencrypted' => [], 'disk.no_escrow' => [], 'disk.failed' => []];
        foreach ($st->fetchAll() as $s) {
            $p = self::resolve($t, $s['id'], Identity::systemGroupsOf($db, $tenantId, $s['id'], $s['class']));
            if ($p === null || !self::agentSupports($s['agent_version'])) {
                continue;
            }
            $name = $s['hostname'] ?: $s['id'];
            $un->execute([$s['id']]);
            $mounts = $un->fetchAll(PDO::FETCH_COLUMN);
            if ($p['require_enc'] === 'root') {
                $mounts = array_values(array_intersect($mounts, ['/']));
            }
            if ($p['require_enc'] !== 'none' && $mounts !== []) {
                $events->raise($tenantId, 'disk.unencrypted', 'warning', 'system', $s['id'], "{$name}: not encrypted: " . implode(', ', $mounts) . '. Rebuild it from an encrypting build, or encrypt the volumes in a maintenance window.');
                $open['disk.unencrypted'][] = $s['id'];
            }
            $vol->execute([$s['id']]);
            $waiting = $failed = $noEscrow = [];
            foreach ($vol->fetchAll() as $v) {
                match ($v['state']) {
                    'awaiting_handover' => $waiting[] = $v['device'],
                    'failed' => $failed[] = $v['device'] . ' (' . $v['detail'] . ')',
                    'managed' => $v['recovery_in_escrow'] ? null : $noEscrow[] = $v['device'],
                    default => null,
                };
            }
            if ($waiting !== [] || $noEscrow !== []) {
                $what = [];
                if ($waiting !== []) {
                    $what[] = implode(', ', $waiting) . ' waiting for lintune disk handover';
                }
                if ($noEscrow !== []) {
                    $what[] = implode(', ', $noEscrow) . ' with no recovery key in escrow yet';
                }
                $events->raise($tenantId, 'disk.no_escrow', 'warning', 'system', $s['id'], "{$name}: " . implode('; ', $what) . '.');
                $open['disk.no_escrow'][] = $s['id'];
            }
            if ($failed !== []) {
                $events->raise($tenantId, 'disk.failed', 'warning', 'system', $s['id'], "{$name}: " . implode('; ', $failed));
                $open['disk.failed'][] = $s['id'];
            }
        }
        foreach ($open as $type => $ids) {
            $events->clearExcept($tenantId, $type, $ids);
        }
        foreach (['recovery_broken' => ['critical', 'a recovery key in escrow stopped opening its volume, and a new one was made'],
                  'tpm_withdrawn' => ['warning', 'had its TPM unlocking withdrawn']] as $kind => [$sev, $what]) {
            $q = $db->prepare("SELECT s.id, s.hostname, MAX(e.detail) AS detail FROM disk_events e JOIN systems s ON s.id = e.system_id AND s.tenant_id = ? AND s.status = 'active'
                               WHERE e.kind = ? AND e.at > ? GROUP BY s.id, s.hostname");
            $q->execute([$tenantId, $kind, gmdate('Y-m-d H:i:s', time() - 7 * 86400)]);
            $ids = [];
            foreach ($q->fetchAll() as $r) {
                $events->raise($tenantId, 'disk.' . $kind, $sev, 'system', $r['id'], ($r['hostname'] ?: $r['id']) . ": {$what} ({$r['detail']}).");
                $ids[] = $r['id'];
            }
            $events->clearExcept($tenantId, 'disk.' . $kind, $ids);
        }
    }
}
