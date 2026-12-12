<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Audit;
use LinTune\Core\Util;
use PDO;

/**
 * The worker's care of the directory over time: it learns when each account
 * last logged in from what the agents report, disables people who have not
 * used LinTune or any system for the tenant's inactivity period (Cyber
 * Essentials asks that unused accounts be removed or disabled), removes the
 * accounts of people deleted longer ago than the retention period, and
 * raises events for privilege that LinTune did not grant.
 */
final class IdentityMonitor
{
    private const WORKER = ['id' => 'lintune-worker', 'username' => 'lintune-worker'];

    private Events $events;

    public function __construct(private PDO $db)
    {
        $this->events = new Events($db);
    }

    /** Runs every check for one tenant; returns counts for the heartbeat. */
    public function run(string $tenantId, ?string $sshCa): array
    {
        $out = ['logins_learned' => $this->learnLogins($tenantId)];
        $out['disabled_unused'] = $this->disableUnused($tenantId);
        $out['removed'] = $this->removeExpired($tenantId);
        $this->watch($tenantId, $sshCa);
        return $out;
    }

    private function facts(string $tenantId): array
    {
        $st = $this->db->prepare("SELECT s.id, s.hostname, s.class, s.mode, f.facts FROM systems s JOIN system_facts f ON f.system_id = s.id
                                  WHERE s.tenant_id = ? AND s.status = 'active'");
        $st->execute([$tenantId]);
        $out = [];
        foreach ($st as $r) {
            $r['facts'] = json_decode((string) $r['facts'], true) ?: [];
            $out[] = $r;
        }
        return $out;
    }

    /** Takes the latest login of each managed account across every system. */
    private function learnLogins(string $tenantId): int
    {
        $latest = [];
        foreach ($this->facts($tenantId) as $s) {
            foreach ((array) ($s['facts']['privileged']['last_logins'] ?? []) as $name => $at) {
                if (!is_string($name) || !is_string($at) || ($t = strtotime($at)) === false || $t > time() + 300) {
                    continue;
                }
                $latest[$name] = max($latest[$name] ?? 0, $t);
            }
        }
        $n = 0;
        $upd = $this->db->prepare('UPDATE users SET last_login_at = ? WHERE tenant_id = ? AND username = ? AND (last_login_at IS NULL OR last_login_at < ?)');
        foreach ($latest as $name => $t) {
            $at = Util::sql((new \DateTimeImmutable('@' . $t))->setTimezone(new \DateTimeZone('UTC')));
            $upd->execute([$at, $tenantId, $name, $at]);
            $n += $upd->rowCount();
        }
        return $n;
    }

    /**
     * Disables active people whose most recent use of LinTune, of the portal
     * or of any system is older than the inactivity period.
     */
    private function disableUnused(string $tenantId): int
    {
        $st = $this->db->prepare("SELECT u.id, u.username FROM users u JOIN tenants t ON t.id = u.tenant_id
                                  WHERE u.tenant_id = ? AND u.kind = 'person' AND u.status = 'active'
                                    AND GREATEST(u.created_at, COALESCE(u.last_login_at, u.created_at), COALESCE(u.last_portal_at, u.created_at))
                                        < UTC_TIMESTAMP() - INTERVAL t.inactivity_days DAY");
        $st->execute([$tenantId]);
        $dir = new Directory($this->db, $tenantId);
        $days = (int) $dir->settings()['inactivity_days'];
        $n = 0;
        foreach ($st->fetchAll() as $u) {
            $dir->setStatus(self::WORKER, $u['id'], 'disable', 'not used for ' . $days . ' days', '', 'system');
            $n++;
        }
        return $n;
    }

    /** Ends the retention of deleted accounts: they are removed from every system. */
    private function removeExpired(string $tenantId): int
    {
        $st = $this->db->prepare("SELECT u.id, u.username FROM users u JOIN tenants t ON t.id = u.tenant_id
                                  WHERE u.tenant_id = ? AND u.status = 'deleted' AND u.deleted_at < UTC_TIMESTAMP() - INTERVAL t.deletion_retention_days DAY");
        $st->execute([$tenantId]);
        $rows = $st->fetchAll();
        if ($rows === []) {
            return 0;
        }
        $this->db->beginTransaction();
        foreach ($rows as $u) {
            $this->db->prepare("UPDATE users SET status = 'removed', removed_at = ? WHERE id = ?")->execute([Util::sql(), $u['id']]);
            Audit::record($this->db, $tenantId, 'system', self::WORKER['id'], self::WORKER['username'], 'user.removed', 'user', $u['id'], ['username' => $u['username']]);
        }
        Identity::touch($this->db, $tenantId);
        $this->db->commit();
        return count($rows);
    }

    /**
     * Raises events about each enforced system: privilege that LinTune did
     * not grant, people's accounts that LinTune does not manage, and systems
     * where root is still open because nobody could administer them yet.
     */
    private function watch(string $tenantId, ?string $sshCa): void
    {
        $t = Identity::load($this->db, $tenantId, $sshCa);
        $foreign = $unmanaged = $open = [];
        foreach ($this->facts($tenantId) as $s) {
            if ($s['mode'] !== 'enforce') {
                continue;
            }
            $name = $s['hostname'] ?: $s['id'];
            [, $closed] = Identity::build($t, Identity::systemGroupsOf($this->db, $tenantId, $s['id'], $s['class']));
            if (!$closed) {
                $open[] = $s['id'];
                $this->events->raise($tenantId, 'identity.no_admin', 'info', 'system', $s['id'],
                    $name . ': no administrative account has a sudo role here, so LinTune has left root and SSH as it found them');
            }
            $r = Discovery::report($s['facts']);
            $people = array_values(array_map(fn($a) => $a['name'], array_filter($r['accounts'], fn($a) => $a['kind'] === 'person' && $a['login'])));
            if ($people !== []) {
                $unmanaged[] = $s['id'];
                $this->events->raise($tenantId, 'identity.unmanaged_accounts', 'info', 'system', $s['id'],
                    $name . ': ' . count($people) . ' login account(s) outside LinTune: ' . implode(', ', array_slice($people, 0, 10)), ['accounts' => $people]);
            }
            if (!$closed) {
                continue; // before LinTune closes root, existing privilege is expected
            }
            $found = [];
            foreach ((array) ($s['facts']['privileged']['privileged_groups'] ?? []) as $group => $members) {
                foreach ((array) $members as $m) {
                    if (!is_string($m)) {
                        continue;
                    }
                    if ($group === Directory::SYSADMIN ? !str_ends_with($m, Directory::ADMIN_SUFFIX) : true) {
                        $found[] = $m . ' in ' . $group;
                    }
                }
            }
            foreach ($r['sudo'] as $rule) {
                $file = basename((string) $rule['file']);
                if ($rule['flag'] !== '' || ($file !== 'sudoers' && !str_starts_with($file, 'lintune-') && $file !== 'README')) {
                    $found[] = 'sudo rule in ' . $rule['file'];
                }
            }
            if ($found !== []) {
                $foreign[] = $s['id'];
                $this->events->raise($tenantId, 'identity.foreign_privilege', 'warning', 'system', $s['id'],
                    $name . ': privilege LinTune did not grant: ' . implode('; ', array_slice(array_unique($found), 0, 8)), ['found' => array_values(array_unique($found))]);
            }
        }
        $this->events->clearExcept($tenantId, 'identity.no_admin', $open);
        $this->events->clearExcept($tenantId, 'identity.unmanaged_accounts', $unmanaged);
        $this->events->clearExcept($tenantId, 'identity.foreign_privilege', $foreign);
    }
}
