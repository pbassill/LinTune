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
    public function run(string $tenantId, ?string $sshCa, ?string $escrowKey = null): array
    {
        $out = ['logins_learned' => $this->learnLogins($tenantId)];
        $out['breakglass_rotated'] = Breakglass::rotateDue($this->db, $tenantId);
        $out['bypasses_ended'] = $this->endBypasses($tenantId);
        $this->watchKeys($tenantId);
        $this->watchCompanion($tenantId);
        $out['disabled_unused'] = $this->disableUnused($tenantId);
        $out['removed'] = $this->removeExpired($tenantId);
        $this->watch($tenantId, $sshCa, $escrowKey);
        return $out;
    }

    /** Ends bypasses whose time is up, so that the next manifest withdraws them. */
    private function endBypasses(string $tenantId): int
    {
        $st = $this->db->prepare('UPDATE login_bypasses SET ended_at = ? WHERE tenant_id = ? AND ended_at IS NULL AND expires_at <= ?');
        $st->execute([Util::sql(), $tenantId, Util::sql()]);
        $ended = $st->rowCount();
        if ($ended > 0) {
            Identity::touch($this->db, $tenantId);
        }
        // One alert for each bypass in force, cleared when it ends, so that the SOC knows.
        $open = [];
        foreach ((new Access($this->db, $tenantId))->bypasses() as $b) {
            $open[] = $b['id'];
            $this->events->raise($tenantId, 'login_bypass.granted', 'warning', 'login_bypass', $b['id'],
                $b['username'] . ' may sign in to ' . ($b['hostname'] ?: $b['system_id']) . ' without a security key until ' . substr((string) $b['expires_at'], 0, 16) . ' UTC: ' . $b['reason']);
        }
        $this->events->clearExcept($tenantId, 'login_bypass.granted', $open);
        return $ended;
    }

    /**
     * Alerts for what people ask through the desktop companion: each request
     * for help while it waits for an answer, and for a week each key that a
     * person said they had not enrolled. Enrolments not confirmed in time
     * expire here.
     */
    private function watchCompanion(string $tenantId): void
    {
        $now = Util::sql();
        $this->db->prepare("UPDATE u2f_enrolments SET state = 'expired', decided_at = ? WHERE tenant_id = ? AND state = 'pending' AND expires_at <= ?")
            ->execute([$now, $tenantId, $now]);
        $st = $this->db->prepare("SELECT h.id, h.topic, u.display_name, s.hostname FROM help_requests h JOIN users u ON u.id = h.user_id
                                  JOIN systems s ON s.id = h.system_id WHERE h.tenant_id = ? AND h.status = 'open'");
        $st->execute([$tenantId]);
        $open = [];
        foreach ($st->fetchAll() as $h) {
            $open[] = $h['id'];
            $this->events->raise($tenantId, 'help.requested', 'info', 'help_request', $h['id'],
                $h['display_name'] . ' asked for help on ' . $h['hostname'] . ': ' . (Companion::HELP_TOPICS[$h['topic']] ?? $h['topic']));
        }
        $this->events->clearExcept($tenantId, 'help.requested', $open);
        $st = $this->db->prepare("SELECT e.id, e.created_at, u.username, s.hostname FROM u2f_enrolments e JOIN users u ON u.id = e.user_id
                                  JOIN systems s ON s.id = e.system_id WHERE e.tenant_id = ? AND e.state = 'rejected' AND e.decided_at > ?");
        $st->execute([$tenantId, gmdate('Y-m-d H:i:s', time() - 7 * 86400)]);
        $rejected = [];
        foreach ($st->fetchAll() as $e) {
            $rejected[] = $e['id'];
            $this->events->raise($tenantId, 'security_key.enrolment_rejected', 'warning', 'u2f_enrolment', $e['id'],
                'A security key was enrolled for ' . $e['username'] . ' on ' . $e['hostname'] . ' at ' . substr((string) $e['created_at'], 0, 16)
                . ' UTC, and was not confirmed: they said they had not enrolled it, or a wrong code was given five times');
        }
        $this->events->clearExcept($tenantId, 'security_key.enrolment_rejected', $rejected);
    }

    /** Alerts for issued keys with flawed firmware, or that never proved genuine. */
    private function watchKeys(string $tenantId): void
    {
        $affected = [];
        $unattested = [];
        foreach ((new SecurityKeys($this->db, $tenantId))->keys('issued') as $k) {
            foreach ($k['advisories'] as $a) {
                $affected[$a['id']][] = $k['serial'] . ' (' . ($k['username'] ?? 'unassigned') . ', ' . $k['firmware'] . ')';
            }
            if (!(int) $k['attested']) {
                $unattested[] = $k['serial'];
            }
        }
        $subjects = [];
        foreach ($affected as $id => $keys) {
            $subjects[] = $id;
            $adv = array_values(array_filter(SecurityKeys::ADVISORIES, fn($a) => $a['id'] === $id))[0];
            $this->events->raise($tenantId, 'security_key.vulnerable', $adv['severity'] === 'low' ? 'info' : 'warning', 'advisory', $id,
                count($keys) . ' issued key(s) affected by ' . $id . ' (' . $adv['title'] . '); replace them: ' . implode(', ', array_slice($keys, 0, 10)), ['keys' => $keys]);
        }
        $this->events->clearExcept($tenantId, 'security_key.vulnerable', $subjects);
        if ($unattested !== []) {
            $this->events->raise($tenantId, 'security_key.unattested', 'warning', 'tenant', $tenantId,
                count($unattested) . ' issued key(s) have not proved they are genuine: ' . implode(', ', array_slice($unattested, 0, 10)));
        }
        $this->events->clearExcept($tenantId, 'security_key.unattested', $unattested !== [] ? [$tenantId] : []);
    }

    private function facts(string $tenantId): array
    {
        $st = $this->db->prepare("SELECT s.id, s.tenant_id, s.hostname, s.class, s.mode, s.breakglass_rotation, s.breakglass_last_login, f.facts FROM systems s JOIN system_facts f ON f.system_id = s.id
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
            $bg = $s['facts']['privileged']['last_logins'][Breakglass::NAME] ?? null;
            if (is_string($bg) && ($t = strtotime($bg)) !== false && $t <= time() + 300) {
                $at = Util::sql((new \DateTimeImmutable('@' . $t))->setTimezone(new \DateTimeZone('UTC')));
                if ($s['breakglass_last_login'] === null || $at > $s['breakglass_last_login']) {
                    Breakglass::used($this->db, $s, $at);
                }
            }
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
    private function watch(string $tenantId, ?string $sshCa, ?string $escrowKey): void
    {
        $t = Identity::load($this->db, $tenantId, $sshCa, $escrowKey);
        $foreign = $unmanaged = $open = [];
        foreach ($this->facts($tenantId) as $s) {
            if ($s['mode'] !== 'enforce') {
                continue;
            }
            $name = $s['hostname'] ?: $s['id'];
            [, $closed] = Identity::build($t, Identity::systemGroupsOf($this->db, $tenantId, $s['id'], $s['class']), $s);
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
