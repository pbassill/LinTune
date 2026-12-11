<?php
// SPDX-License-Identifier: AGPL-3.0-or-later

declare(strict_types=1);

namespace LinTune\Domain;

use LinTune\Core\Util;
use LinTune\Core\Valkey;
use PDO;

/** LinTune's own health, in the Prometheus text exposition format. */
final class Metrics
{
    private array $out = [];

    public function __construct(private PDO $db)
    {
    }

    private function metric(string $name, string $type, string $help, array $samples): void
    {
        $this->out[] = "# HELP {$name} {$help}";
        $this->out[] = "# TYPE {$name} {$type}";
        foreach ($samples as [$labels, $value]) {
            $l = [];
            foreach ($labels as $k => $v) {
                $l[] = $k . '="' . str_replace(['\\', '"', "\n"], ['\\\\', '\\"', '\\n'], (string) $v) . '"';
            }
            $this->out[] = $name . ($l ? '{' . implode(',', $l) . '}' : '') . ' ' . (is_bool($value) ? (int) $value : $value);
        }
    }

    private static function certExpiry(string $file): ?int
    {
        if (!is_readable($file)) {
            return null;
        }
        $c = @openssl_x509_parse((string) file_get_contents($file));
        return is_array($c) ? (int) $c['validTo_time_t'] : null;
    }

    public function render(): string
    {
        $now = time();
        $this->metric('lintune_up', 'gauge', 'The console answered.', [[[], 1]]);

        $presence = [];
        foreach ($this->db->query('SELECT s.status, s.class, s.last_seen_at, t.slug FROM systems s JOIN tenants t ON t.id = s.tenant_id') as $s) {
            $key = $s['slug'] . '|' . $s['status'] . '|' . $s['class'] . '|' . Estate::presence($s);
            $presence[$key] = ($presence[$key] ?? 0) + 1;
        }
        $samples = [];
        foreach ($presence as $k => $n) {
            [$tenant, $status, $class, $p] = explode('|', $k);
            $samples[] = [['tenant' => $tenant, 'status' => $status, 'class' => $class, 'presence' => $p], $n];
        }
        $this->metric('lintune_systems', 'gauge', 'Systems by tenant, status, class and presence.', $samples);

        $recent = (int) $this->db->query("SELECT COUNT(*) FROM systems WHERE last_seen_at > '" . Util::sql(Util::now()->modify('-5 minutes')) . "'")->fetchColumn();
        $this->metric('lintune_checkins_recent', 'gauge', 'Systems that checked in during the last five minutes.', [[[], $recent]]);

        $backlog = (int) $this->db->query("SELECT COUNT(*) FROM systems s WHERE s.status = 'active'
            AND s.desired_generation > COALESCE((SELECT MAX(generation) FROM manifests m WHERE m.system_id = s.id), 0)")->fetchColumn();
        $this->metric('lintune_compile_backlog', 'gauge', 'Active systems whose next manifest is not yet signed.', [[[], $backlog]]);

        $alerts = [];
        foreach ($this->db->query("SELECT severity, COUNT(*) AS n FROM events WHERE state = 'open' AND acknowledged_at IS NULL GROUP BY severity") as $r) {
            $alerts[] = [['severity' => $r['severity']], (int) $r['n']];
        }
        $this->metric('lintune_open_alerts', 'gauge', 'Unacknowledged open alerts by severity.', $alerts);

        $failed = (int) $this->db->query("SELECT COUNT(*) FROM notification_deliveries WHERE status = 'failed'")->fetchColumn();
        $queued = (int) $this->db->query("SELECT COUNT(*) FROM notification_deliveries WHERE status = 'queued'")->fetchColumn();
        $this->metric('lintune_notifications_failed', 'gauge', 'Notifications that could not be delivered.', [[[], $failed]]);
        $this->metric('lintune_notifications_queued', 'gauge', 'Notifications waiting to be sent.', [[[], $queued]]);

        $beat = json_decode((string) Valkey::instance()->get('worker:heartbeat'), true);
        $beat = is_array($beat) ? $beat : [];
        $this->metric('lintune_worker_heartbeat_age_seconds', 'gauge', 'Seconds since the worker last ran (absent heartbeat: -1).',
            [[[], isset($beat['unix']) ? $now - (int) $beat['unix'] : -1]]);
        $this->metric('lintune_signer_up', 'gauge', 'Whether the worker could reach the signing service.', [[[], !empty($beat['signer'])]]);
        if (isset($beat['signer_latency_seconds'])) {
            $this->metric('lintune_signer_latency_seconds', 'gauge', 'Time the signing service took to answer the worker.', [[[], $beat['signer_latency_seconds']]]);
        }
        if (isset($beat['signing_log_entries'])) {
            $this->metric('lintune_signing_log_entries', 'counter', 'Entries in the signing service\'s log.', [[[], $beat['signing_log_entries']]]);
        }
        $kc = [];
        foreach ((array) ($beat['keycerts'] ?? []) as $tenant => $t) {
            $kc[] = [['tenant' => $tenant], (int) $t];
        }
        $this->metric('lintune_keycert_expiry_timestamp_seconds', 'gauge', 'When each tenant\'s online signing key certificate expires.', $kc);
        if (array_key_exists('audit_ok', $beat) && $beat['audit_ok'] !== null) {
            $this->metric('lintune_audit_chain_ok', 'gauge', 'Whether the audit record\'s hash chain verified at the last check.', [[[], (bool) $beat['audit_ok']]]);
        }
        $this->metric('lintune_backup_last_timestamp_seconds', 'gauge', 'When the last backup was recorded (0: never).', [[[], (int) ($beat['backup_at'] ?? 0)]]);
        $this->metric('lintune_restore_drill_last_timestamp_seconds', 'gauge', 'When the last restore drill ran (0: never).', [[[], (int) ($beat['drill_at'] ?? 0)]]);
        if (($beat['drill_ok'] ?? null) !== null) {
            $this->metric('lintune_restore_drill_success', 'gauge', 'Whether the last restore drill succeeded.', [[[], (bool) $beat['drill_ok']]]);
        }

        $certs = [];
        foreach (['console' => '/etc/lintune/tls/console.pem', 'agent' => '/etc/lintune/tls/agent.pem', 'transport_ca' => '/etc/lintune/ca.pem'] as $name => $file) {
            if (($t = self::certExpiry($file)) !== null) {
                $certs[] = [['certificate' => $name], $t];
            }
        }
        $this->metric('lintune_certificate_expiry_timestamp_seconds', 'gauge', 'When the server\'s own certificates expire.', $certs);

        $release = '/var/lib/lintune/repo/dists/stable/Release';
        if (is_readable($release) && preg_match('/^Date: (.+)$/m', (string) file_get_contents($release), $m)) {
            $this->metric('lintune_repository_published_timestamp_seconds', 'gauge', 'When the package repository was last published.', [[[], (int) strtotime($m[1])]]);
        }
        return implode("\n", $this->out) . "\n";
    }
}
