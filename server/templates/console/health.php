<?php
use LinTune\Console\Ui;
$age = isset($beat['unix']) ? time() - (int) $beat['unix'] : null;
$row = function (string $label, ?bool $ok, string $detail) {
    $badge = $ok === null ? '<span class="badge text-bg-secondary">Unknown</span>' : ($ok ? '<span class="badge text-bg-success">Good</span>' : '<span class="badge text-bg-danger">Attention</span>');
    return '<tr><th scope="row">' . e($label) . '</th><td>' . $badge . '</td><td>' . e($detail) . '</td></tr>';
};
?>
<h1 class="h3 mb-3">Health</h1>
<p class="lt-lede">LinTune's own health, as the worker last measured it. The same figures are published for Prometheus at <code>/api/v1/metrics</code> and can be checked from Nagios with <code>check_lintune</code>.</p>
<div class="table-responsive mb-4"><table class="table align-middle">
  <tbody>
  <?= $row('Worker', $age !== null && $age < 120, $age === null ? 'No heartbeat: the worker is not running or Valkey is unreachable.' : 'Last ran ' . $age . ' seconds ago.') ?>
  <?= $row('Signing service', isset($beat['signer']) ? (bool) $beat['signer'] : null, isset($beat['signer_latency_seconds']) ? 'Answered in ' . round($beat['signer_latency_seconds'] * 1000) . ' ms; ' . ($beat['signing_log_entries'] ?? 0) . ' entries in its log.' : 'Not reachable from the worker.') ?>
  <?php foreach ((array) ($beat['keycerts'] ?? []) as $tenant => $t): $days = intdiv((int) $t - time(), 86400); ?>
    <?= $row('Signing key certificate, ' . $tenant, $days >= 21, 'Expires ' . gmdate('Y-m-d', (int) $t) . ' UTC, in ' . $days . ' days. Renew it at a key ceremony before then.') ?>
  <?php endforeach; ?>
  <?= $row('Audit record', array_key_exists('audit_ok', $beat) ? $beat['audit_ok'] : null, ($beat['audit_ok'] ?? null) === false ? 'The hash chain does not verify.' : 'The hash chain verifies (checked hourly).') ?>
  <?= $row('Backups', !empty($beat['backup_at']) && time() - (int) $beat['backup_at'] < 36 * 3600, empty($beat['backup_at']) ? 'No backup recorded.' : 'Last backup ' . gmdate('Y-m-d H:i', (int) $beat['backup_at']) . ' UTC.') ?>
  <?= $row('Restore drill', ($beat['drill_ok'] ?? null) === null ? false : (bool) $beat['drill_ok'], empty($beat['drill_at']) ? 'No restore drill recorded.' : 'Last drill ' . gmdate('Y-m-d H:i', (int) $beat['drill_at']) . ' UTC: ' . (($beat['drill_ok'] ?? false) ? 'succeeded.' : 'failed.')) ?>
  </tbody>
</table></div>
<div class="row g-4">
  <div class="col-lg-6"><h2 class="h6">Recent backups</h2>
    <table class="table table-sm small"><thead><tr><th scope="col">When</th><th scope="col">Size</th><th scope="col">SHA-256</th></tr></thead><tbody>
    <?php if (!$backups): ?><tr><td colspan="3" class="text-body-secondary">None recorded. Install <code>backup-recipient.asc</code> and enable <code>lintune-backup.timer</code>.</td></tr><?php endif; ?>
    <?php foreach ($backups as $b): ?><tr><td><?= Ui::utc($b['at']) ?></td><td><?= e(number_format($b['bytes'] / 1048576, 1)) ?> MB</td><td class="font-monospace"><?= e(substr($b['sha256'], 0, 16)) ?>…</td></tr><?php endforeach; ?>
    </tbody></table></div>
  <div class="col-lg-6"><h2 class="h6">Recent restore drills</h2>
    <table class="table table-sm small"><thead><tr><th scope="col">When</th><th scope="col">Result</th><th scope="col">Checked</th></tr></thead><tbody>
    <?php if (!$drills): ?><tr><td colspan="3" class="text-body-secondary">None recorded.</td></tr><?php endif; ?>
    <?php foreach ($drills as $d): $det = json_decode($d['detail'], true) ?: []; ?>
      <tr><td><?= Ui::utc($d['at']) ?></td><td><?= $d['ok'] ? '<span class="badge text-bg-success">Restored</span>' : '<span class="badge text-bg-danger">Failed</span>' ?></td>
      <td><?= e(isset($det['counts']) ? $det['counts']['audit_entries'] . ' audit entries, ' . $det['counts']['manifests_verified'] . ' manifests' : implode('; ', array_map(fn($c) => $c['check'], array_filter($det['checks'] ?? [], fn($c) => !$c['ok'])))) ?></td></tr>
    <?php endforeach; ?></tbody></table></div>
</div>
