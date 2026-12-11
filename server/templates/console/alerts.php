<?php use LinTune\Console\Ui; $sev = ['critical' => 'text-bg-danger', 'warning' => 'text-bg-warning', 'info' => 'text-bg-info']; ?>
<h1 class="h3 mb-3">Alerts</h1>
<p class="lt-lede">Conditions LinTune is watching, about the estate and about itself. An alert stays open while its condition lasts and clears itself when the condition ends; the same condition on the same system is one alert, however often it is seen. Acknowledging an alert tells LinTune that someone is dealing with it, and stops it escalating.</p>

<div class="table-responsive mb-4"><table class="table align-middle">
  <thead><tr><th scope="col">Severity</th><th scope="col">Alert</th><th scope="col">Since</th><th scope="col">Seen</th><th scope="col"></th></tr></thead>
  <tbody>
  <?php if (!$open): ?><tr><td colspan="5" class="text-body-secondary"><i class="fa-solid fa-circle-check me-1" aria-hidden="true"></i>Nothing needs attention.</td></tr><?php endif; ?>
  <?php foreach ($open as $ev): ?>
    <tr class="<?= $ev['acknowledged_at'] ? 'text-body-secondary' : '' ?>">
      <td><span class="badge lt-badge <?= e($sev[$ev['severity']]) ?>"><?= e(ucfirst($ev['severity'])) ?></span></td>
      <td><?= e($ev['summary']) ?><div class="small text-body-secondary"><?= e($types[$ev['type']] ?? $ev['type']) ?><?php if ($ev['subject_type'] === 'system'): ?> · <a href="/systems/<?= e($ev['subject_id']) ?>">system</a><?php endif; ?></div></td>
      <td class="text-nowrap"><?= Ui::time($ev['first_at']) ?></td>
      <td><?= e($ev['occurrences']) ?>×</td>
      <td><?php if ($ev['acknowledged_at']): ?><span class="small">Acknowledged by <?= e($ev['ack_by'] ?? '?') ?></span>
        <?php elseif ($auth->can('systems.manage')): ?><form method="post" action="/alerts/<?= e($ev['id']) ?>/acknowledge"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-secondary" type="submit">Acknowledge</button></form><?php endif; ?></td>
    </tr>
  <?php endforeach; ?>
  </tbody>
</table></div>

<?php if ($cleared): ?>
<details class="mb-4"><summary class="h6">Recently cleared</summary>
  <ul class="list-group list-group-flush small mt-2">
  <?php foreach ($cleared as $ev): ?><li class="list-group-item d-flex justify-content-between gap-2"><span><?= e($ev['summary']) ?></span><span class="text-nowrap">cleared <?= Ui::time($ev['cleared_at']) ?></span></li><?php endforeach; ?>
  </ul>
</details>
<?php endif; ?>

<?php if ($auth->can('admins.manage')): ?>
<h2 class="h4 mt-4" id="rules">Who is told</h2>
<p class="lt-lede">A rule sends alerts of the types and severity it covers to an email address, a Matrix room or a signed webhook, at once or as an hourly digest. Alerts of one type are merged into one message, so a fault on a thousand machines is one message that says a thousand. An alert still unacknowledged after a rule's escalation time is sent once more, by the rule it escalates to.</p>
<div class="table-responsive mb-3"><table class="table align-middle">
  <thead><tr><th scope="col">Rule</th><th scope="col">Covers</th><th scope="col">Sends to</th><th scope="col">Escalates</th><th scope="col"></th></tr></thead>
  <tbody>
  <?php if (!$rules): ?><tr><td colspan="5" class="text-body-secondary">No rules yet: alerts appear here and on the overview, but nobody is sent them.</td></tr><?php endif; ?>
  <?php foreach ($rules as $r): ?>
    <tr><td><?= e($r['name']) ?><div class="small text-body-secondary"><?= e($r['delivery'] === 'digest' ? 'Hourly digest' : 'At once') ?></div></td>
    <td class="small"><?= e($r['min_severity']) ?> and above · <?= $r['event_types'] === '*' ? 'all types' : e(str_replace(',', ', ', $r['event_types'])) ?></td>
    <td class="small"><?= e($channels[$r['channel']]) ?>: <span class="font-monospace text-break"><?= e($r['target']) ?></span></td>
    <td class="small"><?= $r['escalate_rule_id'] ? 'after ' . e($r['escalate_after_minutes']) . ' min to ' . e($r['escalate_name'] ?? '?') : '—' ?></td>
    <td class="text-nowrap">
      <form class="d-inline" method="post" action="/alerts/rules/<?= e($r['id']) ?>/test"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-secondary" type="submit">Send a test</button></form>
      <form class="d-inline" method="post" action="/alerts/rules/<?= e($r['id']) ?>/delete"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-danger" type="submit" data-confirm="Delete the rule “<?= e($r['name']) ?>”?" aria-label="Delete rule <?= e($r['name']) ?>"><i class="fa-solid fa-trash" aria-hidden="true"></i></button></form>
    </td></tr>
  <?php endforeach; ?>
  </tbody>
</table></div>

<div class="card mb-4"><div class="card-header"><i class="fa-solid fa-plus me-2" aria-hidden="true"></i>New rule</div><div class="card-body">
  <form class="row g-3" method="post" action="/alerts/rules"><?= Ui::csrf($csrf) ?>
    <div class="col-md-4"><label class="form-label" for="name">Name</label><input class="form-control" id="name" name="name" required maxlength="120" placeholder="e.g. SOC on-call"></div>
    <div class="col-md-4"><label class="form-label" for="min_severity">Least severity</label>
      <select class="form-select" id="min_severity" name="min_severity"><option value="info">Information</option><option value="warning" selected>Warning</option><option value="critical">Critical</option></select></div>
    <div class="col-md-4"><label class="form-label" for="delivery">Delivery</label>
      <select class="form-select" id="delivery" name="delivery"><option value="immediate">At once</option><option value="digest">Hourly digest</option></select></div>
    <fieldset class="col-12"><legend class="form-label fs-6">Alert types (none chosen means all)</legend>
      <?php foreach ($types as $k => $label): if ($k === 'test') { continue; } ?>
        <div class="form-check form-check-inline"><input class="form-check-input" type="checkbox" name="types[]" id="t-<?= e($k) ?>" value="<?= e($k) ?>"><label class="form-check-label small" for="t-<?= e($k) ?>"><?= e($label) ?></label></div>
      <?php endforeach; ?></fieldset>
    <div class="col-md-3"><label class="form-label" for="channel">Channel</label>
      <select class="form-select" id="channel" name="channel"><?php foreach ($channels as $k => $v): ?><option value="<?= e($k) ?>"><?= e($v) ?></option><?php endforeach; ?></select></div>
    <div class="col-md-5"><label class="form-label" for="target">Address</label><input class="form-control font-monospace" id="target" name="target" required maxlength="500" placeholder="soc@example.org, !room:example.org or https://…">
      <div class="form-text">Email addresses separated by commas; a Matrix room identifier; or an HTTPS address for a webhook.</div></div>
    <div class="col-md-4"><label class="form-label" for="homeserver">Matrix homeserver</label><input class="form-control font-monospace" id="homeserver" name="homeserver" placeholder="https://matrix.example.org"></div>
    <div class="col-md-6"><label class="form-label" for="secret">Matrix access token or webhook signing secret</label><input class="form-control font-monospace" id="secret" name="secret" type="password" autocomplete="off" maxlength="500">
      <div class="form-text">Stored encrypted. Webhook requests carry <code>X-LinTune-Signature: t=…,v1=…</code>, an HMAC-SHA256 of the timestamp and body.</div></div>
    <div class="col-md-3"><label class="form-label" for="escalate_after">Escalate after (minutes)</label><input class="form-control" id="escalate_after" name="escalate_after" type="number" min="5" max="10080"></div>
    <div class="col-md-3"><label class="form-label" for="escalate_rule_id">Escalate to</label>
      <select class="form-select" id="escalate_rule_id" name="escalate_rule_id"><option value="">No escalation</option><?php foreach ($rules as $r): ?><option value="<?= e($r['id']) ?>"><?= e($r['name']) ?></option><?php endforeach; ?></select></div>
    <div class="col-12"><button class="btn btn-primary" type="submit">Create rule</button></div>
  </form>
</div></div>

<?php if ($deliveries): ?>
<h2 class="h6">Recent deliveries</h2>
<div class="table-responsive"><table class="table table-sm small">
  <thead><tr><th scope="col">When</th><th scope="col">Rule</th><th scope="col">Kind</th><th scope="col">Subject</th><th scope="col">Result</th></tr></thead>
  <tbody><?php foreach ($deliveries as $d): ?>
    <tr><td class="text-nowrap"><?= Ui::utc($d['created_at']) ?></td><td><?= e($d['rule_name']) ?></td><td><?= e($d['kind']) ?></td><td><?= e($d['subject']) ?></td>
    <td><?= $d['status'] === 'sent' ? '<span class="badge text-bg-success">Sent</span>' : ($d['status'] === 'queued' ? '<span class="badge text-bg-secondary">Queued</span>' : '<span class="badge text-bg-danger">Failed</span>') ?>
      <?php if ($d['last_error'] !== ''): ?><div class="text-danger-emphasis"><?= e($d['last_error']) ?></div><?php endif; ?></td></tr>
  <?php endforeach; ?></tbody>
</table></div>
<?php endif; endif; ?>
