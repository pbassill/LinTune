<?php use LinTune\Console\Ui; use LinTune\Domain\Configuration;
$a = $assignment;
$can = $auth->can('config.manage');
$scope = match ($a['target_type']) { 'tenant' => 'every system', 'group' => 'group ' . ($a['target_name'] ?? '?'), default => 'system ' . ($a['target_name'] ?? '?') };
$audit = $a['mode'] === 'audit';
$badge = function (string $status) use ($audit): string {
    [$cls, $label] = match ($status) {
        'met' => ['text-bg-success', 'met'],
        'not_met' => [$audit ? 'text-bg-warning' : 'text-bg-danger', $audit ? 'would change' : 'not met'],
        'overridden' => ['text-bg-danger', 'overridden'],
        'failed' => ['text-bg-danger', 'failed'],
        'reverted' => ['text-bg-danger', 'reversed'],
        'pending_restart' => ['text-bg-warning', 'at next start'],
        'provisional' => ['text-bg-info', 'provisional'],
        'excepted' => ['text-bg-info', 'excepted'],
        'not_applicable' => ['text-bg-secondary', 'not applicable'],
        default => ['text-bg-secondary', 'waiting for the agent'],
    };
    return '<span class="badge ' . $cls . '">' . e($label) . '</span>';
};
$row = function (array $r, array $s) use ($catalogue, $badge, $can, $standard, $a): string {
    $def = $catalogue[$r['setting']];
    $out = '<tr><td class="ps-3">' . e($r['title']) . '<div class="small text-body-secondary">' . e($r['ref']) . '</div>'
        . ($r['affects'] !== '' ? '<div class="small text-warning-emphasis"><i class="fa-solid fa-triangle-exclamation me-1" aria-hidden="true"></i>' . e($r['affects']) . '</div>' : '') . '</td>'
        . '<td class="small font-monospace">' . e(mb_strimwidth(Configuration::display($def, $r['want']), 0, 40, '…'))
        . ($r['current'] !== null && $r['status'] !== 'met' ? '<div class="text-body-secondary">found: ' . e(mb_strimwidth((string) $r['current'], 0, 40, '…')) . '</div>' : '') . '</td>'
        . '<td class="small">' . $badge($r['status']) . ($r['detail'] !== '' ? '<div class="text-body-secondary">' . e($r['detail']) . '</div>' : '') . '</td><td class="pe-3 text-end">';
    if ($r['asked']) {
        $out .= '<a class="small text-nowrap" href="/configuration/exceptions">An exception waits for approval</a>';
    } elseif ($can && in_array($r['status'], ['not_met', 'overridden', 'failed', 'reverted', 'unknown'], true)) {
        $out .= '<a class="btn btn-sm btn-outline-secondary text-nowrap" href="/configuration/exceptions/new?' . e(http_build_query(['standard' => $standard['id'], 'setting_id' => $r['setting'], 'system_id' => $s['id'], 'back' => $a['id']])) . '">Ask for an exception</a>';
    }
    return $out . "</td></tr>\n";
};
$pct = fn(array $c) => ($d = $c['met'] + $c['not_met'] + $c['waiting'] + $c['excepted']) > 0 ? (int) floor(100 * $c['met'] / $d) : 0; ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/configuration/standards">Standard configurations</a></li><li class="breadcrumb-item"><a href="/configuration/standards/<?= e($standard['id']) ?>"><?= e($standard['name']) ?></a></li><li class="breadcrumb-item active" aria-current="page">Readiness</li></ol></nav>
<h1 class="h3 mb-1"><?= e($standard['name']) ?> on <?= e($scope) ?> <span class="badge <?= $audit ? 'text-bg-secondary' : 'text-bg-primary' ?> align-middle"><?= e($a['mode']) ?></span></h1>
<p class="lt-lede">Version <?= e($a['version']) ?>, following <?= e($version['follows']) ?>. <?= $audit
    ? 'In audit mode agents report each setting and change nothing. When the settings that would change, and what they would affect, are understood, enforce the standard.'
    : 'Enforced: agents apply each setting and put right any change made by hand.' ?></p>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>

<?php if ($newer !== null): ?>
<div class="card border-info mb-4"><div class="card-header">Version <?= e($newer['version']) ?> of <?= e($standard['name']) ?> is available</div><div class="card-body">
  <p class="small">It is not applied until you move this assignment to it. What would change:</p>
  <?php foreach ($newer['diff'] as $variant => $rows): ?>
    <h2 class="h6 text-capitalize"><?= e($variant) ?></h2>
    <ul class="small"><?php foreach ($rows as $d): $def = $catalogue[$d['setting']] ?? ['title' => $d['setting']]; ?>
      <li><?= e($def['title']) ?>: <?= e($d['what']) ?><?= $d['what'] === 'changed' ? ' from <span class="font-monospace">' . e(Configuration::display($def, $d['from'])) . '</span> to <span class="font-monospace">' . e(Configuration::display($def, $d['to'])) . '</span>' : '' ?></li>
    <?php endforeach; ?><?php if ($rows === []): ?><li class="text-body-secondary">Nothing.</li><?php endif; ?></ul>
  <?php endforeach; ?>
  <?php if ($can): ?><form method="post" action="/configuration/standard-assignments/<?= e($a['id']) ?>/upgrade"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-primary" type="submit" data-confirm="Move this assignment to version <?= e($newer['version']) ?>?">Move to version <?= e($newer['version']) ?></button></form><?php endif; ?>
</div></div>
<?php endif; ?>

<div class="row g-3 mb-4">
  <?php foreach (['met' => ['Met', 'text-success'], 'not_met' => [$audit ? 'Would change' : 'Not met', $audit ? 'text-warning-emphasis' : 'text-danger'], 'waiting' => ['Waiting for agents', 'text-body-secondary'], 'excepted' => ['Excepted', 'text-info-emphasis'], 'not_applicable' => ['Not applicable', 'text-body-secondary']] as $k => [$label, $cls]): ?>
  <div class="col-6 col-md"><div class="card"><div class="card-body py-2"><div class="small text-body-secondary"><?= e($label) ?></div><div class="h4 mb-0 <?= $cls ?>"><?= e($totals[$k]) ?></div></div></div></div>
  <?php endforeach; ?>
</div>

<div class="row g-4">
  <div class="col-xl-8">
    <h2 class="h5">By requirement</h2>
    <div class="table-responsive"><table class="table table-sm align-middle">
      <thead><tr><th scope="col">Control</th><th scope="col">Met</th><th scope="col"><?= $audit ? 'Would change' : 'Not met' ?></th><th scope="col">Waiting</th><th scope="col">Excepted</th><th scope="col" class="w-25">Progress</th></tr></thead><tbody>
      <?php foreach ($controls as $c): $p = $pct($c); ?>
      <tr><td><?= e($c['title']) ?></td><td><?= e($c['met']) ?></td><td><?= e($c['not_met']) ?></td><td><?= e($c['waiting']) ?></td><td><?= e($c['excepted']) ?></td>
        <td><progress class="lt-progress" value="<?= $p ?>" max="100" aria-label="<?= e($c['title']) ?>: <?= $p ?>% met"><?= $p ?>%</progress></td></tr>
      <?php endforeach; ?>
      <?php if ($controls === []): ?><tr><td colspan="6" class="text-body-secondary">No active system is reached by this assignment.</td></tr><?php endif; ?>
    </tbody></table></div>

    <h2 class="h5 mt-4">By system</h2>
    <?php foreach ($systems as $i => $s): $c = $s['count']; $open = $c['not_met'] > 0 || $s['affecting'] > 0; ?>
    <details class="card mb-2" id="sys-<?= e($s['id']) ?>"<?= $open && $i < 3 ? ' open' : '' ?>><summary class="card-header d-flex flex-wrap gap-2 align-items-center">
      <span class="fw-semibold"><?= e($s['hostname'] ?: $s['id']) ?></span><span class="badge text-bg-secondary"><?= e($s['variant']) ?></span>
      <span class="small"><?= e($c['met']) ?> met · <?= e($c['not_met']) ?> <?= $audit ? 'would change' : 'not met' ?> · <?= e($c['waiting']) ?> waiting<?= $c['excepted'] ? ' · ' . e($c['excepted']) . ' excepted' : '' ?></span>
      <?= $s['affecting'] > 0 ? '<span class="badge text-bg-warning"><i class="fa-solid fa-triangle-exclamation me-1" aria-hidden="true"></i>' . e($s['affecting']) . ' affect function</span>' : '' ?>
      <?= $s['overdue'] ? '<span class="badge text-bg-danger">' . e($s['overdue']) . ' critical or high fixes over 14 days</span>' : '' ?>
      <?= !$s['supported'] ? '<span class="badge text-bg-danger">agent too old for settings</span>' : '' ?></summary>
      <div class="table-responsive"><table class="table table-sm align-middle mb-0"><tbody>
      <?php if ($s['overdue'] !== null): ?>
        <tr><td class="ps-3">Fixes rated critical or high applied within 14 days<div class="small text-body-secondary">Security update management</div></td><td></td>
          <td><?= $s['overdue'] === 0 ? '<span class="badge text-bg-success">met</span>' : '<span class="badge text-bg-danger">not met</span> <a class="small" href="/systems/' . e($s['id']) . '/vulnerabilities">' . e($s['overdue']) . ' outstanding</a>' ?></td><td class="pe-3"></td></tr>
      <?php endif; ?>
      <?php $rest = array_filter($s['rows'], fn($r) => in_array($r['status'], ['met', 'not_applicable'], true));
            foreach (array_filter($s['rows'], fn($r) => !in_array($r['status'], ['met', 'not_applicable'], true)) as $r) { echo $row($r, $s); } ?>
      </tbody></table></div>
      <?php if ($rest !== []): ?>
      <details class="border-top"><summary class="px-3 py-2 small">The <?= count($rest) ?> settings already met or not applicable</summary>
        <div class="table-responsive"><table class="table table-sm align-middle mb-0"><tbody><?php foreach ($rest as $r) { echo $row($r, $s); } ?></tbody></table></div>
      </details>
      <?php endif; ?>
    </details>
    <?php endforeach; ?>

    <h2 class="h5 mt-4">Requirements assessed elsewhere or by hand</h2>
    <ul class="list-group small mb-4">
      <?php foreach ($manual as $m): ?><li class="list-group-item"><strong><?= e($m['title']) ?></strong> <span class="text-body-secondary">(<?= e($m['control_title']) ?>)</span><div><?= e($m['how']) ?></div></li><?php endforeach; ?>
      <?php if ($manual === []): ?><li class="list-group-item text-body-secondary">None for the systems reached.</li><?php endif; ?>
    </ul>
  </div>

  <div class="col-xl-4">
    <?php if ($can): ?>
    <div class="card mb-3"><div class="card-header">Mode</div><div class="card-body">
      <?php if ($audit): ?>
      <p class="small">Enforcing applies every setting above that would change, on every system reached, at its next check-in. Settings marked as affecting function will do so.</p>
      <form method="post" action="/configuration/standard-assignments/<?= e($a['id']) ?>/mode"><?= Ui::csrf($csrf) ?><input type="hidden" name="mode" value="enforce"><button class="btn btn-primary" type="submit" data-confirm="Enforce <?= e($standard['name']) ?> on <?= e($scope) ?>? <?= e($totals['not_met']) ?> settings would change.">Enforce</button></form>
      <?php else: ?>
      <p class="small">Returning to audit mode stops LinTune correcting these settings; what it applied stays as it is.</p>
      <form method="post" action="/configuration/standard-assignments/<?= e($a['id']) ?>/mode"><?= Ui::csrf($csrf) ?><input type="hidden" name="mode" value="audit"><button class="btn btn-outline-secondary" type="submit">Return to audit mode</button></form>
      <?php endif; ?>
    </div></div>
    <?php endif; ?>

    <div class="card mb-3" id="variables"><div class="card-header">Values this organisation sets</div><div class="card-body">
      <?php if ($variables === []): ?><p class="small text-body-secondary mb-0">This standard has nothing to vary.</p><?php else: ?>
      <form method="post" action="/configuration/standard-assignments/<?= e($a['id']) ?>/variables"><?= Ui::csrf($csrf) ?>
        <p class="small text-body-secondary">Leave a field empty for the standard's own value.</p>
        <?php foreach ($variables as $sid => $v): $def = $catalogue[$sid]; $fid = 'var-' . str_replace('.', '-', $sid);
            $cur = array_key_exists($sid, $a['variable_values']) ? Configuration::display($def, $a['variable_values'][$sid]) : '';
            $range = isset($v['variable']['min']) ? ' (' . $v['variable']['min'] . ' to ' . $v['variable']['max'] . ')' : '';
            $range .= count($v['variants']) === 1 ? ', ' . $v['variants'][0] . 's only' : ''; ?>
        <div class="mb-2"><label class="form-label small mb-0" for="<?= e($fid) ?>"><?= e($def['title']) ?><?= e($range) ?></label>
          <?php if (in_array($def['type'], ['text', 'rules', 'list'], true)): ?>
          <textarea class="form-control form-control-sm font-monospace" id="<?= e($fid) ?>" name="var[<?= e($sid) ?>]" rows="2" placeholder="<?= e(Configuration::display($def, $v['value'])) ?>"<?= $can ? '' : ' disabled' ?>><?= e($cur) ?></textarea>
          <?php else: ?>
          <input class="form-control form-control-sm" id="<?= e($fid) ?>" name="var[<?= e($sid) ?>]" value="<?= e($cur) ?>" placeholder="<?= e(Configuration::display($def, $v['value'])) ?>"<?= $def['type'] === 'int' ? ' type="number" min="' . e($v['variable']['min'] ?? $def['min']) . '" max="' . e($v['variable']['max'] ?? $def['max']) . '"' : '' ?><?= $can ? '' : ' disabled' ?>>
          <?php endif; ?></div>
        <?php endforeach; ?>
        <?php if ($can): ?><button class="btn btn-sm btn-primary mt-2" type="submit">Save values</button><?php endif; ?>
      </form>
      <?php endif; ?>
    </div></div>

    <?php if ($can): ?>
    <form method="post" action="/configuration/standard-assignments/<?= e($a['id']) ?>/delete"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-danger" type="submit" data-confirm="Remove this assignment? LinTune takes its settings out at each system's next check-in.">Remove the assignment</button></form>
    <?php endif; ?>
  </div>
</div>
