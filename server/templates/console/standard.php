<?php use LinTune\Console\Ui; use LinTune\Domain\Configuration; use LinTune\Domain\Standards;
$cat = Configuration::catalogue();
$can = $auth->can('config.manage');
$scope = fn(array $a) => match ($a['target_type']) { 'tenant' => 'every system', 'group' => 'group ' . ($a['target_name'] ?? '?'), default => 'system ' . ($a['target_name'] ?? '?') };
// One row per setting, with its value for each variant.
$rows = [];
$controls = [];
$manual = [];
foreach ($variants as $variant => $x) {
    $controls += $x['controls'];
    foreach ($x['settings'] as $sid => $s) {
        $rows[$s['control']][$sid] ??= $s + ['values' => []];
        $rows[$s['control']][$sid]['values'][$variant] = $s['value'];
    }
    foreach ($x['manual'] as $m) {
        $manual[$m['control'] . '|' . $m['title']] = $m;
    }
}
$show = fn(string $sid, $v) => $v === null ? '—' : mb_strimwidth(Configuration::display($cat[$sid], $v), 0, 60, '…'); ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/configuration/standards">Standard configurations</a></li><li class="breadcrumb-item active" aria-current="page"><?= e($std['name']) ?></li></ol></nav>
<h1 class="h3 mb-1"><?= e($std['name']) ?> <span class="badge text-bg-secondary align-middle">version <?= e($version['version']) ?></span></h1>
<p class="lt-lede mb-1"><?= e($std['description']) ?></p>
<p class="small text-body-secondary">Follows <?= e($version['follows']) ?>. Released <?= e($version['released']) ?>.<?= isset($version['includes']) ? ' Contains ' . e(Standards::get($version['includes']['standard'])['name']) . ' and adds to it.' : '' ?></p>
<?php if (isset($std['notice'])): ?><p class="small border-start border-3 ps-2"><?= e($std['notice']) ?></p><?php endif; ?>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>

<div class="row g-4">
  <div class="col-xl-8">
    <?php foreach ($controls as $cid => $title): if (!isset($rows[$cid])) { continue; } ?>
    <details class="card mb-2" open><summary class="card-header"><?= e($title) ?> <span class="badge text-bg-secondary"><?= count($rows[$cid]) ?></span></summary>
      <div class="table-responsive"><table class="table table-sm align-middle mb-0">
        <thead><tr><th scope="col" class="ps-3">Setting and the requirement it serves</th><th scope="col">Workstation</th><th scope="col" class="pe-3">Server</th></tr></thead><tbody>
        <?php foreach ($rows[$cid] as $sid => $s): ?>
        <tr><td class="ps-3"><?= e($cat[$sid]['title']) ?><?= isset($s['variable']) ? ' <span class="badge text-bg-info">variable</span>' : '' ?><?= $s['from'] !== $std['id'] ? ' <span class="badge text-bg-secondary">from ' . e(Standards::get($s['from'])['name']) . '</span>' : '' ?><?= !empty($cat[$sid]['check_only']) ? ' <span class="badge text-bg-secondary">checked only</span>' : '' ?>
          <div class="small font-monospace text-body-secondary"><?= e($sid) ?></div><div class="small"><?= e($s['ref']) ?></div>
          <?= isset($s['affects']) ? '<div class="small text-warning-emphasis"><i class="fa-solid fa-triangle-exclamation me-1" aria-hidden="true"></i>' . e($s['affects']) . '</div>' : '' ?></td>
        <td class="small font-monospace"><?= e($show($sid, $s['values']['workstation'] ?? null)) ?></td><td class="small font-monospace pe-3"><?= e($show($sid, $s['values']['server'] ?? null)) ?></td></tr>
        <?php endforeach; ?>
      </tbody></table></div></details>
    <?php endforeach; ?>
    <h2 class="h5 mt-4">Requirements assessed elsewhere or by hand</h2>
    <ul class="list-group small">
      <?php foreach ($manual as $m): ?><li class="list-group-item"><strong><?= e($m['title']) ?></strong> <span class="text-body-secondary">(<?= e($controls[$m['control']] ?? $m['control']) ?>)</span><div><?= e($m['how']) ?></div></li><?php endforeach; ?>
    </ul>
  </div>
  <div class="col-xl-4">
    <div class="card mb-3" id="assignments"><div class="card-header">Assignments</div><ul class="list-group list-group-flush">
      <?php foreach ($assignments as $a): ?>
      <li class="list-group-item"><a href="/configuration/standard-assignments/<?= e($a['id']) ?>"><?= e(ucfirst($scope($a))) ?></a> <span class="badge <?= $a['mode'] === 'enforce' ? 'text-bg-primary' : 'text-bg-secondary' ?>"><?= e($a['mode']) ?></span> <span class="small text-body-secondary">version <?= e($a['version']) ?></span>
        <?= $a['exclusion_ids'] ? '<div class="small text-body-secondary">except ' . count($a['exclusion_ids']) . ' ' . (count($a['exclusion_ids']) === 1 ? 'group' : 'groups') . '</div>' : '' ?></li>
      <?php endforeach; ?>
      <?php if ($assignments === []): ?><li class="list-group-item text-body-secondary">Not assigned anywhere yet.</li><?php endif; ?>
    </ul>
    <?php if ($can): ?><div class="card-body border-top">
      <form method="post" action="/configuration/standards/<?= e($std['id']) ?>/assignments"><?= Ui::csrf($csrf) ?>
        <p class="small text-body-secondary">A standard is assigned in audit mode. Each system receives the variant for its class. Enforce it from the readiness view once you have seen what it would change.</p>
        <div class="mb-2"><label class="form-label" for="target_type">To</label><select class="form-select" id="target_type" name="target_type"><option value="group">A system group</option><option value="system">One system</option><option value="tenant">Every system</option></select></div>
        <div class="mb-2"><label class="form-label" for="group_id">Group</label><select class="form-select" id="group_id" name="group_id"><?php foreach ($groups as $g): ?><option value="<?= e($g['id']) ?>"><?= e($g['name']) ?></option><?php endforeach; ?></select></div>
        <div class="mb-2"><label class="form-label" for="system_id">System</label><select class="form-select" id="system_id" name="system_id"><option value="">—</option><?php foreach ($systems as $s): if ($s['status'] !== 'active') { continue; } ?><option value="<?= e($s['id']) ?>"><?= e($s['hostname'] ?: $s['id']) ?></option><?php endforeach; ?></select></div>
        <div class="mb-3"><label class="form-label" for="exclusions">Except systems in</label><select class="form-select" id="exclusions" name="exclusions[]" multiple size="3"><?php foreach ($groups as $g): ?><option value="<?= e($g['id']) ?>"><?= e($g['name']) ?></option><?php endforeach; ?></select></div>
        <button class="btn btn-primary" type="submit">Assign in audit mode</button>
      </form>
    </div><?php endif; ?></div>
  </div>
</div>
