<?php use LinTune\Console\Ui; use LinTune\Domain\Configuration;
$cat = Configuration::catalogue();
$scope = fn(array $a) => match ($a['target_type']) { 'tenant' => 'every system', 'group' => 'group ' . ($a['target_name'] ?? '?'), default => 'system ' . ($a['target_name'] ?? '?') };
$can = $auth->can('config.manage');
$input = function (string $id, array $s, mixed $v) use ($can): string {
    $name = 'val[' . e($id) . ']';
    $fid = 'v-' . e(str_replace('.', '-', $id));
    $dis = $can ? '' : ' disabled';
    $shown = Configuration::display($s, $v);
    switch ($s['type']) {
        case 'bool':
            return '<select class="form-select form-select-sm" id="' . $fid . '" name="' . $name . '"' . $dis . '><option value="true"' . ($v === true ? ' selected' : '') . '>On</option><option value="false"' . ($v === false ? ' selected' : '') . '>Off</option></select>';
        case 'enum':
            $o = '';
            foreach ($s['values'] as $x) {
                $o .= '<option value="' . e($x) . '"' . ($x === $v ? ' selected' : '') . '>' . e($x) . '</option>';
            }
            return '<select class="form-select form-select-sm" id="' . $fid . '" name="' . $name . '"' . $dis . '>' . $o . '</select>';
        case 'int':
            return '<input class="form-control form-control-sm" type="number" id="' . $fid . '" name="' . $name . '" min="' . e($s['min']) . '" max="' . e($s['max']) . '" value="' . e($shown) . '"' . $dis . '>';
        case 'string':
            return '<input class="form-control form-control-sm font-monospace" id="' . $fid . '" name="' . $name . '" value="' . e($shown) . '"' . $dis . '>';
    }
    $rows = $s['type'] === 'text' ? 3 : max(2, min(8, substr_count($shown, "\n") + 2));
    $ph = $s['type'] === 'rules' ? ' placeholder="tcp 22 from 10.20.0.0/16 # administration over SSH"' : '';
    return '<textarea class="form-control form-control-sm font-monospace" id="' . $fid . '" name="' . $name . '" rows="' . $rows . '"' . $ph . $dis . '>' . e($shown) . '</textarea>';
}; ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/configuration">Configuration</a></li><li class="breadcrumb-item active" aria-current="page"><?= e($p['name']) ?></li></ol></nav>
<h1 class="h3 mb-1"><?= e($p['name']) ?> <span class="badge text-bg-secondary align-middle">revision <?= e($p['revision']) ?></span></h1>
<?php if ($p['description'] !== ''): ?><p class="lt-lede"><?= e($p['description']) ?></p><?php endif; ?>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>

<?php if ($simulation !== null): $t = $simulation['totals']; ?>
<div class="card border-info mb-4" id="simulation"><div class="card-header">Simulation<?= isset($simulation['assignment']) ? ' of the assignment' : ' of the proposed revision' ?>: nothing has been sent</div><div class="card-body">
  <p class="mb-2"><?= $t['systems'] === 0 ? 'No system would be affected.' : e($t['changes']) . ' ' . ($t['changes'] == 1 ? 'setting' : 'settings') . ' on ' . e($t['systems']) . ' ' . ($t['systems'] == 1 ? 'system' : 'systems') . ' would be affected: ' . e($t['enforce']) . ' would be changed' . ($t['conflicts'] ? ', with ' . e($t['conflicts']) . ' in conflict with another profile' : '') . '.' ?></p>
  <?php if ($simulation['systems'] !== []): ?>
  <div class="table-responsive lt-scroll"><table class="table table-sm align-middle mb-0">
    <thead><tr><th scope="col">System</th><th scope="col">Setting</th><th scope="col">Value</th><th scope="col">Effect</th></tr></thead><tbody>
    <?php foreach (array_slice($simulation['systems'], 0, 100) as $sys): foreach ($sys['changes'] as $i => $c): $def = $cat[$c['setting']] ?? null; ?>
      <tr><td><?= $i === 0 ? e($sys['hostname'] ?: $sys['id']) : '' ?></td><td><?= e($def['title'] ?? $c['setting']) ?><div class="small font-monospace text-body-secondary"><?= e($c['setting']) ?></div></td>
      <td class="small font-monospace"><?= $c['value'] === null ? '<em>withdrawn</em>' : e(mb_strimwidth(Configuration::display($def, $c['value']), 0, 80, '…')) ?></td>
      <td class="small"><?= e($c['what']) ?><?= $c['mode'] === 'audit' ? ' (audit)' : '' ?><?= !empty($c['conflict']) ? ' <span class="badge text-bg-warning">conflict</span>' : '' ?></td></tr>
    <?php endforeach; endforeach; ?>
    </tbody></table></div>
  <?php endif; ?>
</div></div>
<?php endif; ?>

<div class="row g-4">
  <div class="col-xl-8">
    <form method="post" action="/configuration/profiles/<?= e($p['id']) ?>"><?= Ui::csrf($csrf) ?>
      <p class="small text-body-secondary">Tick each setting the profile sets. Settings marked <span class="badge text-bg-info">kept after a check-in</span> are reversed on any system that cannot reach the server once they are applied.</p>
      <?php foreach ($domains as $domain => $settings): $n = count(array_intersect_key($values, $settings)); ?>
      <details class="card mb-2"<?= $n > 0 ? ' open' : '' ?>><summary class="card-header"><?= e(Configuration::DOMAINS[$domain] ?? $domain) ?> <span class="badge text-bg-secondary"><?= $n ?> of <?= count($settings) ?></span></summary>
        <div class="card-body p-0"><table class="table table-sm align-middle mb-0"><tbody>
        <?php foreach ($settings as $id => $s): $on = array_key_exists($id, $values); $v = $on ? $values[$id] : $s['default']; $fid = 'i-' . str_replace('.', '-', $id); ?>
          <tr><td class="ps-3 lt-check"><input class="form-check-input" type="checkbox" name="inc[<?= e($id) ?>]" value="1" id="<?= e($fid) ?>" aria-label="Set <?= e($s['title']) ?>"<?= $on ? ' checked' : '' ?><?= $can ? '' : ' disabled' ?>></td>
          <td><label class="form-label mb-0" for="<?= e($fid) ?>"><?= e($s['title']) ?></label><?= !empty($s['connectivity']) ? ' <span class="badge text-bg-info">kept after a check-in</span>' : '' ?><?= !empty($s['check_only']) ? ' <span class="badge text-bg-secondary">checked only</span>' : '' ?>
            <div class="small text-body-secondary"><?= e($s['description']) ?></div>
            <?= !empty($s['function']) ? '<div class="small text-warning-emphasis"><i class="fa-solid fa-triangle-exclamation me-1" aria-hidden="true"></i>' . e($s['function']) . '</div>' : '' ?></td>
          <td class="lt-value pe-3"><?= $input($id, $s, $v) ?></td></tr>
        <?php endforeach; ?>
        </tbody></table></div></details>
      <?php endforeach; ?>
      <?php if ($can): ?>
      <div class="card mt-3"><div class="card-body">
        <div class="row g-2 mb-2">
          <div class="col-md-4"><label class="form-label" for="name">Name</label><input class="form-control" id="name" name="name" value="<?= e($p['name']) ?>" maxlength="80" required></div>
          <div class="col-md-8"><label class="form-label" for="note">What changed, and why</label><input class="form-control" id="note" name="note" maxlength="500"></div>
        </div>
        <div class="mb-3"><label class="form-label" for="description">Description</label><input class="form-control" id="description" name="description" value="<?= e($p['description']) ?>" maxlength="500"></div>
        <button class="btn btn-outline-primary" type="submit" name="action" value="simulate">Simulate</button>
        <button class="btn btn-primary" type="submit" name="action" value="save">Save as revision <?= e((int) $p['revision'] + 1) ?></button>
        <?php if ($proposed): ?><span class="small text-body-secondary ms-2">The values shown are those simulated; nothing has been saved.</span><?php endif; ?>
      </div></div>
      <?php endif; ?>
    </form>
  </div>

  <div class="col-xl-4">
    <div class="card mb-3" id="assignments"><div class="card-header">Assignments</div><ul class="list-group list-group-flush">
      <?php foreach ($assignments as $a): $ex = json_decode((string) $a['exclusions'], true) ?: []; ?>
      <li class="list-group-item d-flex justify-content-between align-items-center gap-2"><span><?= e(ucfirst($scope($a))) ?> <span class="badge <?= $a['mode'] === 'enforce' ? 'text-bg-primary' : 'text-bg-secondary' ?>"><?= e($a['mode']) ?></span><?= $ex ? '<div class="small text-body-secondary">except ' . count($ex) . ' ' . (count($ex) === 1 ? 'group' : 'groups') . '</div>' : '' ?></span>
        <?php if ($can): ?><form method="post" action="/config-assignments/<?= e($a['id']) ?>/delete"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-danger" type="submit" data-confirm="Remove this assignment? LinTune takes its settings out at each system's next check-in.">Remove</button></form><?php endif; ?></li>
      <?php endforeach; ?>
      <?php if ($assignments === []): ?><li class="list-group-item text-body-secondary">Not assigned anywhere yet.</li><?php endif; ?>
    </ul>
    <?php if ($can): ?><div class="card-body border-top">
      <form method="post" action="/configuration/profiles/<?= e($p['id']) ?>/assignments"><?= Ui::csrf($csrf) ?>
        <div class="mb-2"><label class="form-label" for="target_type">To</label><select class="form-select" id="target_type" name="target_type"><option value="group">A system group</option><option value="system">One system</option><option value="tenant">Every system</option></select></div>
        <div class="mb-2"><label class="form-label" for="group_id">Group</label><select class="form-select" id="group_id" name="group_id"><?php foreach ($groups as $g): ?><option value="<?= e($g['id']) ?>"><?= e($g['name']) ?></option><?php endforeach; ?></select></div>
        <div class="mb-2"><label class="form-label" for="system_id">System</label><select class="form-select" id="system_id" name="system_id"><option value="">—</option><?php foreach ($systems as $s): if ($s['status'] !== 'active') { continue; } ?><option value="<?= e($s['id']) ?>"><?= e($s['hostname'] ?: $s['id']) ?></option><?php endforeach; ?></select></div>
        <div class="mb-2"><label class="form-label" for="mode">Mode</label><select class="form-select" id="mode" name="mode"><option value="audit">Audit: report, change nothing</option><option value="enforce">Enforce</option></select></div>
        <div class="mb-3"><label class="form-label" for="exclusions">Except systems in</label><select class="form-select" id="exclusions" name="exclusions[]" multiple size="3"><?php foreach ($groups as $g): ?><option value="<?= e($g['id']) ?>"><?= e($g['name']) ?></option><?php endforeach; ?></select></div>
        <button class="btn btn-outline-primary" type="submit" name="action" value="simulate">Simulate</button>
        <button class="btn btn-primary" type="submit" name="action" value="assign">Assign</button>
      </form>
    </div><?php endif; ?></div>

    <div class="card mb-3"><div class="card-header">Revisions</div><ul class="list-group list-group-flush small">
      <?php foreach ($revisions as $r): ?>
      <li class="list-group-item"><div class="d-flex justify-content-between gap-2"><span><strong><?= e($r['revision']) ?></strong> · <?= e($r['n']) ?> settings · <?= e($r['author']) ?>, <?= Ui::time($r['created_at']) ?></span>
        <?php if ($can && (int) $r['revision'] !== (int) $p['revision']): ?><form method="post" action="/configuration/profiles/<?= e($p['id']) ?>/revert/<?= e($r['revision']) ?>"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-secondary" type="submit" data-confirm="Return the profile to revision <?= e($r['revision']) ?>, as a new revision?">Revert to this</button></form><?php elseif ((int) $r['revision'] === (int) $p['revision']): ?><span class="badge text-bg-success">in force</span><?php endif; ?></div>
        <?= $r['note'] !== '' ? '<div class="text-body-secondary">' . e($r['note']) . '</div>' : '' ?></li>
      <?php endforeach; ?>
    </ul></div>

    <?php if ($can): ?>
    <form method="post" action="/configuration/profiles/<?= e($p['id']) ?>/delete"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-danger" type="submit" data-confirm="Delete this profile? LinTune takes its settings out at each system's next check-in.">Delete the profile</button></form>
    <?php endif; ?>
  </div>
</div>
