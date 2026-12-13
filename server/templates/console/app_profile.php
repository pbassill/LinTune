<?php use LinTune\Console\Ui; use LinTune\Domain\AppConfig;
$can = $auth->can('config.manage');
$dis = $can ? '' : ' disabled';
$scope = fn(array $a) => match ($a['target_type']) { 'tenant' => 'every system', 'group' => 'group ' . ($a['target_name'] ?? '?'), default => 'system ' . ($a['target_name'] ?? '?') };
$rows = array_values($items);
if ($can) {
    $rows[] = ['target' => array_key_first($def['targets']), 'kind' => AppConfig::structured(reset($def['targets'])) ? 'set' : 'file', 'new' => true];
}
$valueText = fn($v) => is_string($v) ? $v : json_encode($v, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE); ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/app-config">Application configuration</a></li><li class="breadcrumb-item active" aria-current="page"><?= e($p['name']) ?></li></ol></nav>
<h1 class="h3 mb-1"><?= e($p['name']) ?> <span class="badge text-bg-secondary align-middle">revision <?= e($p['revision']) ?></span></h1>
<p class="lt-lede"><?= e($def['title']) ?>. <?= $p['description'] !== '' ? e($p['description']) : '' ?></p>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
<div class="row g-4">
  <div class="col-xl-8">
    <details class="card mb-3"><summary class="card-header">How <?= e($def['title']) ?> is configured</summary><div class="card-body small">
      <p><?= e($def['description']) ?></p>
      <?php if (!empty($def['check'])): ?><p>Every change is checked with <span class="font-monospace"><?= e(implode(' ', $def['check'])) ?></span> before the application is told; if the check refuses, the files are put back.</p><?php endif; ?>
      <ul class="ps-3"><?php foreach ($def['targets'] as $t): ?><li><strong><?= e($t['title']) ?></strong>: <span class="font-monospace"><?= e(AppConfig::describeTarget($t)) ?></span><?= $t['hint'] !== '' ? '<div class="text-body-secondary">' . e($t['hint']) . '</div>' : '' ?></li><?php endforeach; ?></ul>
      <p class="mb-1">A key is written as its parts separated by <span class="font-monospace">/</span>, such as <span class="font-monospace">PHP / expose_php</span>. A value is JSON where the file holds JSON, YAML or TOML, and text otherwise.</p>
      <p class="mb-0">Templates are logic-less: <span class="font-monospace">{{var.name}}</span>, <span class="font-monospace">{{fact.hostname}}</span> and <span class="font-monospace">{{secret.name}}</span> put in a value; <span class="font-monospace">{{#var.list}}…{{/var.list}}</span> repeats for each entry, with <span class="font-monospace">{{.}}</span> or <span class="font-monospace">{{field}}</span> inside; <span class="font-monospace">{{^var.name}}…{{/var.name}}</span> applies when it is not set. Facts: <?= e(implode(', ', array_keys(AppConfig::FACTS))) ?>.</p>
    </div></details>
    <form method="post" action="/app-config/<?= e($p['id']) ?>"><?= Ui::csrf($csrf) ?>
      <?php foreach ($rows as $i => $it): $n = $i + 1; $f = 'it' . $n; $isNew = !empty($it['new']); ?>
      <fieldset class="card mb-2"><legend class="card-header h6 mb-0 w-100"><?= $isNew ? 'Add an item' : 'Item ' . $n ?></legend><div class="card-body">
        <div class="row g-2">
          <div class="col-md-4"><label class="form-label" for="<?= $f ?>-target">Where</label><select class="form-select form-select-sm" id="<?= $f ?>-target" name="item[<?= $n ?>][target]"<?= $dis ?>>
            <?php foreach ($def['targets'] as $t): ?><option value="<?= e($t['id']) ?>"<?= ($it['target'] ?? '') === $t['id'] ? ' selected' : '' ?>><?= e($t['title']) ?></option><?php endforeach; ?></select></div>
          <div class="col-md-3"><label class="form-label" for="<?= $f ?>-kind">What</label><select class="form-select form-select-sm" id="<?= $f ?>-kind" name="item[<?= $n ?>][kind]"<?= $dis ?>>
            <?php foreach (AppConfig::KINDS as $k => $label): ?><option value="<?= e($k) ?>"<?= ($it['kind'] ?? '') === $k ? ' selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?></select></div>
          <div class="col-md-5"><label class="form-label" for="<?= $f ?>-key">Key, or file name in a directory</label>
            <?php if (($it['kind'] ?? '') === 'set'): ?>
            <input class="form-control form-control-sm font-monospace" id="<?= $f ?>-key" name="item[<?= $n ?>][key]" value="<?= e(AppConfig::keyText((array) ($it['key'] ?? []))) ?>"<?= $dis ?>><input type="hidden" name="item[<?= $n ?>][name]" value="">
            <?php else: ?>
            <input class="form-control form-control-sm font-monospace" id="<?= $f ?>-key" name="item[<?= $n ?>][name]" value="<?= e($it['name'] ?? '') ?>"<?= $dis ?>><input type="hidden" name="item[<?= $n ?>][key]" value="">
            <?php endif; ?></div>
        </div>
        <?php if (($it['kind'] ?? '') === 'set' || $isNew): ?>
        <div class="row g-2 mt-1 align-items-end">
          <div class="col-md-9"><label class="form-label" for="<?= $f ?>-value">Value</label><input class="form-control form-control-sm font-monospace" id="<?= $f ?>-value" name="item[<?= $n ?>][value]" value="<?= e(isset($it['value']) ? $valueText($it['value']) : '') ?>"<?= $dis ?>></div>
          <div class="col-md-3"><div class="form-check"><input class="form-check-input" type="checkbox" id="<?= $f ?>-remove" name="item[<?= $n ?>][remove]" value="1"<?= !empty($it['remove']) ? ' checked' : '' ?><?= $dis ?>><label class="form-check-label small" for="<?= $f ?>-remove">Remove the key instead</label></div></div>
        </div>
        <?php endif; ?>
        <?php if (($it['kind'] ?? '') !== 'set' || $isNew): ?>
        <div class="mt-2"><label class="form-label" for="<?= $f ?>-content">Content</label><textarea class="form-control form-control-sm font-monospace" id="<?= $f ?>-content" name="item[<?= $n ?>][content]" rows="<?= max(3, min(16, substr_count((string) ($it['content'] ?? ''), "\n") + 2)) ?>"<?= $dis ?>><?= e($it['content'] ?? '') ?></textarea>
          <?php if ($isNew): ?><div class="form-text">For a key, give the key and its value; for a file, the file name (in a directory) and its content.</div><?php endif; ?></div>
        <?php endif; ?>
        <?php if (!$isNew && $can): ?><div class="form-check mt-2"><input class="form-check-input" type="checkbox" id="<?= $f ?>-delete" name="item[<?= $n ?>][delete]" value="1"><label class="form-check-label small" for="<?= $f ?>-delete">Delete this item</label></div><?php endif; ?>
      </div></fieldset>
      <?php endforeach; ?>
      <?php if ($items === [] && !$can): ?><p class="text-body-secondary">This profile has no items yet.</p><?php endif; ?>
      <?php if ($can): ?>
      <div class="card mt-3"><div class="card-body">
        <div class="row g-2 mb-2">
          <div class="col-md-4"><label class="form-label" for="name">Name</label><input class="form-control" id="name" name="name" value="<?= e($p['name']) ?>" maxlength="80" required></div>
          <div class="col-md-8"><label class="form-label" for="note">What changed, and why</label><input class="form-control" id="note" name="note" maxlength="500"></div>
        </div>
        <div class="mb-3"><label class="form-label" for="description">Description</label><input class="form-control" id="description" name="description" value="<?= e($p['description']) ?>" maxlength="500"></div>
        <button class="btn btn-primary" type="submit">Save as revision <?= e((int) $p['revision'] + 1) ?></button>
      </div></div>
      <?php endif; ?>
    </form>
  </div>

  <div class="col-xl-4">
    <div class="card mb-3" id="assignments"><div class="card-header">Assignments</div><ul class="list-group list-group-flush">
      <?php foreach ($assignments as $a): $ex = json_decode((string) $a['exclusions'], true) ?: []; ?>
      <li class="list-group-item d-flex justify-content-between align-items-center gap-2"><span><?= e(ucfirst($scope($a))) ?> <span class="badge <?= $a['mode'] === 'enforce' ? 'text-bg-primary' : 'text-bg-secondary' ?>"><?= e($a['mode']) ?></span><?= $ex ? '<div class="small text-body-secondary">except ' . count($ex) . ' ' . (count($ex) === 1 ? 'group' : 'groups') . '</div>' : '' ?></span>
        <?php if ($can): ?><form method="post" action="/app-assignments/<?= e($a['id']) ?>/delete"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-danger" type="submit" data-confirm="Remove this assignment? LinTune takes its files and keys out at each system's next check-in.">Remove</button></form><?php endif; ?></li>
      <?php endforeach; ?>
      <?php if ($assignments === []): ?><li class="list-group-item text-body-secondary">Not assigned anywhere yet.</li><?php endif; ?>
    </ul>
    <?php if ($can): ?><div class="card-body border-top">
      <form method="post" action="/app-config/<?= e($p['id']) ?>/assignments"><?= Ui::csrf($csrf) ?>
        <div class="mb-2"><label class="form-label" for="target_type">To</label><select class="form-select" id="target_type" name="target_type"><option value="group">A system group</option><option value="system">One system</option><option value="tenant">Every system</option></select></div>
        <div class="mb-2"><label class="form-label" for="group_id">Group</label><select class="form-select" id="group_id" name="group_id"><?php foreach ($groups as $g): ?><option value="<?= e($g['id']) ?>"><?= e($g['name']) ?></option><?php endforeach; ?></select></div>
        <div class="mb-2"><label class="form-label" for="system_id">System</label><select class="form-select" id="system_id" name="system_id"><option value="">—</option><?php foreach ($systems as $s): if ($s['status'] !== 'active') { continue; } ?><option value="<?= e($s['id']) ?>"><?= e($s['hostname'] ?: $s['id']) ?></option><?php endforeach; ?></select></div>
        <div class="mb-2"><label class="form-label" for="mode">Mode</label><select class="form-select" id="mode" name="mode"><option value="audit">Audit: report, change nothing</option><option value="enforce">Enforce</option></select></div>
        <div class="mb-3"><label class="form-label" for="exclusions">Except systems in</label><select class="form-select" id="exclusions" name="exclusions[]" multiple size="3"><?php foreach ($groups as $g): ?><option value="<?= e($g['id']) ?>"><?= e($g['name']) ?></option><?php endforeach; ?></select></div>
        <button class="btn btn-primary" type="submit">Assign</button>
      </form>
    </div><?php endif; ?></div>

    <div class="card mb-3"><div class="card-header">Revisions</div><ul class="list-group list-group-flush small">
      <?php foreach ($revisions as $r): ?>
      <li class="list-group-item"><div class="d-flex justify-content-between gap-2"><span><strong><?= e($r['revision']) ?></strong> · <?= e($r['n']) ?> items · <?= e($r['author']) ?>, <?= Ui::time($r['created_at']) ?></span>
        <?php if ($can && (int) $r['revision'] !== (int) $p['revision']): ?><form method="post" action="/app-config/<?= e($p['id']) ?>/revert/<?= e($r['revision']) ?>"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-secondary" type="submit" data-confirm="Return the profile to revision <?= e($r['revision']) ?>, as a new revision?">Revert to this</button></form><?php elseif ((int) $r['revision'] === (int) $p['revision']): ?><span class="badge text-bg-success">in force</span><?php endif; ?></div>
        <?= $r['note'] !== '' ? '<div class="text-body-secondary">' . e($r['note']) . '</div>' : '' ?></li>
      <?php endforeach; ?>
    </ul></div>
    <?php if ($can): ?>
    <form method="post" action="/app-config/<?= e($p['id']) ?>/delete"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-danger" type="submit" data-confirm="Delete this profile? LinTune takes its files and keys out at each system's next check-in.">Delete the profile</button></form>
    <?php endif; ?>
  </div>
</div>
