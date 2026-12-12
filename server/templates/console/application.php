<?php use LinTune\Console\Ui; use LinTune\Domain\Applications; ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/applications">Applications</a></li><li class="breadcrumb-item active" aria-current="page"><?= e($a['name']) ?></li></ol></nav>
<h1 class="h3 mb-1"><?= e($a['name']) ?> <span class="badge text-bg-light align-middle"><?= e(Applications::KINDS[$a['kind']]) ?></span></h1>
<p class="lt-lede"><span class="font-monospace"><?= e($a['package']) ?></span> from <?= $a['kind'] === 'snap' ? 'the Snap Store' : e($a['repository_name'] ?? 'the Ubuntu archive') ?><?= $a['description'] !== '' ? '. ' . e($a['description']) : '' ?></p>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
<?php if ($warning): ?><div class="alert alert-warning" role="alert"><?= e($warning) ?></div><?php endif; ?>
<div class="row g-4">
  <div class="col-xl-8">
    <h2 class="h5" id="assignments">Assignments</h2>
    <p class="small">One to a single system outranks one to a group, which outranks one to every system. Between groups, the higher priority wins; an exclusion always wins. In audit mode, systems report what they would change and change nothing.</p>
    <div class="table-responsive"><table class="table align-middle">
      <thead><tr><th scope="col">Target</th><th scope="col">Intent</th><th scope="col">Excluding</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
      <tbody>
      <?php foreach ($assignments as $x): ?>
        <tr><td><?= e($x['target_type'] === 'tenant' ? 'Every system' : ($x['target_type'] === 'group' ? 'Group ' : 'System ') . $x['target_name']) ?><?= $x['target_type'] === 'group' ? ' <span class="small text-body-secondary">(priority ' . e($x['group_priority']) . ')</span>' : '' ?></td>
        <td><?= Ui::intent($x['intent'], $x['mode']) ?><?php if ($x['rollout'] === 'staged'): ?>
          <div class="small mt-1"><span class="badge <?= match ($x['rollout_state']) { 'released' => 'text-bg-success', 'halted' => 'text-bg-danger', default => 'text-bg-info' } ?>"><?= e(match ($x['rollout_state']) { 'released' => 'released', 'halted' => 'halted', default => 'pilot ring' }) ?></span>
          <span class="text-body-secondary"><?= e($x['rollout_detail'] ?? 'staged: pilot systems first, then the rest in their windows') ?></span></div><?php endif; ?></td>
        <td class="small"><?= e(implode(', ', $x['exclusion_names'])) ?: '—' ?></td>
        <td class="text-end"><?php if ($auth->can('apps.manage')): ?><div class="d-flex gap-1 justify-content-end">
          <?php if ($x['rollout'] === 'staged' && $x['rollout_state'] !== 'released'): ?><form method="post" action="/assignments/<?= e($x['id']) ?>/release"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-success" type="submit">Release</button></form><?php endif; ?>
          <?php if ($x['rollout'] === 'staged' && $x['rollout_state'] !== 'halted'): ?><form method="post" action="/assignments/<?= e($x['id']) ?>/halt"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-warning" type="submit">Halt</button></form><?php endif; ?>
          <form method="post" action="/assignments/<?= e($x['id']) ?>/delete"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-danger" type="submit" data-confirm="Remove this assignment?">Remove</button></form></div><?php endif; ?></td></tr>
      <?php endforeach; ?>
      <?php if ($assignments === []): ?><tr><td colspan="4" class="text-body-secondary">Not assigned anywhere yet.</td></tr><?php endif; ?>
      </tbody>
    </table></div>
    <?php if ($auth->can('apps.manage')): ?>
    <div class="card mt-3"><div class="card-header">Assign</div><div class="card-body">
      <form method="post" action="/applications/<?= e($a['id']) ?>/assignments"><?= Ui::csrf($csrf) ?>
        <div class="row g-2 mb-2">
          <div class="col-md-4"><label class="form-label" for="target_type">To</label><select class="form-select" id="target_type" name="target_type"><option value="group">A system group</option><option value="system">One system</option><option value="tenant">Every system</option></select></div>
          <div class="col-md-4"><label class="form-label" for="group_id">Group</label><select class="form-select" id="group_id" name="group_id"><?php foreach ($groups as $g): ?><option value="<?= e($g['id']) ?>"><?= e($g['name']) ?></option><?php endforeach; ?></select></div>
          <div class="col-md-4"><label class="form-label" for="system_id">System</label><select class="form-select" id="system_id" name="system_id"><option value="">—</option><?php foreach ($systems as $s): if ($s['status'] !== 'active') { continue; } ?><option value="<?= e($s['id']) ?>"><?= e($s['hostname'] ?: $s['id']) ?></option><?php endforeach; ?></select></div>
        </div>
        <div class="row g-2 mb-2">
          <div class="col-md-4"><label class="form-label" for="intent">Intent</label><select class="form-select" id="intent" name="intent"><?php foreach (Applications::INTENTS as $k => $v): ?><option value="<?= e($k) ?>"><?= e($v) ?></option><?php endforeach; ?></select></div>
          <div class="col-md-4"><label class="form-label" for="mode">Mode</label><select class="form-select" id="mode" name="mode"><option value="enforce">Enforce</option><option value="audit">Audit first</option></select></div>
          <div class="col-md-4"><label class="form-label" for="rollout">Rollout</label><select class="form-select" id="rollout" name="rollout"><option value="immediate">At each system's next check-in</option><option value="staged">Staged: pilot ring first, then the rest in their windows</option></select></div>
        </div>
        <div class="row g-2 mb-2">
          <div class="col-md-4"><label class="form-label" for="exclusions">Except systems in</label><select class="form-select" id="exclusions" name="exclusions[]" multiple size="3"><?php foreach ($groups as $g): ?><option value="<?= e($g['id']) ?>"><?= e($g['name']) ?></option><?php endforeach; ?></select></div>
        </div>
        <p class="form-text">Available applications appear in the self-service portal for people with an account on a workstation the assignment reaches. A staged rollout applies to required applications: systems patching under a pilot policy install it first, and the rest follow in their maintenance windows once the pilots have it.</p>
        <button class="btn btn-primary" type="submit">Assign</button>
      </form>
    </div></div>
    <?php endif; ?>
  </div>
  <div class="col-xl-4">
    <div class="card"><div class="card-header">Details</div><div class="card-body">
      <?php if ($auth->can('apps.manage')): ?>
      <form method="post" action="/applications/<?= e($a['id']) ?>"><?= Ui::csrf($csrf) ?>
        <div class="mb-2"><label class="form-label" for="name">Name</label><input class="form-control" id="name" name="name" value="<?= e($a['name']) ?>" required maxlength="100"></div>
        <div class="mb-2"><label class="form-label" for="publisher">Publisher</label><input class="form-control" id="publisher" name="publisher" value="<?= e($a['publisher']) ?>" maxlength="100"></div>
        <?php if ($a['kind'] === 'deb'): ?>
        <div class="mb-2"><label class="form-label" for="repository_id">Repository</label><select class="form-select" id="repository_id" name="repository_id"><option value="">The Ubuntu archive</option><?php foreach ($repos as $r): ?><option value="<?= e($r['id']) ?>"<?= $r['id'] === $a['repository_id'] ? ' selected' : '' ?>><?= e($r['name']) ?></option><?php endforeach; ?></select></div>
        <div class="mb-2"><label class="form-label" for="version">Version, to pin</label><input class="form-control font-monospace" id="version" name="version" value="<?= e($a['version']) ?>" maxlength="100" placeholder="any"></div>
        <div class="form-check mb-2"><input class="form-check-input" type="checkbox" name="hold" value="1" id="hold"<?= (int) $a['hold'] ? ' checked' : '' ?>><label class="form-check-label" for="hold">Hold at its installed version</label></div>
        <?php else: ?>
        <div class="mb-2"><label class="form-label" for="channel">Channel</label><input class="form-control font-monospace" id="channel" name="channel" value="<?= e($a['channel']) ?>" maxlength="100" placeholder="latest/stable"></div>
        <div class="form-check mb-2"><input class="form-check-input" type="checkbox" name="classic" value="1" id="classic"<?= (int) $a['classic'] ? ' checked' : '' ?>><label class="form-check-label" for="classic">Classic confinement</label></div>
        <?php endif; ?>
        <div class="mb-3"><label class="form-label" for="description">Description</label><textarea class="form-control" id="description" name="description" rows="2" maxlength="500"><?= e($a['description']) ?></textarea></div>
        <button class="btn btn-outline-primary" type="submit">Save</button>
      </form>
      <form class="mt-3" method="post" action="/applications/<?= e($a['id']) ?>/delete"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-danger" type="submit" data-confirm="Remove this application from the catalogue?">Remove from the catalogue</button></form>
      <?php else: ?>
      <dl class="small mb-0"><dt>Version</dt><dd><?= e($a['version'] ?: 'any') ?></dd></dl>
      <?php endif; ?>
    </div></div>
  </div>
</div>
