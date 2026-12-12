<?php use LinTune\Console\Ui; use LinTune\Domain\Patching; ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/patching">Patching</a></li><li class="breadcrumb-item active" aria-current="page"><?= e($p['name']) ?></li></ol></nav>
<h1 class="h3 mb-1"><?= e($p['name']) ?> <span class="badge text-bg-light align-middle"><?= e(Patching::STAGES[$p['stage']]) ?></span></h1>
<p class="lt-lede"><?= e($p['description'] ?: 'A patching policy.') ?></p>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
<div class="row g-4">
  <div class="col-xl-7">
    <h2 class="h5">Where it applies</h2>
    <p class="small">A system patches under one policy: the one assigned to it, else its highest-priority group’s, else every system’s.</p>
    <ul class="list-group mb-3"><?php foreach ($assignments as $a): ?>
      <li class="list-group-item d-flex justify-content-between align-items-center"><span><?= e($a['target_type'] === 'tenant' ? 'Every system' : ($a['target_type'] === 'group' ? 'Group ' : 'System ') . $a['target_name']) ?></span>
      <?php if ($auth->can('apps.manage')): ?><form method="post" action="/patch-assignments/<?= e($a['id']) ?>/delete"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-danger" type="submit">Remove</button></form><?php endif; ?></li>
    <?php endforeach; ?><?php if ($assignments === []): ?><li class="list-group-item text-body-secondary">Not assigned yet.</li><?php endif; ?></ul>
    <?php if ($auth->can('apps.manage')): ?>
    <form class="card card-body" method="post" action="/patching/policies/<?= e($p['id']) ?>/assignments"><?= Ui::csrf($csrf) ?>
      <div class="row g-2 mb-2">
        <div class="col-md-4"><label class="form-label" for="target_type">To</label><select class="form-select" id="target_type" name="target_type"><option value="group">A system group</option><option value="system">One system</option><option value="tenant">Every system</option></select></div>
        <div class="col-md-4"><label class="form-label" for="group_id">Group</label><select class="form-select" id="group_id" name="group_id"><?php foreach ($groups as $g): ?><option value="<?= e($g['id']) ?>"><?= e($g['name']) ?></option><?php endforeach; ?></select></div>
        <div class="col-md-4"><label class="form-label" for="system_id">System</label><select class="form-select" id="system_id" name="system_id"><option value="">—</option><?php foreach ($systems as $s): if ($s['status'] !== 'active') { continue; } ?><option value="<?= e($s['id']) ?>"><?= e($s['hostname'] ?: $s['id']) ?></option><?php endforeach; ?></select></div>
      </div>
      <div class="mb-2"><label class="form-label" for="exclusions">Except systems in</label><select class="form-select" id="exclusions" name="exclusions[]" multiple size="3"><?php foreach ($groups as $g): ?><option value="<?= e($g['id']) ?>"><?= e($g['name']) ?></option><?php endforeach; ?></select></div>
      <div><button class="btn btn-primary" type="submit">Assign</button></div>
    </form>
    <?php endif; ?>
  </div>
  <div class="col-xl-5">
    <div class="card"><div class="card-header">The policy</div><div class="card-body">
      <?php if ($auth->can('apps.manage')): ?>
      <form method="post" action="/patching/policies/<?= e($p['id']) ?>"><?= Ui::csrf($csrf) ?>
        <?php $pf = $p; require __DIR__ . '/_patch_form.php'; ?>
        <button class="btn btn-outline-primary" type="submit">Save</button>
      </form>
      <form class="mt-3" method="post" action="/patching/policies/<?= e($p['id']) ?>/delete"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-danger" type="submit" data-confirm="Remove this policy? Systems under it stop patching through LinTune.">Remove the policy</button></form>
      <?php endif; ?>
    </div></div>
  </div>
</div>
