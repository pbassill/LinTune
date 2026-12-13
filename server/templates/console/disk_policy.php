<?php use LinTune\Console\Ui; $can = $auth->can('config.manage'); ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/disk-encryption">Disk encryption</a></li><li class="breadcrumb-item active" aria-current="page"><?= e($p['name']) ?></li></ol></nav>
<h1 class="h3 mb-1"><?= e($p['name']) ?></h1>
<?php if ($p['description'] !== ''): ?><p class="lt-lede"><?= e($p['description']) ?></p><?php endif; ?>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
<div class="row g-4">
  <div class="col-xl-7">
    <form method="post" action="/disk-encryption/policies/<?= e($p['id']) ?>"><?= Ui::csrf($csrf) ?>
      <?php require __DIR__ . '/_disk_policy_form.php'; ?>
      <?php if ($can): ?><button class="btn btn-primary" type="submit">Save</button><?php endif; ?>
    </form>
    <?php if ($can): ?>
    <form class="mt-4" method="post" action="/disk-encryption/policies/<?= e($p['id']) ?>/delete"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-danger" type="submit" data-confirm="Delete this policy? Systems keep their volumes, key slots and recovery keys as they are.">Delete the policy</button></form>
    <?php endif; ?>
  </div>
  <div class="col-xl-5">
    <div class="card" id="assignments"><div class="card-header">Assignments</div><ul class="list-group list-group-flush">
      <?php foreach ($assignments as $a): ?>
      <li class="list-group-item d-flex justify-content-between align-items-center gap-2"><span><?= e($a['target_type'] === 'tenant' ? 'Every system' : ucfirst($a['target_type']) . ' ' . $a['target_name']) ?></span>
        <?php if ($can): ?><form method="post" action="/disk-assignments/<?= e($a['id']) ?>/delete"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-danger" type="submit">Remove</button></form><?php endif; ?></li>
      <?php endforeach; ?>
      <?php if ($assignments === []): ?><li class="list-group-item text-body-secondary">Not assigned anywhere yet.</li><?php endif; ?>
    </ul>
    <?php if ($can): ?><div class="card-body border-top">
      <form method="post" action="/disk-encryption/policies/<?= e($p['id']) ?>/assignments"><?= Ui::csrf($csrf) ?>
        <div class="mb-2"><label class="form-label" for="target_type">To</label><select class="form-select" id="target_type" name="target_type"><option value="group">A system group</option><option value="system">One system</option><option value="tenant">Every system</option></select></div>
        <div class="mb-2"><label class="form-label" for="group_id">Group</label><select class="form-select" id="group_id" name="group_id"><?php foreach ($groups as $g): ?><option value="<?= e($g['id']) ?>"><?= e($g['name']) ?></option><?php endforeach; ?></select></div>
        <div class="mb-3"><label class="form-label" for="system_id">System</label><select class="form-select" id="system_id" name="system_id"><option value="">—</option><?php foreach ($systems as $s): if ($s['status'] !== 'active') { continue; } ?><option value="<?= e($s['id']) ?>"><?= e($s['hostname'] ?: $s['id']) ?></option><?php endforeach; ?></select></div>
        <button class="btn btn-primary" type="submit">Assign</button>
      </form>
    </div><?php endif; ?></div>
  </div>
</div>
