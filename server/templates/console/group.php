<?php use LinTune\Console\Ui; ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/groups">Groups</a></li><li class="breadcrumb-item active" aria-current="page"><?= e($g['name']) ?></li></ol></nav>
<div class="d-flex flex-wrap justify-content-between align-items-start gap-2 mb-3">
  <div><h1 class="h3 mb-1"><?= e($g['name']) ?></h1><p class="text-body-secondary mb-0"><?= e($g['description']) ?></p></div>
  <?php if ($g['kind'] === 'static' && $auth->can('groups.manage')): ?>
  <form method="post" action="/groups/<?= e($g['id']) ?>/delete"><?= Ui::csrf($csrf) ?>
    <button class="btn btn-outline-danger" type="submit" data-confirm="Delete the group “<?= e($g['name']) ?>”? Its systems stay managed."><i class="fa-solid fa-trash me-1" aria-hidden="true"></i>Delete group</button></form>
  <?php endif; ?>
</div>
<?php if ($g['kind'] === 'static'): ?><p class="small">Add systems to this group from each system's page.</p><?php endif; ?>
<div class="table-responsive"><table class="table table-hover align-middle">
  <thead><tr><th scope="col"></th><th scope="col">Hostname</th><th scope="col">Operating system</th><th scope="col">Presence</th><th scope="col">Last seen</th></tr></thead>
  <tbody>
  <?php if (!$members): ?><tr><td colspan="5" class="text-body-secondary">No systems in this group.</td></tr><?php endif; ?>
  <?php foreach ($members as $s): ?>
    <tr><td><?= Ui::classIcon($s['class']) ?></td><td><a href="/systems/<?= e($s['id']) ?>"><?= e($s['hostname'] ?: '(unnamed)') ?></a></td><td><?= e($s['os_pretty']) ?></td><td><?= Ui::presence($s) ?></td><td><?= Ui::time($s['last_seen_at']) ?></td></tr>
  <?php endforeach; ?>
  </tbody>
</table></div>
