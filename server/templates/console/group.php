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
<div class="card mb-3"><div class="card-body py-2">
  <form class="d-flex flex-wrap align-items-center gap-2" method="post" action="/groups/<?= e($g['id']) ?>/priority"><?= Ui::csrf($csrf) ?>
    <span><i class="fa-solid fa-arrow-up-wide-short me-1" aria-hidden="true"></i><strong>Priority <?= e($g['priority'] ?? 0) ?>.</strong> Where two groups’ assignments disagree, the higher priority wins.</span>
    <?php if ($auth->can('apps.manage')): ?>
    <label class="visually-hidden" for="priority">Priority</label><input class="form-control form-control-sm w-auto" id="priority" name="priority" type="number" min="-1000" max="1000" value="<?= e($g['priority'] ?? 0) ?>">
    <button class="btn btn-sm btn-outline-primary" type="submit">Set priority</button>
    <?php endif; ?>
  </form>
</div></div>
<div class="card mb-3"><div class="card-body py-2">
  <form class="d-flex flex-wrap align-items-center gap-2" method="post" action="/groups/<?= e($g['id']) ?>/lease"><?= Ui::csrf($csrf) ?>
    <span><i class="fa-solid fa-hourglass-half me-1" aria-hidden="true"></i><strong>Account lease.</strong>
      <?= $g['lease_days'] !== null ? 'Managed accounts on these systems stop working ' . e($g['lease_days']) . ' days after the system last checked in.' : 'None: accounts keep working however long a system is out of contact.' ?></span>
    <?php if ($auth->can('access.manage')): ?>
    <label class="visually-hidden" for="lease_days">Lease in days</label><input class="form-control form-control-sm w-auto" id="lease_days" name="lease_days" type="number" min="1" max="365" value="<?= e($g['lease_days'] ?? '') ?>" placeholder="days">
    <button class="btn btn-sm btn-outline-primary" type="submit">Set lease</button>
    <?php endif; ?>
  </form>
  <p class="small text-body-secondary mb-0 mt-1">Sensible for laptops, which may be lost while out of contact; rarely for a server in a rack.</p>
</div></div>
<div class="table-responsive"><table class="table table-hover align-middle">
  <thead><tr><th scope="col"></th><th scope="col">Hostname</th><th scope="col">Operating system</th><th scope="col">Presence</th><th scope="col">Last seen</th></tr></thead>
  <tbody>
  <?php if (!$members): ?><tr><td colspan="5" class="text-body-secondary">No systems in this group.</td></tr><?php endif; ?>
  <?php foreach ($members as $s): ?>
    <tr><td><?= Ui::classIcon($s['class']) ?></td><td><a href="/systems/<?= e($s['id']) ?>"><?= e($s['hostname'] ?: '(unnamed)') ?></a></td><td><?= e($s['os_pretty']) ?></td><td><?= Ui::presence($s) ?></td><td><?= Ui::time($s['last_seen_at']) ?></td></tr>
  <?php endforeach; ?>
  </tbody>
</table></div>

<?php if ($spread['members'] >= 2): ?>
<h2 class="h5 mt-4">What these systems have in common</h2>
<p class="small">Across <?= e($spread['members']) ?> systems, <?= e($spread['common']) ?> packages are installed everywhere at the same version. Below are the packages whose versions differ, and those that most but not all members have: usually the quickest way to see what a group's real standard is.</p>
<div class="row g-4">
  <div class="col-xl-6"><div class="card"><div class="card-header">Versions that differ</div>
    <div class="lt-scroll"><table class="table table-sm small mb-0"><thead><tr><th scope="col">Package</th><th scope="col">Versions (systems)</th></tr></thead><tbody>
    <?php if (!$spread['versions']): ?><tr><td colspan="2" class="text-body-secondary">None.</td></tr><?php endif; ?>
    <?php foreach ($spread['versions'] as $v): ?><tr><td class="font-monospace"><?= e($v['name']) ?></td><td class="font-monospace"><?php foreach ($v['versions'] as $ver => $c): ?><?= e($ver) ?> (<?= e($c) ?>)<br><?php endforeach; ?></td></tr><?php endforeach; ?>
    </tbody></table></div></div></div>
  <div class="col-xl-6"><div class="card"><div class="card-header">Installed on most but not all</div>
    <div class="lt-scroll"><table class="table table-sm small mb-0"><thead><tr><th scope="col">Package</th><th scope="col">Have</th><th scope="col">Missing</th></tr></thead><tbody>
    <?php if (!$spread['partial']): ?><tr><td colspan="3" class="text-body-secondary">None.</td></tr><?php endif; ?>
    <?php foreach ($spread['partial'] as $v): ?><tr><td class="font-monospace"><?= e($v['name']) ?></td><td><?= e($v['have']) ?></td><td><?= e($v['missing']) ?></td></tr><?php endforeach; ?>
    </tbody></table></div></div></div>
</div>
<?php endif; ?>
