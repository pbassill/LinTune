<?php use LinTune\Console\Ui; $canManage = $auth->can('systems.manage'); ?>
<h1 class="h3 mb-3">Assets</h1>
<p class="lt-lede">Register machines here by serial number before they are built. When a machine with a registered serial enrols, it is linked to its record and placed in its role group without anyone acting, so a machine can be unboxed, built and handed over without a visit from the systems team.</p>

<?php if ($import !== null): ?>
<div class="alert <?= $import[1] ? 'alert-warning' : 'alert-success' ?>" role="status">
  <?= e($import[0]) ?> asset<?= $import[0] === 1 ? '' : 's' ?> imported.<?php if ($import[1]): ?> These lines were skipped:
  <ul class="mb-0 mt-2"><?php foreach ($import[1] as $p): ?><li><?= e($p) ?></li><?php endforeach; ?></ul><?php endif; ?>
</div>
<?php endif; ?>

<div class="table-responsive mb-4"><table class="table align-middle">
  <thead><tr><th scope="col">Serial</th><th scope="col">Role</th><th scope="col">Primary user</th><th scope="col">Intended hostname</th><th scope="col">System</th><th scope="col">Notes</th><th scope="col"></th></tr></thead>
  <tbody>
  <?php if (!$assets): ?><tr><td colspan="7" class="text-body-secondary">No assets are registered.</td></tr><?php endif; ?>
  <?php foreach ($assets as $a): ?>
    <tr><td class="font-monospace"><?= e($a['serial']) ?></td><td><?= e($a['group_name'] ?? '—') ?></td><td><?= e($a['primary_user'] ?: '—') ?></td><td class="font-monospace"><?= e($a['hostname_hint'] ?: '—') ?></td>
    <td><?php if ($a['system_id']): ?><a href="/systems/<?= e($a['system_id']) ?>"><?= e($a['system_hostname'] ?: 'linked') ?></a><?php else: ?><span class="text-body-secondary">Not yet built</span><?php endif; ?></td>
    <td class="small"><?= e($a['notes']) ?></td>
    <td><?php if ($canManage): ?><form method="post" action="/asset-register/<?= e($a['id']) ?>/delete"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-danger" type="submit" data-confirm="Delete the asset record for <?= e($a['serial']) ?>? The system itself is not affected." aria-label="Delete asset <?= e($a['serial']) ?>"><i class="fa-solid fa-trash" aria-hidden="true"></i></button></form><?php endif; ?></td></tr>
  <?php endforeach; ?>
  </tbody>
</table></div>

<?php if ($canManage): ?>
<div class="row g-4">
  <div class="col-lg-6"><div class="card h-100"><div class="card-header"><i class="fa-solid fa-plus me-2" aria-hidden="true"></i>Register an asset</div><div class="card-body">
    <form class="row g-3" method="post" action="/asset-register"><?= Ui::csrf($csrf) ?>
      <div class="col-md-6"><label class="form-label" for="serial">Serial number</label><input class="form-control font-monospace" id="serial" name="serial" required maxlength="128"></div>
      <div class="col-md-6"><label class="form-label" for="group_id">Role</label>
        <select class="form-select" id="group_id" name="group_id"><option value="">None yet</option><?php foreach ($groups as $g): ?><option value="<?= e($g['id']) ?>"><?= e($g['name']) ?></option><?php endforeach; ?></select></div>
      <div class="col-md-6"><label class="form-label" for="primary_user">Primary user</label><input class="form-control" id="primary_user" name="primary_user" maxlength="200"></div>
      <div class="col-md-6"><label class="form-label" for="hostname">Intended hostname</label><input class="form-control font-monospace" id="hostname" name="hostname" maxlength="255"></div>
      <div class="col-12"><label class="form-label" for="notes">Notes</label><input class="form-control" id="notes" name="notes" maxlength="1000"></div>
      <div class="col-12"><button class="btn btn-primary" type="submit">Register</button></div>
    </form>
  </div></div></div>
  <div class="col-lg-6"><div class="card h-100"><div class="card-header"><i class="fa-solid fa-file-csv me-2" aria-hidden="true"></i>Import from CSV</div><div class="card-body">
    <form method="post" action="/asset-register/import"><?= Ui::csrf($csrf) ?>
      <label class="form-label" for="csv">Paste one machine per line: serial, role group, primary user, hostname, notes. A heading line is ignored.</label>
      <textarea class="form-control font-monospace mb-3" id="csv" name="csv" rows="6" placeholder="serial,role,primary user,hostname,notes&#10;PF3XK2LM,Office workstation,Jane Smith,dux-ws-014,"></textarea>
      <button class="btn btn-outline-primary" type="submit">Import</button>
    </form>
  </div></div></div>
</div>
<?php endif; ?>
