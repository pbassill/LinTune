<?php use LinTune\Console\Ui;
$where = fn(array $a) => match ($a['target_type']) { 'tenant' => 'Every system', 'group' => 'The group ' . $a['target_name'], default => 'The system ' . $a['target_name'] }; ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/printers">Printers</a></li><li class="breadcrumb-item active" aria-current="page"><?= e($p['name']) ?></li></ol></nav>
<h1 class="h3 mb-1"><i class="fa-solid fa-print me-2" aria-hidden="true"></i><?= e($p['name']) ?></h1>
<p class="lt-lede"><?= e($p['description'] !== '' ? $p['description'] : 'A print queue.') ?><?= $p['location'] !== '' ? ' ' . e($p['location']) . '.' : '' ?></p>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
<div class="row g-4">
  <div class="col-xl-7">
    <h2 class="h5">Where it is offered</h2>
    <div class="table-responsive"><table class="table table-sm align-middle">
      <thead><tr><th scope="col">Where</th><th scope="col">Default there</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
      <tbody>
      <?php foreach ($assignments as $a): ?>
        <tr><td><?= e($where($a)) ?></td><td><?= (int) $a['is_default'] === 1 ? '<span class="badge text-bg-primary">default</span>' : '' ?></td>
        <td class="text-end"><?php if ($mayEdit): ?><form method="post" action="/printer-assignments/<?= e($a['id']) ?>/delete"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-danger" type="submit">Stop offering</button></form><?php endif; ?></td></tr>
      <?php endforeach; ?>
      <?php if ($assignments === []): ?><tr><td colspan="3" class="text-body-secondary">Not offered anywhere yet.</td></tr><?php endif; ?>
      </tbody>
    </table></div>
    <?php if ($mayEdit): ?>
    <form method="post" action="/printers/<?= e($p['id']) ?>/assignments" class="card mt-3"><div class="card-header">Offer it</div><div class="card-body">
      <?= Ui::csrf($csrf) ?>
      <fieldset class="mb-3"><legend class="form-label fs-6">Where</legend>
        <div class="form-check"><input class="form-check-input" type="radio" name="target_type" id="pt-tenant" value="tenant"><label class="form-check-label" for="pt-tenant">Every system</label></div>
        <div class="form-check"><input class="form-check-input" type="radio" name="target_type" id="pt-group" value="group" checked><label class="form-check-label" for="pt-group">A group</label></div>
        <select class="form-select form-select-sm my-1" name="group_id" aria-label="System group"><?php foreach ($groups as $g): ?><option value="<?= e($g['id']) ?>"><?= e($g['name']) ?></option><?php endforeach; ?></select>
        <div class="form-check"><input class="form-check-input" type="radio" name="target_type" id="pt-system" value="system"><label class="form-check-label" for="pt-system">One system</label></div>
        <select class="form-select form-select-sm mt-1" name="system_id" aria-label="System"><?php foreach ($systems as $x): ?><option value="<?= e($x['id']) ?>"><?= e($x['hostname'] ?: $x['id']) ?></option><?php endforeach; ?></select>
      </fieldset>
      <div class="form-check mb-3"><input class="form-check-input" type="checkbox" name="is_default" id="pt-default" value="1"><label class="form-check-label" for="pt-default">Make it the default printer there</label>
        <div class="form-text">The nearest default wins: a system's own, then a group's, then every system's.</div></div>
      <button class="btn btn-primary" type="submit">Offer the printer</button>
    </div></form>
    <?php endif; ?>
  </div>
  <div class="col-xl-5">
    <?php if ($mayEdit): ?>
    <form method="post" action="/printers/<?= e($p['id']) ?>" class="card mb-3"><div class="card-header">The printer</div><div class="card-body">
      <?= Ui::csrf($csrf) ?>
      <?php require __DIR__ . '/_printer_fields.php'; ?>
      <button class="btn btn-primary" type="submit">Save the printer</button>
    </div></form>
    <form method="post" action="/printers/<?= e($p['id']) ?>/delete"><?= Ui::csrf($csrf) ?><button class="btn btn-outline-danger" type="submit">Delete the printer</button></form>
    <?php else: ?>
    <dl class="small"><dt>Address</dt><dd class="font-monospace"><?= e($p['uri']) ?></dd><dt>Driver</dt><dd class="font-monospace"><?= e($p['driver']) ?></dd></dl>
    <?php endif; ?>
  </div>
</div>
