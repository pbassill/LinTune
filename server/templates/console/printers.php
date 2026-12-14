<?php use LinTune\Console\Ui; ?>
<h1 class="h3 mb-1"><i class="fa-solid fa-print me-2" aria-hidden="true"></i>Printers</h1>
<p class="lt-lede">Define each printer once, then offer it to every system, a group or one system, and choose where it is the default. The agent keeps the queues in CUPS: a printer that speaks IPP Everywhere needs no driver, and any other uses a driver installed on the system. LinTune changes and removes only the queues it made, so a printer someone added by hand is left alone; to stop printers appearing by themselves from the network, set <a href="/configuration/catalogue#printing">Add printers found on the network</a> off.</p>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
<div class="row g-4">
  <div class="<?= $mayEdit ? 'col-xl-8' : 'col-12' ?>">
    <div class="table-responsive"><table class="table table-sm align-middle">
      <thead><tr><th scope="col">Name</th><th scope="col">Where</th><th scope="col">Address</th><th scope="col">Driver</th><th scope="col">Offered</th></tr></thead>
      <tbody>
      <?php foreach ($printers as $p): ?>
        <tr><td><a href="/printers/<?= e($p['id']) ?>"><?= e($p['name']) ?></a><?php if ($p['description'] !== ''): ?><div class="small text-body-secondary"><?= e($p['description']) ?></div><?php endif; ?></td>
        <td class="small"><?= e($p['location']) ?></td>
        <td class="small font-monospace text-break"><?= e($p['uri']) ?></td>
        <td class="small"><?= $p['driver'] === 'everywhere' ? 'Driverless' : '<span class="font-monospace">' . e($p['driver']) . '</span>' ?></td>
        <td class="small"><?= (int) $p['assigned'] === 0 ? '<span class="text-body-secondary">nowhere yet</span>' : e($p['assigned']) . ' ' . ((int) $p['assigned'] === 1 ? 'place' : 'places') ?></td></tr>
      <?php endforeach; ?>
      <?php if ($printers === []): ?><tr><td colspan="5" class="text-body-secondary">No printers yet.</td></tr><?php endif; ?>
      </tbody>
    </table></div>
  </div>
  <?php if ($mayEdit): ?>
  <div class="col-xl-4">
    <form method="post" action="/printers" class="card"><div class="card-header">Add a printer</div><div class="card-body">
      <?= Ui::csrf($csrf) ?>
      <?php require __DIR__ . '/_printer_fields.php'; ?>
      <button class="btn btn-primary" type="submit">Add the printer</button>
    </div></form>
  </div>
  <?php endif; ?>
</div>
