<?php use LinTune\Console\Ui; ?>
<h1 class="h3 mb-1"><i class="fa-solid fa-print me-2" aria-hidden="true"></i>Printers</h1>
<p class="lt-lede">Define each printer once, then offer it to every system, a group or one system, and choose where it is the default. The agent keeps the queues in CUPS: a printer that speaks IPP Everywhere needs no driver, and any other uses a driver installed on the system. LinTune changes and removes only the queues it made, so a printer someone added by hand is left alone; to stop printers appearing by themselves from the network, set <a href="/configuration/catalogue#printing">Add printers found on the network</a> off.</p>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
<div class="row g-4">
  <div class="<?= $mayEdit ? 'col-xl-8' : 'col-12' ?>">
    <div class="table-responsive"><table class="table table-sm align-middle">
      <thead><tr><th scope="col">Name</th><th scope="col">Location</th><th scope="col">Address</th><th scope="col">Driver</th><th scope="col">Offered</th></tr></thead>
      <tbody>
      <?php foreach ($printers as $row): ?>
        <tr><td><a href="/printers/<?= e($row['id']) ?>"><?= e($row['name']) ?></a><?php if ($row['description'] !== ''): ?><div class="small text-body-secondary"><?= e($row['description']) ?></div><?php endif; ?></td>
        <td class="small"><?= e($row['location']) ?></td>
        <td class="small font-monospace text-break"><?= e($row['uri']) ?></td>
        <td class="small"><?= $row['driver'] === 'everywhere' ? 'Driverless' : '<span class="font-monospace">' . e($row['driver']) . '</span>' ?></td>
        <td class="small"><?= (int) $row['assigned'] === 0 ? '<span class="text-body-secondary">nowhere yet</span>' : e($row['assigned']) . ' ' . ((int) $row['assigned'] === 1 ? 'place' : 'places') ?></td></tr>
      <?php endforeach; ?>
      <?php if ($printers === []): ?><tr><td colspan="5" class="text-body-secondary">No printers yet.</td></tr><?php endif; ?>
      </tbody>
    </table></div>
  </div>
  <?php if ($mayEdit): ?>
  <div class="col-xl-4">
    <form method="post" action="/printers" class="card"><div class="card-header">Add a printer</div><div class="card-body">
      <?= Ui::csrf($csrf) ?>
      <?php $p = []; require __DIR__ . '/_printer_fields.php'; ?>
      <button class="btn btn-primary" type="submit">Add the printer</button>
    </div></form>
  </div>
  <?php endif; ?>
</div>
