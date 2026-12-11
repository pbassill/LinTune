<?php use LinTune\Console\Ui; ?>
<div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
  <h1 class="h3 mb-0">Systems</h1>
  <a class="btn btn-primary" href="/tokens"><i class="fa-solid fa-plus me-1" aria-hidden="true"></i>Enrol a system</a>
</div>
<form class="row g-2 mb-3" method="get" action="/systems" role="search">
  <div class="col-sm-4 col-lg-3">
    <label class="visually-hidden" for="filter">Show</label>
    <select class="form-select" id="filter" name="filter">
      <?php foreach (['' => 'All managed', 'pending' => 'Awaiting approval', 'workstation' => 'Workstations', 'server' => 'Servers', 'silent' => 'Silent', 'retired' => 'Retired'] as $k => $v): ?>
      <option value="<?= e($k) ?>"<?= $filter === $k ? ' selected' : '' ?>><?= e($v) ?></option>
      <?php endforeach; ?>
    </select>
  </div>
  <div class="col-sm-5 col-lg-4">
    <label class="visually-hidden" for="q">Search</label>
    <input class="form-control" id="q" name="q" value="<?= e($q) ?>" placeholder="Hostname, identifier or serial">
  </div>
  <div class="col-auto"><button class="btn btn-outline-secondary" type="submit"><i class="fa-solid fa-magnifying-glass me-1" aria-hidden="true"></i>Show</button></div>
</form>
<div class="table-responsive">
<table class="table table-hover align-middle">
  <thead><tr><th scope="col"></th><th scope="col">Hostname</th><th scope="col">Operating system</th><th scope="col">State</th><th scope="col">Presence</th><th scope="col">Last seen</th><th scope="col">Agent</th></tr></thead>
  <tbody>
  <?php if (!$systems): ?>
    <tr><td colspan="7" class="text-body-secondary">No systems match.</td></tr>
  <?php endif; ?>
  <?php foreach ($systems as $s): ?>
    <tr>
      <td><?= Ui::classIcon($s['class']) ?></td>
      <td><a href="/systems/<?= e($s['id']) ?>"><?= e($s['hostname'] ?: '(unnamed)') ?></a><div class="small text-body-secondary font-monospace"><?= e(substr($s['id'], 0, 8)) ?></div></td>
      <td><?= e($s['os_pretty']) ?></td>
      <td><?= Ui::status($s) ?></td>
      <td><?= Ui::presence($s) ?></td>
      <td><?= Ui::time($s['last_seen_at']) ?></td>
      <td class="font-monospace small"><?= e($s['agent_version']) ?></td>
    </tr>
  <?php endforeach; ?>
  </tbody>
</table>
</div>
