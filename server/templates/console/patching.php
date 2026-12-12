<?php use LinTune\Console\Ui; use LinTune\Domain\Patching;
$stateBadge = fn(string $s) => '<span class="badge ' . match ($s) { 'promoted' => 'text-bg-success', 'halted' => 'text-bg-danger', default => 'text-bg-info' } . '">' . e(ucfirst($s)) . '</span>';
$runBadge = fn(?string $s) => $s === null ? '' : '<span class="badge ' . ($s === 'succeeded' ? 'text-bg-success' : 'text-bg-danger') . '">' . e($s) . '</span>';
$newPolicy = ['name' => '', 'description' => '', 'stage' => 'broad', 'window_days' => '1,2,3,4,5', 'window_start' => '02:00', 'window_hours' => 4, 'other_updates' => 'weekly',
              'other_weekday' => 6, 'restart_services' => 1, 'reboot_days_workstation' => 3, 'reboot_days_server' => 7, 'firmware' => 1]; ?>
<h1 class="h3 mb-1">Patching</h1>
<p class="lt-lede">Every day LinTune takes a snapshot of the Ubuntu archive. Pilot systems install it in their window; when they come through healthy, the health gate promotes it and every other system installs it in its own window. Security updates go in at every run, and a fix that cannot wait goes by the expedited lane.</p>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
<div class="row g-4">
  <div class="col-xl-8">
    <h2 class="h5">Snapshots and the health gate</h2>
    <div class="table-responsive"><table class="table align-middle">
      <thead><tr><th scope="col">Snapshot</th><th scope="col">State</th><th scope="col">Gate</th><th scope="col">Runs</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
      <tbody>
      <?php foreach ($snapshots as $sn): ?>
        <tr><td class="font-monospace"><?= e($sn['snapshot']) ?></td><td><?= $stateBadge($sn['state']) ?></td>
        <td class="small"><?= e($sn['gate_detail'] ?: 'waiting for the pilot systems') ?><?= $sn['decided_by_name'] ? ' <span class="text-body-secondary">(' . e($sn['decided_by_name']) . ')</span>' : '' ?></td>
        <td><?= e($sn['runs']) ?></td>
        <td class="text-end"><?php if ($auth->can('apps.manage') && $sn['state'] !== 'promoted'): ?>
          <form class="d-flex gap-1 justify-content-end" method="post" action="/patching/snapshots/<?= e($sn['id']) ?>/promote"><?= Ui::csrf($csrf) ?><?= Ui::stepUp('code-p' . $sn['id']) ?><button class="btn btn-sm btn-outline-success text-nowrap" type="submit">Promote</button></form>
          <?php elseif ($auth->can('apps.manage')): ?>
          <form class="d-flex gap-1 justify-content-end" method="post" action="/patching/snapshots/<?= e($sn['id']) ?>/halt"><?= Ui::csrf($csrf) ?><?= Ui::stepUp('code-h' . $sn['id']) ?><button class="btn btn-sm btn-outline-danger" type="submit">Halt</button></form>
        <?php endif; ?></td></tr>
      <?php endforeach; ?>
      <?php if ($snapshots === []): ?><tr><td colspan="5" class="text-body-secondary">No snapshot yet. The first is taken once a patching policy exists.</td></tr><?php endif; ?>
      </tbody>
    </table></div>

    <h2 class="h5 mt-4">The estate</h2>
    <div class="table-responsive"><table class="table table-sm align-middle">
      <thead><tr><th scope="col">System</th><th scope="col">Policy</th><th scope="col">Installs from</th><th scope="col">Last run</th><th scope="col">Restart</th></tr></thead>
      <tbody>
      <?php foreach ($estate as $s): ?>
        <tr><td><?= Ui::classIcon($s['class']) ?> <a href="/systems/<?= e($s['id']) ?>/patching"><?= e($s['hostname'] ?: $s['id']) ?></a></td>
        <td><?= $s['policy'] ? '<a href="/patching/policies/' . e($s['policy']['id']) . '">' . e($s['policy']['name']) . '</a> <span class="badge text-bg-light">' . e(Patching::STAGES[$s['policy']['stage']]) . '</span>' : '<span class="text-body-secondary">not patched by LinTune</span>' ?>
          <?= !Patching::agentSupports($s['agent_version']) && $s['policy'] ? '<div class="small text-warning-emphasis">agent too old to patch</div>' : '' ?></td>
        <td class="font-monospace small"><?= e($s['snapshot'] ?? '—') ?></td>
        <td><?= $runBadge($s['run_status']) ?><?php if ($s['run_status'] !== null): ?> <span class="small"><?= e($s['run_upgraded']) ?> updated, <?= e($s['run_security']) ?> security<?= (int) $s['run_pending'] ? ', ' . e($s['run_pending']) . ' waiting' : '' ?>, <?= Ui::time($s['last_patch_at']) ?></span><?php else: ?><span class="small text-body-secondary">no run yet</span><?php endif; ?>
          <?= (int) $s['patch_failures'] >= 2 ? '<div class="small text-danger">failed ' . e($s['patch_failures']) . ' days running</div>' : '' ?></td>
        <td class="small"><?= (int) $s['reboot_required'] ? 'needed' . ($s['reboot_due'] ? ', due ' . e(substr($s['reboot_due'], 0, 16)) : '') : '—' ?></td></tr>
      <?php endforeach; ?>
      </tbody>
    </table></div>

    <h2 class="h5 mt-4" id="expedite">Expedited updates</h2>
    <div class="table-responsive"><table class="table table-sm align-middle">
      <thead><tr><th scope="col">Packages</th><th scope="col">To</th><th scope="col">Why</th><th scope="col">State</th><th scope="col">Applied on</th></tr></thead>
      <tbody>
      <?php foreach ($expedites as $x): ?>
        <tr><td class="font-monospace small"><?= e($x['packages']) ?></td><td class="small"><?= e($x['target_name']) ?></td><td class="small"><?= e($x['reason']) ?> <span class="text-body-secondary">(<?= e($x['requested_by_name']) ?>)</span></td>
        <td><span class="badge <?= match ($x['state']) { 'approved' => 'text-bg-success', 'rejected' => 'text-bg-secondary', default => 'text-bg-info' } ?>"><?= e($x['state']) ?></span><?= $x['snapshot'] ? '<div class="small font-monospace">' . e($x['snapshot']) . '</div>' : '' ?></td>
        <td><?= e($x['applied']) ?> system<?= (int) $x['applied'] === 1 ? '' : 's' ?></td></tr>
      <?php endforeach; ?>
      <?php if ($expedites === []): ?><tr><td colspan="5" class="text-body-secondary">None.</td></tr><?php endif; ?>
      </tbody>
    </table></div>
  </div>
  <div class="col-xl-4">
    <div class="card mb-4"><div class="card-header"><i class="fa-solid fa-list-check me-2" aria-hidden="true"></i>Policies</div>
      <ul class="list-group list-group-flush">
      <?php foreach ($policies as $p): ?>
        <li class="list-group-item"><a href="/patching/policies/<?= e($p['id']) ?>"><?= e($p['name']) ?></a> <span class="badge text-bg-light"><?= e(Patching::STAGES[$p['stage']]) ?></span>
          <div class="small text-body-secondary"><?= e(implode(' ', array_map(fn($d) => Patching::DAYS[(int) $d], explode(',', $p['window_days'])))) ?> from <?= e($p['window_start']) ?> for <?= e($p['window_hours']) ?> h · <?= e($p['assignments']) ?> assignment<?= (int) $p['assignments'] === 1 ? '' : 's' ?></div></li>
      <?php endforeach; ?>
      <?php if ($policies === []): ?><li class="list-group-item text-body-secondary">None yet.</li><?php endif; ?>
      </ul>
    </div>
    <?php if ($auth->can('apps.manage')): ?>
    <div class="card mb-4"><div class="card-header"><i class="fa-solid fa-bolt me-2" aria-hidden="true"></i>Expedite an update</div><div class="card-body">
      <form method="post" action="/patching/expedite"><?= Ui::csrf($csrf) ?>
        <div class="mb-2"><label class="form-label" for="packages">Packages</label><input class="form-control font-monospace" id="packages" name="packages" required placeholder="openssl libssl3t64"></div>
        <div class="row g-2 mb-2">
          <div class="col-4"><label class="form-label" for="xtype">To</label><select class="form-select" id="xtype" name="target_type"><option value="tenant">Every system</option><option value="group">A group</option><option value="system">One system</option></select></div>
          <div class="col-4"><label class="form-label" for="xgroup">Group</label><select class="form-select" id="xgroup" name="group_id"><?php foreach ($groups as $g): ?><option value="<?= e($g['id']) ?>"><?= e($g['name']) ?></option><?php endforeach; ?></select></div>
          <div class="col-4"><label class="form-label" for="xsystem">System</label><select class="form-select" id="xsystem" name="system_id"><option value="">—</option><?php foreach ($systems as $s): if ($s['status'] !== 'active') { continue; } ?><option value="<?= e($s['id']) ?>"><?= e($s['hostname'] ?: $s['id']) ?></option><?php endforeach; ?></select></div>
        </div>
        <div class="mb-2"><label class="form-label" for="xreason">Why it cannot wait</label><input class="form-control" id="xreason" name="reason" required maxlength="300" placeholder="USN-7xxx-1, exploited in the wild"></div>
        <p class="form-text">A second administrator approves. It then goes to the systems it reaches at their next check-in, from a snapshot taken at approval, outside the rings and windows. Systems need a patching policy.</p>
        <button class="btn btn-warning" type="submit">Ask for it</button>
      </form>
    </div></div>
    <div class="card"><div class="card-header"><i class="fa-solid fa-plus me-2" aria-hidden="true"></i>New policy</div><div class="card-body">
      <form method="post" action="/patching/policies"><?= Ui::csrf($csrf) ?>
        <?php $pf = $newPolicy; require __DIR__ . '/_patch_form.php'; ?>
        <button class="btn btn-primary" type="submit">Create the policy</button>
      </form>
    </div></div>
    <?php endif; ?>
  </div>
</div>
