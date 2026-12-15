<?php use LinTune\Console\Ui; use LinTune\Domain\Support; ?>
<h1 class="h3 mb-1"><i class="fa-solid fa-headset me-2" aria-hidden="true"></i>Remote support</h1>
<p class="lt-lede">Every support session on every system: who opened it, for whom and why, and how long it lasted. A session is opened from the system's own page.<?= $relay === null ? ' The support relay is not configured yet: set support_relay in common.php.' : ' Sessions pass through the relay at ' . e($relay) . '.' ?></p>
<div class="table-responsive"><table class="table table-sm align-middle">
  <thead><tr><th scope="col">Opened</th><th scope="col">System</th><th scope="col">By, for, why</th><th scope="col">State</th><th scope="col">Lasted</th></tr></thead>
  <tbody>
  <?php foreach ($sessions as $x): ?>
    <tr><td class="small"><?= Ui::utc($x['requested_at']) ?></td><td><a href="/systems/<?= e($x['system_id']) ?>/support"><?= e($x['hostname'] ?: $x['system_id']) ?></a></td>
    <td class="small"><?= $x['kind'] === 'desktop' ? '<i class="fa-solid fa-display me-1" aria-hidden="true"></i><span class="visually-hidden">Desktop: </span>' : '' ?><?= e($x['opened_by_name']) ?><?= $x['person'] !== '' ? ', for ' . e($x['person']) : '' ?><div class="text-body-secondary"><?= e($x['reason']) ?></div></td>
    <td class="small"><?= e(Support::STATES[$x['state']]) ?><?= $x['consent'] ? '<div>' . e(Support::CONSENT[$x['consent']]) . '</div>' : '' ?><?= $x['detail'] !== '' ? '<div class="text-body-secondary">' . e($x['detail']) . '</div>' : '' ?></td>
    <td class="small"><?= e(Support::duration($x)) ?></td></tr>
  <?php endforeach; ?>
  <?php if ($sessions === []): ?><tr><td colspan="5" class="text-body-secondary">No sessions yet.</td></tr><?php endif; ?>
  </tbody>
</table></div>
