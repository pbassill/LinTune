<?php use LinTune\Console\Ui; ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/systems">Systems</a></li><li class="breadcrumb-item"><a href="/systems/<?= e($s['id']) ?>"><?= e($s['hostname'] ?: 'System') ?></a></li><li class="breadcrumb-item active" aria-current="page">Patching</li></ol></nav>
<h1 class="h3 mb-1">Patching on <?= e($s['hostname'] ?: $s['id']) ?></h1>
<p class="lt-lede"><?= (int) $s['reboot_required'] ? 'A restart is needed to run updated code' . ($s['reboot_due'] ? ', due by ' . e(substr($s['reboot_due'], 0, 16)) . ' UTC' : '') . '.' : 'No restart is waiting.' ?> <?= (int) $s['patch_failures'] > 0 ? 'The last ' . e($s['patch_failures']) . ' daily run' . ((int) $s['patch_failures'] === 1 ? '' : 's') . ' failed.' : '' ?></p>
<?php foreach ($runs as $r): $rep = $r['report']; ?>
<div class="card mb-3"><div class="card-header d-flex flex-wrap justify-content-between gap-2">
  <span><span class="badge <?= $r['status'] === 'succeeded' ? 'text-bg-success' : 'text-bg-danger' ?>"><?= e($r['status']) ?></span> <?= e($r['kind'] === 'daily' ? 'Daily run' : 'Expedited update') ?> from snapshot <span class="font-monospace"><?= e($r['snapshot']) ?></span></span>
  <span class="small"><?= Ui::utc($r['finished_at']) ?></span></div>
  <div class="card-body small">
    <?php if ($r['detail'] !== ''): ?><p class="text-danger"><?= e($r['detail']) ?></p><?php endif; ?>
    <p class="mb-1"><?= e($r['upgraded']) ?> package<?= (int) $r['upgraded'] === 1 ? '' : 's' ?> updated, <?= e($r['security']) ?> for security<?= (int) $r['pending'] ? '; ' . e($r['pending']) . ' other update' . ((int) $r['pending'] === 1 ? '' : 's') . ' left for their day' : '' ?>.</p>
    <?php if (!empty($rep['upgraded'])): ?><details><summary>Packages</summary><ul class="font-monospace mb-0"><?php foreach ($rep['upgraded'] as $c): ?><li><?= e($c['name'] . ' ' . $c['from'] . ' → ' . $c['to']) ?><?= !empty($c['security']) ? ' <span class="badge text-bg-warning">security</span>' : '' ?></li><?php endforeach; ?></ul></details><?php endif; ?>
    <?php if (!empty($rep['firmware'])): ?><p class="mb-1">Firmware updated: <?= e(implode(', ', array_map(fn($c) => $c['name'] . ' ' . $c['from'] . ' → ' . $c['to'], $rep['firmware']))) ?>.</p><?php endif; ?>
    <?php if (!empty($rep['services_restarted'])): ?><p class="mb-1">Restarted: <?= e(implode(', ', $rep['services_restarted'])) ?>.</p><?php endif; ?>
    <?php if (!empty($rep['services_pending'])): ?><p class="mb-1">Still running replaced code: <?= e(implode(', ', $rep['services_pending'])) ?>.</p><?php endif; ?>
    <?php if (!empty($rep['failed_units'])): ?><p class="mb-1 text-danger">Failed services: <?= e(implode(', ', $rep['failed_units'])) ?>.</p><?php endif; ?>
    <?php if (!empty($rep['held'])): ?><p class="mb-1">Held packages: <?= e(implode(', ', $rep['held'])) ?>.</p><?php endif; ?>
    <?php foreach ((array) ($rep['checks'] ?? []) as $c): ?><p class="mb-1 text-body-secondary"><?= e(ucfirst($c)) ?>.</p><?php endforeach; ?>
  </div></div>
<?php endforeach; ?>
<?php if ($runs === []): ?><p class="text-body-secondary">No patching run reported yet.</p><?php endif; ?>
