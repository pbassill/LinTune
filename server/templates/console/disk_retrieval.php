<?php use LinTune\Console\Ui; ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/systems">Systems</a></li><li class="breadcrumb-item"><a href="/systems/<?= e($r['system_id']) ?>/disks"><?= e($r['hostname'] ?: 'System') ?></a></li><li class="breadcrumb-item active" aria-current="page">Recovery key</li></ol></nav>
<h1 class="h3 mb-1"><i class="fa-solid fa-key me-2" aria-hidden="true"></i>Recovery key for <?= e($r['device'] ?? $r['uuid']) ?> on <?= e($r['hostname'] ?: $r['system_id']) ?></h1>
<p class="lt-lede">Asked for <?= Ui::utc($r['requested_at']) ?>: <?= e($r['reason']) ?></p>
<?php if ($revealed !== null): ?>
<div class="card border-danger mb-4"><div class="card-body">
  <p class="mb-2">Type this where the machine asks for the passphrase of <span class="font-monospace"><?= e($r['device'] ?? $r['uuid']) ?></span>. It is shown only now. The system replaces it <?= e($revealed['hours']) ?> hour<?= $revealed['hours'] === 1 ? '' : 's' ?> from now, at its next check-in after that.</p>
  <p class="lt-code fs-4 user-select-all mb-0" id="recovery-key"><?= e($revealed['key']) ?></p>
</div></div>
<?php elseif ($r['state'] === 'ready' && $mine): ?>
<div class="card mb-4"><div class="card-body">
  <p>A second administrator approved this, and the signing service has released the key for you alone.</p>
  <form class="d-flex flex-wrap gap-2" method="post" action="/disk-retrievals/<?= e($r['id']) ?>/collect"><?= Ui::csrf($csrf) ?><?= Ui::stepUp('code-dr') ?><button class="btn btn-danger" type="submit">Show the recovery key once</button></form>
</div></div>
<?php else: ?>
<div class="alert alert-info" role="status"><?= e(match ($r['state']) {
    'pending' => 'Waiting for a second global administrator’s approval, under Approvals.',
    'approved' => 'Approved. The signing service is releasing it; reload this page in a few seconds.',
    'ready' => 'Released for the administrator who asked for it.',
    'collected' => 'Shown once, ' . substr((string) $r['collected_at'], 0, 16) . ' UTC. ' . ($r['rotated_at'] ? 'The system has been told to replace it.' : 'The system will be told to replace it ' . substr((string) $r['rotate_at'], 0, 16) . ' UTC.'),
    'rejected' => 'Rejected.',
    default => 'Failed: ' . $r['detail'],
}) ?></div>
<?php endif; ?>
