<?php use LinTune\Console\Ui; ?>
<h1 class="h3 mb-4">Overview</h1>
<div class="row g-3 mb-4">
<?php foreach ([
    ['Managed systems', $counts['total'], 'fa-server', '/systems'],
    ['Online now', $counts['online'], 'fa-circle', '/systems'],
    ['Silent', $counts['silent'], 'fa-triangle-exclamation', '/systems?filter=silent'],
    ['Awaiting approval', $counts['pending'], 'fa-hourglass-half', '/systems?filter=pending'],
    ['Workstations', $counts['workstation'], 'fa-desktop', '/systems?filter=workstation'],
    ['Servers', $counts['server'], 'fa-server', '/systems?filter=server'],
] as [$label, $n, $icon, $href]): ?>
  <div class="col-6 col-md-4 col-xl-2">
    <a class="card h-100 text-decoration-none lt-stat" href="<?= e($href) ?>"><div class="card-body">
      <div class="small text-body-secondary"><i class="fa-solid <?= e($icon) ?> me-1" aria-hidden="true"></i><?= e($label) ?></div>
      <div class="display-6"><?= e($n) ?></div>
    </div></a>
  </div>
<?php endforeach; ?>
</div>
<div class="row g-4">
  <div class="col-lg-6">
    <div class="card h-100"><div class="card-header"><i class="fa-solid fa-hourglass-half me-2" aria-hidden="true"></i>Awaiting approval</div>
    <?php if (!$pending): ?><div class="card-body text-body-secondary">No systems are waiting.</div><?php else: ?>
      <ul class="list-group list-group-flush">
      <?php foreach ($pending as $s): ?>
        <li class="list-group-item d-flex justify-content-between align-items-center">
          <span><?= Ui::classIcon($s['class']) ?> <a href="/systems/<?= e($s['id']) ?>"><?= e($s['hostname'] ?: $s['id']) ?></a>
          <span class="small text-body-secondary ms-2"><?= e($s['os_pretty']) ?></span></span>
          <span class="small"><?= Ui::time($s['enrolled_at']) ?></span>
        </li>
      <?php endforeach; ?>
      </ul>
    <?php endif; ?>
    </div>
  </div>
  <div class="col-lg-6">
    <div class="card h-100"><div class="card-header"><i class="fa-solid fa-scroll me-2" aria-hidden="true"></i>Recent activity</div>
    <?php if (!$recent): ?><div class="card-body text-body-secondary">Nothing recorded yet.</div><?php else: ?>
      <ul class="list-group list-group-flush">
      <?php foreach ($recent as $r): ?>
        <li class="list-group-item small d-flex justify-content-between gap-2">
          <span><?= Ui::action($r['action']) ?> <span class="ms-1"><?= e($r['actor_name']) ?></span></span>
          <span class="text-nowrap"><?= Ui::time($r['at']) ?></span>
        </li>
      <?php endforeach; ?>
      </ul>
    <?php endif; ?>
    </div>
  </div>
</div>
