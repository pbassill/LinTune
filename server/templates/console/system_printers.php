<?php use LinTune\Console\Ui;
$host = $s['hostname'] ?: $s['id'];
$badge = fn(string $o) => match ($o) { 'unchanged' => 'text-bg-success', 'changed' => 'text-bg-primary', 'failed' => 'text-bg-danger', default => 'text-bg-secondary' }; ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/systems">Systems</a></li><li class="breadcrumb-item"><a href="/systems/<?= e($s['id']) ?>"><?= e($host) ?></a></li><li class="breadcrumb-item active" aria-current="page">Printers</li></ol></nav>
<h1 class="h3 mb-1"><i class="fa-solid fa-print me-2" aria-hidden="true"></i>Printers on <?= e($host) ?></h1>
<p class="lt-lede">The print queues this system is given, from every system's, its groups' and its own, and what it last reported of each.</p>
<?php if (!$supported): ?><div class="alert alert-warning" role="status">This system's agent predates print queues; they reach it once its agent is updated to 0.16.0 or later.</div><?php endif; ?>
<div class="table-responsive"><table class="table table-sm align-middle">
  <thead><tr><th scope="col">Queue</th><th scope="col">Address</th><th scope="col">Driver</th><th scope="col">Reported</th></tr></thead>
  <tbody>
  <?php foreach ($queues as $q): $r = $reported[$q['name']] ?? null; ?>
    <tr><td><?= e($q['name']) ?><?= $q['name'] === $default ? ' <span class="badge text-bg-primary">default</span>' : '' ?><?php if (isset($q['description'])): ?><div class="small text-body-secondary"><?= e($q['description']) ?></div><?php endif; ?></td>
    <td class="small font-monospace text-break"><?= e($q['uri']) ?></td>
    <td class="small"><?= $q['driver'] === 'everywhere' ? 'Driverless' : '<span class="font-monospace">' . e($q['driver']) . '</span>' ?></td>
    <td class="small"><?php if ($r === null): ?><span class="text-body-secondary">not yet reported</span><?php else: ?><span class="badge <?= $badge($r['outcome']) ?>"><?= e($r['outcome'] === 'unchanged' ? 'in place' : $r['outcome']) ?></span>
      <?= $r['outcome'] === 'failed' ? '<div class="text-danger-emphasis">' . e($r['detail']) . '</div>' : '' ?><div class="text-body-secondary"><?= Ui::utc($r['at']) ?></div><?php endif; ?></td></tr>
  <?php endforeach; ?>
  <?php if ($queues === []): ?><tr><td colspan="4" class="text-body-secondary">No printers are offered to this system.</td></tr><?php endif; ?>
  </tbody>
</table></div>
