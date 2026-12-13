<?php use LinTune\Domain\Standards;
$scope = fn(array $a) => match ($a['target_type']) { 'tenant' => 'every system', 'group' => 'group ' . ($a['target_name'] ?? '?'), default => 'system ' . ($a['target_name'] ?? '?') };
$byStd = [];
foreach ($assignments as $a) {
    $byStd[$a['standard']][] = $a;
} ?>
<h1 class="h3 mb-1">Standard configurations</h1>
<p class="lt-lede">Three standard configurations are supplied ready to assign, each built only from the <a href="/configuration/catalogue">settings catalogue</a>, in a workstation and a server variant, with every setting tied to the requirement it serves. A standard is assigned in audit mode first; its readiness view then shows what is already met, what would change and what a change would affect, and enforcement is a deliberate second step. Where a standard and a profile set the same thing, the stricter value is applied. A setting that cannot apply to a system is disapplied by an <a href="/configuration/exceptions">exception</a><?= $pending > 0 ? ' (<strong>' . e($pending) . ' waiting for approval</strong>)' : '' ?>.</p>
<div class="row g-4">
<?php foreach ($standards as $id => $std): $v = Standards::latest($std);
    $n = count(array_unique(array_merge(...array_map(fn($x) => array_keys(Standards::expand($id, $v['version'], $x)['settings']), Standards::VARIANTS)))); ?>
  <div class="col-lg-4"><div class="card h-100"><div class="card-header d-flex justify-content-between align-items-center"><a class="fw-semibold" href="/configuration/standards/<?= e($id) ?>"><?= e($std['name']) ?></a><span class="badge text-bg-secondary">version <?= e($v['version']) ?></span></div>
    <div class="card-body">
      <p class="small mb-2"><?= e($std['description']) ?></p>
      <p class="small text-body-secondary mb-2"><?= e($n) ?> settings. Follows <?= e($v['follows']) ?>.</p>
      <h2 class="h6 mt-3">Assigned to</h2>
      <ul class="list-unstyled small mb-0">
        <?php foreach ($byStd[$id] ?? [] as $a): ?>
        <li class="mb-1"><a href="/configuration/standard-assignments/<?= e($a['id']) ?>"><?= e(ucfirst($scope($a))) ?></a> <span class="badge <?= $a['mode'] === 'enforce' ? 'text-bg-primary' : 'text-bg-secondary' ?>"><?= e($a['mode']) ?></span><?= $a['version'] !== $v['version'] ? ' <span class="badge text-bg-info">newer version offered</span>' : '' ?></li>
        <?php endforeach; ?>
        <?php if (!isset($byStd[$id])): ?><li class="text-body-secondary">Not assigned.</li><?php endif; ?>
      </ul>
    </div></div></div>
<?php endforeach; ?>
</div>
