<h1 class="h3 mb-1"><i class="fa-solid fa-id-card me-2" aria-hidden="true"></i>Roles and standard tooling</h1>
<p class="lt-lede">A role is a kind of machine: the system group that carries its applications, its configuration, its standards and who may log in. LinTune supplies these roles as examples. Adopting one makes its group here and adds what is missing, and nothing else, so it can be adopted again once a publisher's repository is added; afterwards everything it made is yours to change. A machine takes its role when it joins the group.</p>
<div class="row g-4">
<?php foreach ($roles as $id => $x): $r = $x['role']; ?>
  <div class="col-lg-6 col-xxl-4"><div class="card h-100">
    <div class="card-header d-flex justify-content-between align-items-center gap-2">
      <a class="fw-semibold" href="/roles/<?= e($id) ?>"><?= e($r['name']) ?></a>
      <span class="badge text-bg-secondary"><?= e($r['class']) ?></span>
    </div>
    <div class="card-body">
      <p class="small mb-2"><?= e($r['description']) ?></p>
      <?php if (!empty($r['extends'])): ?><p class="small text-body-secondary mb-2">Builds on the <?= e(LinTune\Domain\Roles::role($r['extends'])['name']) ?>.</p><?php endif; ?>
      <p class="small mb-1"><?php if ($x['group'] === null): ?>Not adopted.<?php else: ?>Adopted as <a href="/groups/<?= e($x['group']['id']) ?>"><?= e($x['group']['name']) ?></a>.<?php endif; ?></p>
      <p class="small mb-0">
        <span class="badge text-bg-success"><?= e($x['present']) ?> in place</span>
        <?php if ($x['missing'] > 0): ?><span class="badge text-bg-primary"><?= e($x['missing']) ?> to add</span><?php endif; ?>
        <?php if ($x['blocked'] > 0): ?><span class="badge text-bg-warning"><?= e($x['blocked']) ?> waiting for a repository</span><?php endif; ?>
        <span class="badge text-bg-light border"><?= e($x['listed']) ?> listed, not deployed</span>
      </p>
    </div>
  </div></div>
<?php endforeach; ?>
</div>
