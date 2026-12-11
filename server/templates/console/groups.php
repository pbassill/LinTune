<?php use LinTune\Console\Ui; ?>
<h1 class="h3 mb-3">Groups</h1>
<p class="lt-lede">Groups decide which configuration reaches which systems. The three built-in groups always contain every system, every workstation and every server; other groups hold the systems you place in them.</p>
<div class="row g-4">
  <div class="col-lg-8">
    <div class="table-responsive"><table class="table align-middle">
      <thead><tr><th scope="col">Group</th><th scope="col">Kind</th><th scope="col">Systems</th></tr></thead>
      <tbody><?php foreach ($groups as $g): ?>
        <tr><td><a href="/groups/<?= e($g['id']) ?>"><?= e($g['name']) ?></a><?php if ($g['description'] !== ''): ?><div class="small text-body-secondary"><?= e($g['description']) ?></div><?php endif; ?></td>
        <td><?= $g['kind'] === 'static' ? 'Chosen' : '<span class="badge text-bg-secondary">Built-in</span>' ?></td><td><?= e($g['members']) ?></td></tr>
      <?php endforeach; ?></tbody>
    </table></div>
  </div>
  <?php if ($auth->can('groups.manage')): ?>
  <div class="col-lg-4">
    <div class="card"><div class="card-header"><i class="fa-solid fa-plus me-2" aria-hidden="true"></i>New group</div><div class="card-body">
      <form method="post" action="/groups"><?= Ui::csrf($csrf) ?>
        <div class="mb-3"><label class="form-label" for="name">Name</label><input class="form-control" id="name" name="name" required maxlength="120"></div>
        <div class="mb-3"><label class="form-label" for="description">Description</label><textarea class="form-control" id="description" name="description" rows="2" maxlength="500"></textarea></div>
        <button class="btn btn-primary" type="submit">Create group</button>
      </form>
    </div></div>
  </div>
  <?php endif; ?>
</div>
