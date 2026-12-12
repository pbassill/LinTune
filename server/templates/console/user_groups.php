<?php use LinTune\Console\Ui; ?>
<ul class="nav nav-tabs mb-3"><li class="nav-item"><a class="nav-link active" aria-current="page" href="/user-groups">User groups and grants</a></li><li class="nav-item"><a class="nav-link" href="/sudo-roles">Sudo roles</a></li></ul>
<h1 class="h3 mb-1">User groups and grants</h1>
<p class="lt-lede">A grant lets the members of a user group log in to the systems of a system group. Only the sysadmin group, which holds administrative accounts and nothing else, may be granted a sudo role; that grant gives root and needs a second global administrator’s approval.</p>
<div class="row g-4">
  <div class="col-xl-8">
    <div class="table-responsive"><table class="table align-middle">
      <thead><tr><th scope="col">User group</th><th scope="col">GID</th><th scope="col">Members</th><th scope="col">Grants</th></tr></thead>
      <tbody><?php foreach ($groups as $g): ?>
        <tr><td><a class="font-monospace" href="/user-groups/<?= e($g['id']) ?>"><?= e($g['name']) ?></a><?php if ($g['kind'] === 'sysadmin'): ?> <span class="badge text-bg-danger">root</span><?php endif; ?><?php if ($g['description'] !== ''): ?><div class="small text-body-secondary"><?= e($g['description']) ?></div><?php endif; ?></td>
        <td class="font-monospace small"><?= e($g['gid']) ?></td><td><?= e($g['members']) ?></td><td><?= e($g['grant_count']) ?></td></tr>
      <?php endforeach; ?></tbody>
    </table></div>
    <h2 class="h5 mt-4">Every grant</h2>
    <div class="table-responsive"><table class="table table-sm align-middle">
      <thead><tr><th scope="col">User group</th><th scope="col">may log in to</th><th scope="col">with sudo role</th></tr></thead>
      <tbody><?php foreach ($grants as $x): ?>
        <tr><td class="font-monospace"><a href="/user-groups/<?= e($x['user_group_id']) ?>"><?= e($x['user_group']) ?></a></td><td><a href="/groups/<?= e($x['system_group_id']) ?>"><?= e($x['system_group']) ?></a></td><td class="font-monospace"><?= $x['role'] !== null ? e($x['role']) : '<span class="text-body-secondary">none</span>' ?></td></tr>
      <?php endforeach; ?>
      <?php if ($grants === []): ?><tr><td colspan="3" class="text-body-secondary">No grants yet: nobody can log in to a managed system.</td></tr><?php endif; ?></tbody>
    </table></div>
  </div>
  <?php if ($auth->can('users.manage')): ?>
  <div class="col-xl-4">
    <div class="card"><div class="card-header"><i class="fa-solid fa-plus me-2" aria-hidden="true"></i>New user group</div><div class="card-body">
      <form method="post" action="/user-groups"><?= Ui::csrf($csrf) ?>
        <div class="mb-3"><label class="form-label" for="name">Name</label><input class="form-control font-monospace" id="name" name="name" required maxlength="32" pattern="[a-z][a-z0-9_\-]{0,31}" placeholder="finance"><div class="form-text">This is the group’s name on every system, so lower-case letters, digits, hyphens and underscores.</div></div>
        <div class="mb-3"><label class="form-label" for="description">Description</label><textarea class="form-control" id="description" name="description" rows="2" maxlength="500"></textarea></div>
        <button class="btn btn-primary" type="submit">Create group</button>
      </form>
    </div></div>
  </div>
  <?php endif; ?>
</div>
