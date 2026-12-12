<?php use LinTune\Console\Ui; use LinTune\Domain\Directory; $sys = $g['kind'] === 'sysadmin'; ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/user-groups">User groups</a></li><li class="breadcrumb-item active" aria-current="page"><?= e($g['name']) ?></li></ol></nav>
<h1 class="h3 mb-1 font-monospace"><?= e($g['name']) ?><?php if ($sys): ?> <span class="badge text-bg-danger fs-6 align-middle">root</span><?php endif; ?></h1>
<p class="lt-lede">GID <span class="font-monospace"><?= e($g['gid']) ?></span>. <?= e($g['description']) ?></p>
<div class="row g-4">
  <div class="col-xl-6">
    <div class="card"><div class="card-header"><i class="fa-solid fa-users me-2" aria-hidden="true"></i>Members</div><div class="card-body">
      <ul class="list-group mb-3">
        <?php foreach ($members as $m): ?>
        <li class="list-group-item d-flex justify-content-between align-items-center gap-2">
          <span><a href="/users/<?= e($m['kind'] === 'admin' && $m['person_id'] ? $m['person_id'] : $m['id']) ?>" class="font-monospace"><?= e($m['username']) ?></a> <span class="small text-body-secondary"><?= e($m['display_name']) ?></span> <?= Ui::userStatus($m['status']) ?></span>
          <?php if (!$sys && $auth->can('users.manage')): ?><form method="post" action="/user-groups/<?= e($g['id']) ?>/members"><?= Ui::csrf($csrf) ?><input type="hidden" name="op" value="remove"><input type="hidden" name="user_id" value="<?= e($m['id']) ?>"><button class="btn btn-sm btn-outline-secondary" type="submit">Remove</button></form><?php endif; ?>
        </li>
        <?php endforeach; ?>
        <?php if ($members === []): ?><li class="list-group-item text-body-secondary">No members.</li><?php endif; ?>
      </ul>
      <?php if ($sys): ?>
        <p class="small mb-0">Administrative accounts join sysadmin when they are created, with a second administrator’s approval; ask for one from the person’s page. Withdrawing one is immediate.</p>
      <?php elseif ($auth->can('users.manage') && $candidates !== []): ?>
        <form class="d-flex gap-2" method="post" action="/user-groups/<?= e($g['id']) ?>/members"><?= Ui::csrf($csrf) ?><input type="hidden" name="op" value="add">
          <label class="visually-hidden" for="user_id">Person</label><select class="form-select form-select-sm" id="user_id" name="user_id"><?php foreach ($candidates as $c): ?><option value="<?= e($c['id']) ?>"><?= e($c['display_name'] . ' (' . $c['username'] . ')') ?></option><?php endforeach; ?></select>
          <button class="btn btn-sm btn-outline-primary text-nowrap" type="submit">Add member</button></form>
      <?php endif; ?>
    </div></div>
    <?php if (!$sys && $auth->can('users.manage')): ?>
    <form class="mt-3" method="post" action="/user-groups/<?= e($g['id']) ?>/delete"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-danger" type="submit" data-confirm="Delete this group and its grants? Its members lose the access it gave at each system's next check-in.">Delete group</button></form>
    <?php endif; ?>
  </div>
  <div class="col-xl-6">
    <div class="card"><div class="card-header"><i class="fa-solid fa-door-open me-2" aria-hidden="true"></i>Grants</div><div class="card-body">
      <ul class="list-group mb-3">
        <?php foreach ($grants as $x): ?>
        <li class="list-group-item d-flex justify-content-between align-items-center gap-2">
          <span>May log in to <a href="/groups/<?= e($x['system_group_id']) ?>"><?= e($x['system_group']) ?></a><?php if ($x['role'] !== null): ?>, with sudo role <span class="font-monospace"><?= e($x['role']) ?></span><?php endif; ?></span>
          <?php if ($auth->can('access.manage')): ?><form method="post" action="/grants/<?= e($x['id']) ?>/revoke"><?= Ui::csrf($csrf) ?><input type="hidden" name="back" value="<?= e($g['id']) ?>"><button class="btn btn-sm btn-outline-danger" type="submit">Withdraw</button></form><?php endif; ?>
        </li>
        <?php endforeach; ?>
        <?php if ($grants === []): ?><li class="list-group-item text-body-secondary">None: members of this group can log in nowhere.</li><?php endif; ?>
      </ul>
      <?php if ($auth->can('access.manage')): ?>
      <form method="post" action="/user-groups/<?= e($g['id']) ?>/grants"><?= Ui::csrf($csrf) ?>
        <div class="row g-2 align-items-end">
          <div class="col-sm"><label class="form-label small" for="system_group_id">System group</label><select class="form-select form-select-sm" id="system_group_id" name="system_group_id"><?php foreach ($systemGroups as $s): ?><option value="<?= e($s['id']) ?>"><?= e($s['name']) ?></option><?php endforeach; ?></select></div>
          <?php if ($sys): ?><div class="col-sm"><label class="form-label small" for="sudo_role_id">Sudo role</label><select class="form-select form-select-sm" id="sudo_role_id" name="sudo_role_id"><option value="">none (log in only)</option><?php foreach ($roles as $r): ?><option value="<?= e($r['id']) ?>"><?= e($r['name']) ?></option><?php endforeach; ?></select></div><?php endif; ?>
          <div class="col-sm-auto"><button class="btn btn-sm btn-outline-primary" type="submit">Grant</button></div>
        </div>
      </form>
      <?php endif; ?>
    </div></div>
  </div>
</div>
