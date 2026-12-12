<?php use LinTune\Console\Ui; use LinTune\Domain\Directory; ?>
<div class="d-flex flex-wrap justify-content-between align-items-start gap-2">
  <div>
    <h1 class="h3 mb-1">People</h1>
    <p class="lt-lede">Everyone who logs in to a managed system. Each person has one everyday account; those who administer systems also have a separate administrative account, which alone may use sudo. Numeric IDs are never issued twice.</p>
  </div>
</div>
<div class="row g-3 mb-3">
  <?php foreach (['active' => ['Active', 'fa-user-check'], 'staged' => ['Not yet enrolled', 'fa-hourglass-half'], 'disabled' => ['Disabled', 'fa-user-slash'], 'deleted' => ['Awaiting removal', 'fa-trash'], 'admins' => ['Administrative accounts', 'fa-user-gear']] as $k => [$label, $icon]): ?>
  <div class="col-6 col-md"><a class="card text-decoration-none h-100<?= $filter === $k ? ' border-primary' : '' ?>" href="/users?filter=<?= e($k) ?>"><div class="card-body py-2">
    <div class="small text-body-secondary"><i class="fa-solid <?= e($icon) ?> me-1" aria-hidden="true"></i><?= e($label) ?></div><div class="fs-4"><?= e($counts[$k]) ?></div></div></a></div>
  <?php endforeach; ?>
</div>
<div class="row g-4">
  <div class="col-xl-8">
    <form class="d-flex gap-2 mb-3" method="get" action="/users" role="search">
      <input type="hidden" name="filter" value="<?= e($filter) ?>">
      <label class="visually-hidden" for="q">Search people</label>
      <input class="form-control" id="q" name="q" value="<?= e($q) ?>" placeholder="Name, username or email" maxlength="100">
      <button class="btn btn-outline-secondary" type="submit"><i class="fa-solid fa-magnifying-glass" aria-hidden="true"></i><span class="visually-hidden">Search</span></button>
      <?php if ($filter !== '' || $q !== ''): ?><a class="btn btn-outline-secondary text-nowrap" href="/users">Show all</a><?php endif; ?>
    </form>
    <div class="table-responsive"><table class="table align-middle">
      <thead><tr><th scope="col">Person</th><th scope="col">Username</th><th scope="col">UID</th><th scope="col">Groups</th><th scope="col">State</th><th scope="col">Last login</th></tr></thead>
      <tbody><?php foreach ($users as $u): ?>
        <tr><td><a href="/users/<?= e($u['id']) ?>"><?= e($u['display_name']) ?></a><?php if ($u['email'] !== ''): ?><div class="small text-body-secondary"><?= e($u['email']) ?></div><?php endif; ?></td>
        <td class="font-monospace"><?= e($u['username']) ?><?php if ($u['admin_username']): ?><div class="small"><i class="fa-solid fa-user-gear me-1 <?= $u['admin_status'] === 'active' ? 'text-primary' : 'text-body-secondary' ?>" title="Administrative account" aria-hidden="true"></i><?= e($u['admin_username']) ?></div><?php endif; ?></td>
        <td class="font-monospace small"><?= e($u['uid']) ?></td>
        <td class="small"><?= e($u['group_names'] ?? '') ?></td>
        <td><?= Ui::userStatus($u['status']) ?></td>
        <td class="small"><?= Ui::time($u['last_login_at']) ?></td></tr>
      <?php endforeach; ?>
      <?php if ($users === []): ?><tr><td colspan="6" class="text-body-secondary">Nobody matches.</td></tr><?php endif; ?></tbody>
    </table></div>
  </div>
  <div class="col-xl-4">
    <?php if ($auth->can('users.manage')): ?>
    <div class="card mb-4"><div class="card-header"><i class="fa-solid fa-user-plus me-2" aria-hidden="true"></i>Add a person</div><div class="card-body">
      <form method="post" action="/users"><?= Ui::csrf($csrf) ?>
        <div class="mb-2"><label class="form-label" for="display_name">Full name</label><input class="form-control" id="display_name" name="display_name" required maxlength="100"></div>
        <div class="row g-2 mb-2">
          <div class="col-sm-6"><label class="form-label" for="username">Username</label><input class="form-control font-monospace" id="username" name="username" required maxlength="28" pattern="[a-z][a-z0-9_\-]{0,27}" autocomplete="off"></div>
          <div class="col-sm-6"><label class="form-label" for="start_date">Start date</label><input class="form-control" id="start_date" name="start_date" type="date"></div>
        </div>
        <div class="mb-2"><label class="form-label" for="expires_on">End date, if the role ends</label><input class="form-control" id="expires_on" name="expires_on" type="date" min="<?= e($today) ?>"></div>
        <div class="mb-2"><label class="form-label" for="email">Email</label><input class="form-control" id="email" name="email" type="email" maxlength="254"><div class="form-text">For notices when their password or sign-in changes.</div></div>
        <div class="mb-2"><label class="form-label" for="shell">Shell</label><select class="form-select" id="shell" name="shell"><?php foreach ($shells as $s): ?><option><?= e($s) ?></option><?php endforeach; ?></select></div>
        <?php if ($groups !== []): ?>
        <fieldset class="mb-3"><legend class="form-label fs-6">User groups</legend>
          <?php foreach ($groups as $g): ?><div class="form-check form-check-inline"><input class="form-check-input" type="checkbox" name="groups[]" value="<?= e($g['id']) ?>" id="g-<?= e($g['id']) ?>"><label class="form-check-label font-monospace" for="g-<?= e($g['id']) ?>"><?= e($g['name']) ?></label></div><?php endforeach; ?>
        </fieldset>
        <?php endif; ?>
        <button class="btn btn-primary" type="submit">Add person</button>
        <p class="form-text mb-0 mt-2">You are shown an enrolment code once. The person uses it in the self-service portal to choose a password and set up an authenticator.</p>
      </form>
    </div></div>
    <?php endif; ?>
    <div class="card"><div class="card-header"><i class="fa-solid fa-sliders me-2" aria-hidden="true"></i>Directory settings</div><div class="card-body">
      <?php if ($auth->can('access.manage')): ?>
      <form method="post" action="/users/settings"><?= Ui::csrf($csrf) ?>
        <div class="mb-2"><label class="form-label" for="inactivity_days">Disable accounts unused for (days)</label><input class="form-control" id="inactivity_days" name="inactivity_days" type="number" min="30" max="365" value="<?= e($settings['inactivity_days']) ?>"></div>
        <div class="mb-2"><label class="form-label" for="deletion_retention_days">Keep deleted accounts for (days)</label><input class="form-control" id="deletion_retention_days" name="deletion_retention_days" type="number" min="0" max="365" value="<?= e($settings['deletion_retention_days']) ?>"></div>
        <div class="mb-3"><label class="form-label" for="home_policy">When an account is removed, its home directory is</label><select class="form-select" id="home_policy" name="home_policy">
          <option value="retain"<?= $settings['home_policy'] === 'retain' ? ' selected' : '' ?>>kept, owned by root, for an administrator to review</option>
          <option value="remove"<?= $settings['home_policy'] === 'remove' ? ' selected' : '' ?>>deleted with the account</option></select></div>
        <button class="btn btn-outline-primary" type="submit">Save settings</button>
      </form>
      <?php else: ?>
      <p class="mb-0 small">Accounts unused for <?= e($settings['inactivity_days']) ?> days are disabled. Deleted accounts are kept for <?= e($settings['deletion_retention_days']) ?> days, then removed from every system; home directories are <?= $settings['home_policy'] === 'retain' ? 'kept' : 'deleted' ?>.</p>
      <?php endif; ?>
    </div></div>
  </div>
</div>
