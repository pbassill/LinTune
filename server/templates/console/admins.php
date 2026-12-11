<?php use LinTune\Console\Ui; ?>
<h1 class="h3 mb-3">Administrators</h1>
<p class="lt-lede">Every administrator signs in with a password and an authenticator code. A new administrator receives a temporary password, which they must replace at first sign-in, when they also enrol their authenticator. Changes to administrators ask for your own authenticator code again.</p>

<?php if ($created !== null): ?>
<div class="card border-success mb-4"><div class="card-body">
  <h2 class="h5"><i class="fa-solid fa-user-plus me-2" aria-hidden="true"></i>Administrator <?= e($created['username']) ?> created</h2>
  <p>Give them this temporary password by a different channel from the one you use to tell them their username. It is shown once.</p>
  <p class="lt-code user-select-all mb-2 fs-5"><?= e($created['password']) ?></p>
  <button class="btn btn-sm btn-outline-secondary" type="button" data-copy="<?= e($created['password']) ?>"><i class="fa-solid fa-copy me-1" aria-hidden="true"></i>Copy</button>
</div></div>
<?php endif; ?>

<div class="row g-4">
<div class="col-xl-8">
<div class="table-responsive"><table class="table align-middle">
  <thead><tr><th scope="col">Username</th><th scope="col">Name</th><th scope="col">Role</th><th scope="col">Second factor</th><th scope="col">State</th><th scope="col">Last sign-in</th></tr></thead>
  <tbody><?php foreach ($admins as $a): ?>
    <tr><td class="font-monospace"><a href="/admins/<?= e($a['id']) ?>"><?= e($a['username']) ?></a></td><td><?= e($a['display_name']) ?><div class="small text-body-secondary"><?= e($a['email']) ?></div></td>
    <td><?= e($roles[$a['role']] ?? $a['role']) ?></td>
    <td><?= $a['has_mfa'] ? '<span class="badge text-bg-success">Enrolled</span>' : '<span class="badge text-bg-warning">At next sign-in</span>' ?></td>
    <td><?= $a['status'] !== 'active' ? '<span class="badge text-bg-secondary">Disabled</span>' : ($a['locked_until'] !== null && strtotime($a['locked_until'] . ' UTC') > time() ? '<span class="badge text-bg-danger">Locked</span>' : 'Active') ?></td>
    <td><?= Ui::time($a['last_login_at']) ?></td></tr>
  <?php endforeach; ?></tbody>
</table></div>
</div>
<div class="col-xl-4">
  <div class="card"><div class="card-header"><i class="fa-solid fa-user-plus me-2" aria-hidden="true"></i>Add an administrator</div><div class="card-body">
    <form method="post" action="/admins"><?= Ui::csrf($csrf) ?>
      <div class="mb-3"><label class="form-label" for="username">Username</label><input class="form-control" id="username" name="username" required pattern="[a-z][a-z0-9._\-]{1,63}" autocomplete="off"></div>
      <div class="mb-3"><label class="form-label" for="display_name">Full name</label><input class="form-control" id="display_name" name="display_name" maxlength="200"></div>
      <div class="mb-3"><label class="form-label" for="email">Email</label><input class="form-control" id="email" name="email" type="email" required maxlength="254"></div>
      <div class="mb-3"><label class="form-label" for="role">Role</label>
        <select class="form-select" id="role" name="role"><?php foreach ($roles as $k => $v): ?><option value="<?= e($k) ?>"<?= $k === 'systems_admin' ? ' selected' : '' ?>><?= e($v) ?></option><?php endforeach; ?></select>
        <div class="form-text">Global administrators manage administrators and everything else; systems administrators manage systems, groups and enrolment; auditors can only look.</div></div>
      <div class="mb-3"><label class="form-label" for="code">Your authenticator code</label><input class="form-control font-monospace" id="code" name="code" inputmode="numeric" pattern="[0-9 ]{6,7}" maxlength="7" autocomplete="one-time-code" required></div>
      <button class="btn btn-primary" type="submit">Add administrator</button>
    </form>
  </div></div>
</div>
</div>
