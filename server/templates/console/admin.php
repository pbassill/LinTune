<?php
use LinTune\Console\Ui;
$locked = $t['locked_until'] !== null && strtotime($t['locked_until'] . ' UTC') > time();
$codeField = function (string $id) { return '<label class="visually-hidden" for="' . e($id) . '">Your authenticator code</label><input class="form-control form-control-sm font-monospace lt-code-input" id="' . e($id) . '" name="code" inputmode="numeric" pattern="[0-9 ]{6,7}" maxlength="7" autocomplete="one-time-code" placeholder="Your code" required>'; };
?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/admins">Administrators</a></li><li class="breadcrumb-item active" aria-current="page"><?= e($t['username']) ?></li></ol></nav>
<h1 class="h3 mb-1"><?= e($t['display_name']) ?></h1>
<p class="text-body-secondary"><span class="font-monospace"><?= e($t['username']) ?></span> · <?= e($t['email']) ?> · <?= e($roles[$t['role']] ?? $t['role']) ?>
  · <?= $t['status'] === 'active' ? 'Active' : 'Disabled' ?><?= $locked ? ' · <span class="badge text-bg-danger">Locked</span>' : '' ?>
  · second factor <?= $t['totp_secret_enc'] !== null ? 'enrolled' : 'not yet enrolled' ?></p>

<?php if ($password !== null): ?>
<div class="card border-success mb-4"><div class="card-body">
  <h2 class="h5"><i class="fa-solid fa-key me-2" aria-hidden="true"></i>New temporary password</h2>
  <p>Their sessions have been ended. Give them this password by a separate channel; they must replace it at their next sign-in. It is shown once.</p>
  <p class="lt-code user-select-all mb-0 fs-5"><?= e($password) ?></p>
</div></div>
<?php endif; ?>

<?php if ($self): ?>
  <div class="alert alert-info" role="status">This is your own account. Change your password and display settings on <a href="/profile">your profile</a>; another global administrator makes any other change.</div>
<?php else: ?>
<div class="row g-3 mb-4">
  <div class="col-lg-6"><div class="card h-100"><div class="card-header">Role</div><div class="card-body">
    <form class="d-flex flex-wrap gap-2" method="post" action="/admins/<?= e($t['id']) ?>/role"><?= Ui::csrf($csrf) ?>
      <label class="visually-hidden" for="role">Role</label>
      <select class="form-select form-select-sm w-auto" id="role" name="role"><?php foreach ($roles as $k => $v): ?><option value="<?= e($k) ?>"<?= $t['role'] === $k ? ' selected' : '' ?>><?= e($v) ?></option><?php endforeach; ?></select>
      <?= $codeField('code-role') ?><button class="btn btn-sm btn-outline-primary" type="submit">Change role</button></form>
  </div></div></div>
  <div class="col-lg-6"><div class="card h-100"><div class="card-header">Access</div><div class="card-body d-flex flex-column gap-2">
    <?php foreach (array_filter([
        $t['status'] === 'active' ? ['disable', 'Disable and sign out', 'btn-outline-danger'] : ['enable', 'Enable', 'btn-outline-success'],
        $locked ? ['unlock', 'Unlock', 'btn-outline-secondary'] : null,
        ['reset-password', 'Issue a new temporary password', 'btn-outline-secondary'],
        $t['totp_secret_enc'] !== null ? ['reset-mfa', 'Reset second factor', 'btn-outline-warning'] : null,
    ]) as [$op, $label, $cls]): ?>
    <form class="d-flex flex-wrap gap-2" method="post" action="/admins/<?= e($t['id']) ?>/<?= e($op) ?>"><?= Ui::csrf($csrf) ?>
      <?= $codeField('code-' . $op) ?><button class="btn btn-sm <?= e($cls) ?>" type="submit"><?= e($label) ?></button></form>
    <?php endforeach; ?>
  </div></div></div>
</div>
<?php endif; ?>

<div class="card"><div class="card-header"><i class="fa-solid fa-scroll me-2" aria-hidden="true"></i>Recent activity by or about this administrator</div>
  <ul class="list-group list-group-flush">
  <?php foreach ($history as $r): ?>
    <li class="list-group-item small d-flex justify-content-between gap-2"><span><?= Ui::action($r['action']) ?> <?= e($r['actor_name']) ?></span><span class="text-nowrap"><?= Ui::utc($r['at']) ?></span></li>
  <?php endforeach; ?>
  </ul>
</div>
