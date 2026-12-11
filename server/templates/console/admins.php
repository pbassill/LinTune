<?php use LinTune\Console\Ui; ?>
<h1 class="h3 mb-3">Administrators</h1>
<p class="lt-lede">Every administrator signs in with a password and an authenticator code. In this release administrators are added from the server's shell with <code>lintune-admin create-admin</code>, which is recorded in the audit record; adding them from the console follows with the hardware-key work.</p>
<div class="table-responsive"><table class="table align-middle">
  <thead><tr><th scope="col">Username</th><th scope="col">Name</th><th scope="col">Role</th><th scope="col">Second factor</th><th scope="col">State</th><th scope="col">Last sign-in</th></tr></thead>
  <tbody><?php foreach ($admins as $a): ?>
    <tr><td class="font-monospace"><?= e($a['username']) ?></td><td><?= e($a['display_name']) ?><div class="small text-body-secondary"><?= e($a['email']) ?></div></td>
    <td><?= e(['global_admin' => 'Global administrator', 'systems_admin' => 'Systems administrator', 'auditor' => 'Auditor'][$a['role']] ?? $a['role']) ?></td>
    <td><?= $a['has_mfa'] ? '<span class="badge text-bg-success">Enrolled</span>' : '<span class="badge text-bg-warning">At next sign-in</span>' ?></td>
    <td><?= $a['status'] !== 'active' ? '<span class="badge text-bg-secondary">Disabled</span>' : ($a['locked_until'] !== null && strtotime($a['locked_until'] . ' UTC') > time() ? '<span class="badge text-bg-danger">Locked</span>' : 'Active') ?></td>
    <td><?= Ui::time($a['last_login_at']) ?></td></tr>
  <?php endforeach; ?></tbody>
</table></div>
