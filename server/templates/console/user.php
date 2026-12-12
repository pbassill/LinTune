<?php
use LinTune\Console\Ui;
use LinTune\Domain\Directory;
$locked = $u['locked_until'] !== null && strtotime($u['locked_until'] . ' UTC') > time();
$can = $auth->can('users.manage');
$current = in_array($u['status'], ['staged', 'active', 'disabled'], true);
$codeField = fn(string $id) => Ui::stepUp($id);
?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/users">People</a></li><li class="breadcrumb-item active" aria-current="page"><?= e($u['username']) ?></li></ol></nav>
<div class="d-flex flex-wrap align-items-center gap-2 mb-1"><h1 class="h3 mb-0 me-2"><?= e($u['display_name']) ?></h1><?= Ui::userStatus($u['status']) ?><?= $locked ? '<span class="badge text-bg-danger">Portal locked</span>' : '' ?></div>
<p class="text-body-secondary"><span class="font-monospace"><?= e($u['username']) ?></span> · UID <span class="font-monospace"><?= e($u['uid']) ?></span><?= $u['email'] !== '' ? ' · ' . e($u['email']) : '' ?>
  · last login <?= Ui::time($u['last_login_at']) ?> · portal <?= Ui::time($u['last_portal_at']) ?><?= $u['status_reason'] !== '' ? ' · <em>' . e($u['status_reason']) . '</em>' : '' ?></p>

<?php if ($code !== null): ?>
<div class="card border-success mb-4"><div class="card-body">
  <h2 class="h5"><i class="fa-solid fa-ticket me-2" aria-hidden="true"></i>Enrolment code</h2>
  <p>Give this to <?= e($u['display_name']) ?> by a separate channel, in person or by phone. With it they set their password and authenticator in the self-service portal. It works once, for <?= e(Directory::ENROLMENT_HOURS) ?> hours, and is shown only now.</p>
  <p class="lt-code user-select-all mb-0 fs-5" id="enrolment-code"><?= e($code) ?></p>
</div></div>
<?php endif; ?>

<div class="row g-4">
  <div class="col-xl-7">
    <div class="card mb-4"><div class="card-header"><i class="fa-solid fa-people-group me-2" aria-hidden="true"></i>User groups</div><div class="card-body">
      <p class="small text-body-secondary">A person can log in to the systems that their groups are granted. A change reaches each system at its next check-in.</p>
      <ul class="list-group mb-3">
        <?php foreach ($memberOf as $g): ?>
        <li class="list-group-item d-flex justify-content-between align-items-center"><a class="font-monospace" href="/user-groups/<?= e($g['id']) ?>"><?= e($g['name']) ?></a>
          <?php if ($can): ?><form method="post" action="/users/<?= e($u['id']) ?>/groups"><?= Ui::csrf($csrf) ?><input type="hidden" name="op" value="remove"><input type="hidden" name="group_id" value="<?= e($g['id']) ?>"><button class="btn btn-sm btn-outline-secondary" type="submit">Remove</button></form><?php endif; ?></li>
        <?php endforeach; ?>
        <?php if ($memberOf === []): ?><li class="list-group-item text-body-secondary">In no group: this person can log in nowhere.</li><?php endif; ?>
      </ul>
      <?php if ($can && $current && $available !== []): ?>
      <form class="d-flex gap-2" method="post" action="/users/<?= e($u['id']) ?>/groups"><?= Ui::csrf($csrf) ?><input type="hidden" name="op" value="add">
        <label class="visually-hidden" for="group_id">Group</label><select class="form-select form-select-sm w-auto" id="group_id" name="group_id"><?php foreach ($available as $g): ?><option value="<?= e($g['id']) ?>"><?= e($g['name']) ?></option><?php endforeach; ?></select>
        <button class="btn btn-sm btn-outline-primary" type="submit">Add to group</button></form>
      <?php endif; ?>
    </div></div>

    <div class="card mb-4"><div class="card-header"><i class="fa-solid fa-user-gear me-2" aria-hidden="true"></i>Administrative account</div><div class="card-body">
      <?php if ($account === null): ?>
        <p>None. Someone who administers systems is given a separate account, <span class="font-monospace"><?= e($u['username'] . Directory::ADMIN_SUFFIX) ?></span>, in the sysadmin group, the only group that may use sudo. Creating it needs a second global administrator’s approval.</p>
      <?php else: ?>
        <p><span class="font-monospace"><?= e($account['username']) ?></span> · UID <span class="font-monospace"><?= e($account['uid']) ?></span> · <?= Ui::userStatus($account['status']) ?> · last login <?= Ui::time($account['last_login_at']) ?>
          · password <?= $account['password_hash'] !== null ? 'set ' . Ui::time($account['password_changed_at']) : 'not yet set' ?></p>
        <?php $live = array_filter($keys, fn($k) => $k['revoked_at'] === null); ?>
        <p class="small mb-1"><?= count($live) ?> security key<?= count($live) === 1 ? '' : 's' ?> registered<?= $live ? ':' : '.' ?></p>
        <?php if ($live): ?><ul class="small font-monospace"><?php foreach ($live as $k): ?><li><?= e($k['fingerprint']) ?><?= $k['label'] !== '' ? ' (' . e($k['label']) . ')' : '' ?></li><?php endforeach; ?></ul><?php endif; ?>
        <?php if ($certs): ?><p class="small mb-2">Latest certificate: <?= e($certs[0]['status']) ?>, <?= $certs[0]['valid_before'] ? 'valid until ' . Ui::utc($certs[0]['valid_before']) : 'requested ' . Ui::utc($certs[0]['requested_at']) ?>.</p><?php endif; ?>
      <?php endif; ?>
      <?php if ($can): ?>
        <?php if ($pendingAdmin): ?>
          <div class="alert alert-info mb-0" role="status">A request is waiting for approval under <a href="/approvals">Approvals</a>.</div>
        <?php elseif ($account === null || $account['status'] !== 'active'): ?>
          <?php if ($u['status'] === 'active'): ?>
          <form method="post" action="/users/<?= e($u['id']) ?>/admin-account"><?= Ui::csrf($csrf) ?><button class="btn btn-outline-primary btn-sm" type="submit"><?= $account ? 'Ask to restore it' : 'Ask for an administrative account' ?></button></form>
          <?php else: ?><p class="small text-body-secondary mb-0">Only an active, enrolled person can be given one.</p><?php endif; ?>
        <?php else: ?>
          <div class="d-flex flex-wrap gap-2">
          <form method="post" action="/users/<?= e($u['id']) ?>/admin-account/revoke"><?= Ui::csrf($csrf) ?><button class="btn btn-outline-danger btn-sm" type="submit" data-confirm="Withdraw administrative access now? The account is disabled on every system and its keys revoked.">Withdraw administrative access</button></form>
          <?php if ($account['password_hash'] !== null): ?><form method="post" action="/users/<?= e($u['id']) ?>/admin-account/password"><?= Ui::csrf($csrf) ?><button class="btn btn-outline-secondary btn-sm" type="submit">Clear a forgotten password</button></form><?php endif; ?>
          </div>
        <?php endif; ?>
      <?php endif; ?>
    </div></div>

    <div class="card mb-4"><div class="card-header"><i class="fa-solid fa-key me-2" aria-hidden="true"></i>Security keys</div><div class="card-body">
      <?php if ($heldKeys === []): ?>
        <p class="mb-2">Holds no security key. Issue one from <a href="/security-keys">Security keys</a>; two each is the aim, one carried and one kept safely.</p>
      <?php else: ?>
        <ul class="list-group mb-3"><?php foreach ($heldKeys as $k): ?>
          <li class="list-group-item d-flex justify-content-between align-items-center gap-2">
            <span><span class="font-monospace"><?= e($k['serial']) ?></span> · <?= e($k['model']) ?> <span class="small font-monospace"><?= e($k['firmware']) ?></span>
              <?php foreach ($k['advisories'] as $a): ?><span class="badge text-bg-warning"><?= e($a['id']) ?></span><?php endforeach; ?></span>
            <?php if ($auth->can('keys.manage')): ?><form method="post" action="/security-keys/<?= e($k['id']) ?>/status"><?= Ui::csrf($csrf) ?><input type="hidden" name="to" value="lost"><input type="hidden" name="back" value="<?= e($u['id']) ?>"><input type="hidden" name="reason" value="reported to the helpdesk">
              <button class="btn btn-sm btn-outline-danger" type="submit" data-confirm="Mark this key lost? Everything it holds is withdrawn at once.">Lost</button></form><?php endif; ?>
          </li><?php endforeach; ?></ul>
      <?php endif; ?>
      <p class="small mb-2"><?= count($u2f) ?> sign-in credential<?= count($u2f) === 1 ? '' : 's' ?> for workstations<?= count($u2f) === 0 ? ': this person cannot yet sign in where a key is required. They add one in the portal.' : '.' ?></p>
      <?php foreach ($bypasses as $b): ?>
        <div class="alert alert-warning small py-2" role="status">May sign in to <?= e($b['hostname'] ?: $b['system_id']) ?> without a key until <?= Ui::utc($b['expires_at']) ?>: <?= e($b['reason']) ?></div>
      <?php endforeach; ?>
      <?php if ($auth->can('users.manage') && $u['status'] === 'active' && $workstations !== []): ?>
      <details><summary class="small">Let them sign in without a key, for a day at most</summary>
        <form class="mt-2" method="post" action="/users/<?= e($u['id']) ?>/bypass"><?= Ui::csrf($csrf) ?>
          <div class="row g-2">
            <div class="col-sm-6"><label class="form-label small" for="system_id">Workstation</label><select class="form-select form-select-sm" id="system_id" name="system_id"><?php foreach ($workstations as $w): ?><option value="<?= e($w['id']) ?>"><?= e($w['hostname'] ?: $w['id']) ?></option><?php endforeach; ?></select></div>
            <div class="col-sm-2"><label class="form-label small" for="hours">Hours</label><input class="form-control form-control-sm" id="hours" name="hours" type="number" min="1" max="24" value="8"></div>
            <div class="col-sm-4"><label class="form-label small" for="breason">Reason</label><input class="form-control form-control-sm" id="breason" name="reason" required minlength="5" maxlength="200" placeholder="Key left at home"></div>
          </div>
          <button class="btn btn-sm btn-outline-warning mt-2" type="submit">Ask for a bypass</button>
          <p class="form-text mb-0">A second global administrator approves it, the SOC is told, and it ends by itself.</p>
        </form></details>
      <?php endif; ?>
    </div></div>

    <div class="card"><div class="card-header"><i class="fa-solid fa-scroll me-2" aria-hidden="true"></i>Recent activity</div>
      <ul class="list-group list-group-flush">
      <?php foreach ($history as $r): ?>
        <li class="list-group-item small d-flex justify-content-between gap-2"><span><?= Ui::action($r['action']) ?> <?= e($r['actor_name']) ?></span><span class="text-nowrap"><?= Ui::utc($r['at']) ?></span></li>
      <?php endforeach; ?>
      </ul>
    </div>
  </div>

  <div class="col-xl-5">
    <?php if ($can): ?>
    <?php if ($current): ?>
    <div class="card mb-4"><div class="card-header">Details</div><div class="card-body">
      <form method="post" action="/users/<?= e($u['id']) ?>/update"><?= Ui::csrf($csrf) ?>
        <div class="mb-2"><label class="form-label" for="display_name">Full name</label><input class="form-control" id="display_name" name="display_name" value="<?= e($u['display_name']) ?>" required maxlength="100"></div>
        <div class="mb-2"><label class="form-label" for="email">Email</label><input class="form-control" id="email" name="email" type="email" value="<?= e($u['email']) ?>" maxlength="254"></div>
        <div class="mb-2"><label class="form-label" for="shell">Shell</label><select class="form-select" id="shell" name="shell"><?php foreach ($shells as $s): ?><option<?= $s === $u['shell'] ? ' selected' : '' ?>><?= e($s) ?></option><?php endforeach; ?></select></div>
        <div class="mb-3"><label class="form-label" for="expires_on">End date</label><input class="form-control" id="expires_on" name="expires_on" type="date" value="<?= e($u['expires_on'] ?? '') ?>">
          <div class="form-text">For contractors and others with a fixed term: their accounts stop working on this date, on every system, even one out of contact.</div></div>
        <button class="btn btn-outline-primary btn-sm" type="submit">Save</button>
      </form>
    </div></div>
    <?php endif; ?>
    <div class="card mb-4"><div class="card-header">Sign-in</div><div class="card-body d-flex flex-column gap-2">
      <p class="small mb-1"><?= $u['totp_secret_enc'] !== null ? 'Authenticator enrolled.' : 'No authenticator yet.' ?> <?= $u['enrolment_code_hash'] !== null ? 'An enrolment code is outstanding until ' . Ui::utc($u['enrolment_expires_at']) . '.' : '' ?></p>
      <?php if (in_array($u['status'], ['staged', 'active'], true)): ?>
      <form class="d-flex flex-wrap gap-2" method="post" action="/users/<?= e($u['id']) ?>/enrolment"><?= Ui::csrf($csrf) ?><?= $codeField('code-enrol') ?>
        <button class="btn btn-sm btn-outline-warning" type="submit">Issue a new enrolment code</button></form>
      <p class="form-text mt-0">For a lost phone or forgotten password with no recovery code left. Their authenticator stops working at once.</p>
      <?php endif; ?>
      <?php if ($locked): ?>
      <form method="post" action="/users/<?= e($u['id']) ?>/unlock"><?= Ui::csrf($csrf) ?><button class="btn btn-sm btn-outline-secondary" type="submit">Clear the portal lockout</button></form>
      <?php endif; ?>
    </div></div>
    <div class="card"><div class="card-header">Access</div><div class="card-body d-flex flex-column gap-3">
      <?php if (in_array($u['status'], ['staged', 'active'], true)): ?>
      <form method="post" action="/users/<?= e($u['id']) ?>/status"><?= Ui::csrf($csrf) ?><input type="hidden" name="op" value="disable">
        <label class="form-label small" for="reason">Reason</label><input class="form-control form-control-sm mb-2" id="reason" name="reason" required maxlength="200" placeholder="For example: long-term leave">
        <button class="btn btn-sm btn-outline-danger" type="submit">Disable</button></form>
      <?php elseif ($u['status'] === 'disabled'): ?>
      <form method="post" action="/users/<?= e($u['id']) ?>/status"><?= Ui::csrf($csrf) ?><input type="hidden" name="op" value="enable"><button class="btn btn-sm btn-outline-success" type="submit">Enable</button></form>
      <?php endif; ?>
      <?php if ($current): ?>
      <form method="post" action="/users/<?= e($u['id']) ?>/status"><?= Ui::csrf($csrf) ?><input type="hidden" name="op" value="delete">
        <p class="small mb-1">Deleting disables the account everywhere at once and removes it from every system after the retention period. It can be restored until then.</p>
        <label class="form-label small" for="dreason">Reason</label><input class="form-control form-control-sm mb-2" id="dreason" name="reason" maxlength="200" placeholder="For example: left the company">
        <label class="form-label small" for="confirm">Type “delete” to confirm</label>
        <div class="d-flex gap-2"><input class="form-control form-control-sm" id="confirm" name="confirm" required autocomplete="off"><button class="btn btn-sm btn-danger" type="submit">Delete</button></div></form>
      <?php elseif ($u['status'] === 'deleted'): ?>
      <p class="small mb-1">Deleted <?= Ui::utc($u['deleted_at']) ?>.</p>
      <form method="post" action="/users/<?= e($u['id']) ?>/status"><?= Ui::csrf($csrf) ?><input type="hidden" name="op" value="restore"><button class="btn btn-sm btn-outline-success" type="submit">Restore</button></form>
      <?php else: ?>
      <p class="small mb-0">Removed <?= Ui::utc($u['removed_at']) ?>. The name and numeric ID are never issued again.</p>
      <?php endif; ?>
    </div></div>
    <?php endif; ?>
  </div>
</div>
