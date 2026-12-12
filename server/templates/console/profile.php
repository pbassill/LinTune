<?php use LinTune\Console\Ui; ?>
<h1 class="h3 mb-3">Your profile</h1>
<?php if ($must): ?><div class="alert alert-warning" role="alert"><i class="fa-solid fa-key me-2" aria-hidden="true"></i>Please choose a new password before continuing. Your first password was set by someone else.</div><?php endif; ?>
<?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
<div class="row g-4">
  <div class="col-lg-6">
    <div class="card"><div class="card-header"><i class="fa-solid fa-key me-2" aria-hidden="true"></i>Change password</div><div class="card-body">
      <form method="post" action="/profile/password"><?= Ui::csrf($csrf) ?>
        <div class="mb-3"><label class="form-label" for="current">Current password</label><input class="form-control" id="current" name="current" type="password" autocomplete="current-password" required></div>
        <div class="mb-3"><label class="form-label" for="new">New password</label><input class="form-control" id="new" name="new" type="password" autocomplete="new-password" minlength="12" required aria-describedby="newhelp">
          <div id="newhelp" class="form-text">At least 12 characters. A passphrase of several unrelated words works well. Common passwords are refused.</div></div>
        <div class="mb-3"><label class="form-label" for="again">New password again</label><input class="form-control" id="again" name="again" type="password" autocomplete="new-password" minlength="12" required></div>
        <div class="mb-3"><?= Ui::stepUp('code', 'md') ?></div>
        <button class="btn btn-primary" type="submit">Change password</button>
      </form>
    </div></div>
  </div>
  <?php if (!$must): ?>
  <div class="col-lg-6">
    <div class="card mb-4" id="keys"><div class="card-header"><i class="fa-solid fa-key me-2" aria-hidden="true"></i>Security keys</div><div class="card-body">
      <?php if ($keys === []): ?>
        <p>You sign in with your authenticator app. Register a security key, such as a YubiKey, and it becomes your second factor: the app is then no longer accepted, so a stolen code is of no use to anyone.</p>
      <?php else: ?>
        <p class="small">You sign in, and confirm sensitive actions, with one of these keys. Register a second as a spare.</p>
        <ul class="list-group mb-3"><?php foreach ($keys as $k): ?>
          <li class="list-group-item d-flex justify-content-between align-items-center gap-2"><span><?= e($k['label'] !== '' ? $k['label'] : 'Security key') ?>
            <span class="small text-body-secondary">· added <?= Ui::utc($k['created_at']) ?> · <?= $k['last_used_at'] ? 'last used ' . Ui::utc($k['last_used_at']) : 'not yet used' ?><?= (int) $k['attested'] ? ' · <i class="fa-solid fa-certificate" title="Proved genuine"></i>' : '' ?></span></span>
            <?php if (count($keys) > 1): ?><form class="d-flex gap-2" method="post" action="/profile/keys/<?= e($k['id']) ?>/revoke"><?= Ui::csrf($csrf) ?><?= Ui::stepUp('code-k-' . $k['id']) ?><button class="btn btn-sm btn-outline-danger" type="submit">Remove</button></form><?php endif; ?></li>
        <?php endforeach; ?></ul>
      <?php endif; ?>
      <form method="post" action="/profile/keys"><?= Ui::csrf($csrf) ?>
        <div class="mb-2"><label class="form-label" for="label">Name for this key</label><input class="form-control" id="label" name="label" maxlength="100" required placeholder="Blue YubiKey"></div>
        <?php if ($keys === []): ?><div class="mb-2"><label class="form-label" for="key-code">Code from your authenticator app</label><input class="form-control lt-code" id="key-code" name="code" inputmode="numeric" autocomplete="one-time-code" required pattern="[0-9]{6}" maxlength="6"></div>
        <?php else: ?><p class="small text-body-secondary">To add a spare, sign in with a key you hold; then you have fifteen minutes.</p><?php endif; ?>
        <?= Ui::keyButton('create', $keyOptions, 'Register a security key', 'btn btn-outline-primary') ?>
      </form>
    </div></div>
    <div class="card"><div class="card-header"><i class="fa-solid fa-palette me-2" aria-hidden="true"></i>Display</div><div class="card-body">
      <form method="post" action="/profile/theme"><?= Ui::csrf($csrf) ?>
        <fieldset class="mb-3"><legend class="form-label fs-6">Theme</legend>
        <?php foreach (['auto' => 'Follow my device', 'light' => 'Light', 'dark' => 'Dark', 'vt100' => 'Terminal (VT100)'] as $k => $v): ?>
          <div class="form-check"><input class="form-check-input" type="radio" name="theme" id="theme-<?= e($k) ?>" value="<?= e($k) ?>"<?= $admin['theme'] === $k ? ' checked' : '' ?>><label class="form-check-label" for="theme-<?= e($k) ?>"><?= e($v) ?></label></div>
        <?php endforeach; ?></fieldset>
        <div class="mb-3"><label class="form-label" for="vt100_variant">Terminal phosphor</label>
          <select class="form-select w-auto" id="vt100_variant" name="vt100_variant"><?php foreach (['green' => 'Green', 'amber' => 'Amber', 'white' => 'White'] as $k => $v): ?><option value="<?= e($k) ?>"<?= $admin['vt100_variant'] === $k ? ' selected' : '' ?>><?= e($v) ?></option><?php endforeach; ?></select></div>
        <button class="btn btn-primary" type="submit">Save</button>
      </form>
    </div></div>
  </div>
  <?php endif; ?>
</div>
