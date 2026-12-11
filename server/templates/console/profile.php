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
        <div class="mb-3"><label class="form-label" for="code">Authenticator code</label><input class="form-control font-monospace" id="code" name="code" inputmode="numeric" pattern="[0-9 ]{6,7}" maxlength="7" autocomplete="one-time-code" required></div>
        <button class="btn btn-primary" type="submit">Change password</button>
      </form>
    </div></div>
  </div>
  <?php if (!$must): ?>
  <div class="col-lg-6">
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
