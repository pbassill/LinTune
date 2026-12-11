<div class="row justify-content-center"><div class="col-lg-9">
  <div class="card shadow-sm"><div class="card-body p-4">
    <h1 class="h4 mb-3"><i class="fa-solid fa-user-shield me-2" aria-hidden="true"></i><?= e($title) ?></h1>
    <?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
    <form method="post" action="/enrol/setup">
      <input type="hidden" name="_csrf" value="<?= e($csrf) ?>">
      <div class="row g-4">
        <div class="col-md-6">
          <h2 class="h6">1. Your password</h2>
          <p class="small text-body-secondary">You use it to log in to your computer and to this portal. At least twelve characters; a few unrelated words make a good one. It must not contain your username or be a commonly used password.</p>
          <div class="mb-3"><label class="form-label" for="password">New password</label><input class="form-control" id="password" name="password" type="password" required minlength="12" autocomplete="new-password"></div>
          <div class="mb-3"><label class="form-label" for="again">The same again</label><input class="form-control" id="again" name="again" type="password" required minlength="12" autocomplete="new-password"></div>
        </div>
        <div class="col-md-6">
          <h2 class="h6">2. Your authenticator</h2>
          <p class="small text-body-secondary">Scan this with an authenticator app, then enter the six-digit code it shows.</p>
          <div class="text-center my-2"><canvas class="lt-qr" data-qr="<?= e($uri) ?>" width="200" height="200" role="img" aria-label="QR code for your authenticator"></canvas></div>
          <p class="small mb-1">If you cannot scan it, enter this key by hand:</p>
          <p class="font-monospace small text-break user-select-all border rounded p-2"><?= e(trim(chunk_split($secret, 4, ' '))) ?></p>
          <div class="mb-3"><label class="form-label" for="code">Code from your authenticator</label><input class="form-control font-monospace" id="code" name="code" inputmode="numeric" pattern="[0-9 ]{6,7}" maxlength="7" autocomplete="one-time-code" required></div>
        </div>
      </div>
      <button class="btn btn-primary" type="submit">Finish setting up</button>
    </form>
  </div></div>
</div></div>
