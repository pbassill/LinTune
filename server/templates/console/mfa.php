<div class="row justify-content-center"><div class="col-md-8 col-lg-5">
  <div class="card shadow-sm"><div class="card-body p-4">
    <h1 class="h4 mb-3"><i class="fa-solid fa-shield-halved me-2" aria-hidden="true"></i><?= e($title) ?></h1>
    <?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
    <?php if ($keyOptions !== null): ?>
      <p>Plug in your security key and press the button, then touch the key when it flashes.</p>
      <form method="post" action="/mfa"><input type="hidden" name="_csrf" value="<?= e($csrf) ?>">
        <?= \LinTune\Console\Ui::keyButton('get', $keyOptions, 'Use my security key', 'btn btn-primary w-100') ?>
      </form>
      <p class="small text-body-secondary mt-3 mb-0">Lost your key? Another global administrator can reset your second factor.</p>
    <?php else: ?>
    <?php if ($enrolling): ?>
      <p>Every LinTune administrator signs in with two factors. Scan this code with an authenticator app, then enter the six-digit code it shows.</p>
      <div class="text-center my-3"><canvas class="lt-qr" data-qr="<?= e($uri) ?>" width="232" height="232" role="img" aria-label="QR code for your authenticator"></canvas></div>
      <p class="small">If you cannot scan it, enter this key by hand:</p>
      <p class="font-monospace text-break user-select-all border rounded p-2"><?= e(trim(chunk_split($secret, 4, ' '))) ?></p>
    <?php else: ?>
      <p>Enter the six-digit code from your authenticator.</p>
    <?php endif; ?>
    <form method="post" action="/mfa">
      <input type="hidden" name="_csrf" value="<?= e($csrf) ?>">
      <div class="mb-3"><label class="form-label" for="code">Code</label>
        <input class="form-control form-control-lg font-monospace" id="code" name="code" inputmode="numeric" pattern="[0-9 ]{6,7}" maxlength="7" autocomplete="one-time-code" required autofocus></div>
      <button class="btn btn-primary w-100" type="submit">Verify</button>
    </form>
    <?php endif; ?>
  </div></div>
</div></div>
