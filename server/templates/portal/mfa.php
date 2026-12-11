<div class="row justify-content-center"><div class="col-md-8 col-lg-5">
  <div class="card shadow-sm"><div class="card-body p-4">
    <h1 class="h4 mb-3"><i class="fa-solid fa-shield-halved me-2" aria-hidden="true"></i><?= e($title) ?></h1>
    <?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
    <p>Enter the six-digit code from your authenticator. If you do not have it with you, enter one of your recovery codes; each works once.</p>
    <form method="post" action="/mfa">
      <input type="hidden" name="_csrf" value="<?= e($csrf) ?>">
      <div class="mb-3"><label class="form-label" for="code">Code</label>
        <input class="form-control form-control-lg font-monospace" id="code" name="code" maxlength="24" autocomplete="one-time-code" required autofocus></div>
      <button class="btn btn-primary w-100" type="submit">Verify</button>
    </form>
  </div></div>
</div></div>
