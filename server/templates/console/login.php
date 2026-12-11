<div class="row justify-content-center"><div class="col-md-6 col-lg-4">
  <div class="card shadow-sm"><div class="card-body p-4">
    <h1 class="h4 mb-3"><i class="fa-solid fa-lock me-2" aria-hidden="true"></i>Sign in to LinTune</h1>
    <?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
    <form method="post" action="/login" autocomplete="on">
      <input type="hidden" name="_pre" value="<?= e($pre) ?>">
      <div class="mb-3"><label class="form-label" for="tenant">Organisation</label>
        <input class="form-control" id="tenant" name="tenant" value="<?= e($tenant) ?>" required autocomplete="organization" pattern="[a-z0-9][a-z0-9\-]{0,62}"></div>
      <div class="mb-3"><label class="form-label" for="username">Username</label>
        <input class="form-control" id="username" name="username" required autocomplete="username" autofocus></div>
      <div class="mb-3"><label class="form-label" for="password">Password</label>
        <input class="form-control" id="password" name="password" type="password" required autocomplete="current-password"></div>
      <button class="btn btn-primary w-100" type="submit">Continue</button>
    </form>
    <p class="small text-body-secondary mt-3 mb-0">You will be asked for a code from your authenticator next. Ten failed attempts lock the account for fifteen minutes.</p>
  </div></div>
</div></div>
