<div class="row justify-content-center"><div class="col-md-8 col-lg-5">
  <div class="card shadow-sm"><div class="card-body p-4">
    <h1 class="h4 mb-3"><i class="fa-solid fa-key me-2" aria-hidden="true"></i>Reset your password</h1>
    <p class="text-body-secondary">You need the code from your authenticator, or one of your recovery codes. If you have neither, ask your IT team for a new enrolment code.</p>
    <?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
    <form method="post" action="/reset">
      <input type="hidden" name="_pre" value="<?= e($pre) ?>">
      <div class="mb-3"><label class="form-label" for="tenant">Organisation</label><input class="form-control" id="tenant" name="tenant" value="<?= e($tenant) ?>" required></div>
      <div class="mb-3"><label class="form-label" for="username">Username</label><input class="form-control" id="username" name="username" required autocomplete="username" autofocus></div>
      <div class="mb-3"><label class="form-label" for="code">Authenticator or recovery code</label><input class="form-control font-monospace" id="code" name="code" required maxlength="48" autocomplete="one-time-code"></div>
      <div class="mb-3"><label class="form-label" for="new">New password</label><input class="form-control" id="new" name="new" type="password" required minlength="12" autocomplete="new-password"></div>
      <div class="mb-3"><label class="form-label" for="again">The same again</label><input class="form-control" id="again" name="again" type="password" required minlength="12" autocomplete="new-password"></div>
      <button class="btn btn-primary w-100" type="submit">Reset password</button>
    </form>
    <p class="small mt-3 mb-0"><a href="/login">Back to sign in</a></p>
  </div></div>
</div></div>
