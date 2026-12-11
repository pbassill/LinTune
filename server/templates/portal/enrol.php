<div class="row justify-content-center"><div class="col-md-8 col-lg-5">
  <div class="card shadow-sm"><div class="card-body p-4">
    <h1 class="h4 mb-3"><i class="fa-solid fa-user-plus me-2" aria-hidden="true"></i>Set up your account</h1>
    <p class="text-body-secondary">Your IT team gave you an enrolment code. With it you choose your password and set up an authenticator app on your phone. The code works once and expires after three days.</p>
    <?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
    <form method="post" action="/enrol">
      <input type="hidden" name="_pre" value="<?= e($pre) ?>">
      <div class="mb-3"><label class="form-label" for="tenant">Organisation</label><input class="form-control" id="tenant" name="tenant" value="<?= e($tenant) ?>" required></div>
      <div class="mb-3"><label class="form-label" for="username">Username</label><input class="form-control" id="username" name="username" required autocomplete="username" autofocus></div>
      <div class="mb-3"><label class="form-label" for="code">Enrolment code</label><input class="form-control font-monospace" id="code" name="code" required maxlength="40" autocomplete="off" placeholder="XXXX-XXXX-XXXX-XXXX-XXXX"></div>
      <button class="btn btn-primary w-100" type="submit">Continue</button>
    </form>
    <p class="small mt-3 mb-0"><a href="/login">Back to sign in</a></p>
  </div></div>
</div></div>
