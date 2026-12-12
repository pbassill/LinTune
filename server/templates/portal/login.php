<div class="row justify-content-center"><div class="col-md-8 col-lg-5">
  <div class="card shadow-sm"><div class="card-body p-4">
    <h1 class="h4 mb-3"><i class="fa-solid fa-right-to-bracket me-2" aria-hidden="true"></i>Sign in</h1>
    <p class="text-body-secondary">Sign in to change your password, renew your recovery codes or, if you administer systems, collect your SSH certificate.</p>
    <?php if ($error): ?><div class="alert alert-danger" role="alert"><?= e($error) ?></div><?php endif; ?>
    <form method="post" action="/login">
      <input type="hidden" name="_pre" value="<?= e($pre) ?>">
      <div class="mb-3"><label class="form-label" for="tenant">Organisation</label><input class="form-control" id="tenant" name="tenant" value="<?= e($tenant) ?>" required autocomplete="organization"></div>
      <div class="mb-3"><label class="form-label" for="username">Username</label><input class="form-control" id="username" name="username" required autocomplete="username" autofocus></div>
      <div class="mb-3"><label class="form-label" for="password">Password</label><input class="form-control" id="password" name="password" type="password" required autocomplete="current-password"></div>
      <button class="btn btn-primary w-100" type="submit">Continue</button>
    </form>
    <hr>
    <p class="small mb-1"><a href="/reset"><i class="fa-solid fa-key me-1" aria-hidden="true"></i>Forgotten your password?</a> You need your authenticator or a recovery code.</p>
    <p class="small mb-0"><a href="/enrol"><i class="fa-solid fa-user-plus me-1" aria-hidden="true"></i>New here, or given an enrolment code?</a></p>
  </div></div>
</div></div>
