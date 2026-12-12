<div class="row justify-content-center"><div class="col-md-9 col-lg-6">
  <div class="card shadow-sm"><div class="card-body p-4">
    <h1 class="h4 mb-3"><i class="fa-solid fa-life-ring me-2" aria-hidden="true"></i><?= e($title) ?></h1>
    <?php if ($first): ?><div class="alert alert-success" role="status">Your account is set up. Your computer accepts your new password at its next check-in, usually within a few minutes.</div><?php endif; ?>
    <p>If you lose your phone, each of these codes signs you in once in place of your authenticator. Keep them somewhere safe and apart from your phone: printed and filed, or in your password manager. They are shown only now<?= $first ? '' : ', and your old codes no longer work' ?>.</p>
    <ol class="font-monospace row row-cols-2 g-2 ps-4" id="recovery-codes">
      <?php foreach ($codes as $c): ?><li class="col user-select-all"><?= e($c) ?></li><?php endforeach; ?>
    </ol>
    <button class="btn btn-outline-secondary btn-sm" type="button" data-copy="<?= e(implode("\n", $codes)) ?>"><i class="fa-solid fa-copy me-1" aria-hidden="true"></i>Copy</button>
    <a class="btn btn-primary btn-sm ms-2" href="/">I have kept them; continue</a>
  </div></div>
</div></div>
