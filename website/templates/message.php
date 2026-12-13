<?php use LinTuneSite\Site; ?>
<section class="lt-section lt-message">
  <div class="lt-wrap lt-narrow">
    <h1><?= Site::e($heading) ?></h1>
    <p class="lt-lede"><?= Site::e($text) ?></p>
    <?php if (isset($action)): ?>
    <form method="post" action="<?= Site::e($action) ?>">
      <?php foreach ($hidden ?? [] as $k => $v): ?><input type="hidden" name="<?= Site::e($k) ?>" value="<?= Site::e($v) ?>"><?php endforeach; ?>
      <button class="lt-btn" type="submit"><?= Site::e($button) ?></button>
    </form>
    <?php else: ?>
    <p><a href="/">Back to the home page</a></p>
    <?php endif; ?>
  </div>
</section>
