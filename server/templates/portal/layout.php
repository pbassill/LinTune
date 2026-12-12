<?php
/** @var string $content */
$signedIn = isset($auth) && $auth !== null && $auth->signedIn();
?><!DOCTYPE html>
<html lang="en-GB" data-theme-pref="<?= e($theme) ?>" data-bs-theme="<?= e($theme === 'auto' ? 'light' : $theme) ?>" data-vt100="<?= e($variant) ?>">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title><?= e($title) ?> · LinTune self-service</title>
<link rel="icon" href="/assets/img/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/assets/vendor/bootstrap/css/bootstrap.min.css">
<link rel="stylesheet" href="/assets/vendor/fontawesome/css/all.min.css">
<link rel="stylesheet" href="/assets/css/lintune.css">
<script src="/assets/js/theme.js"></script>
</head>
<body>
<nav class="navbar border-bottom lt-nav">
  <div class="container">
    <a class="navbar-brand fw-semibold" href="/"><i class="fa-brands fa-linux me-2" aria-hidden="true"></i>LinTune <span class="fw-normal text-body-secondary">self-service</span></a>
    <?php if ($signedIn): ?>
    <div class="d-flex align-items-center">
      <span class="navbar-text me-3 small"><i class="fa-solid fa-user me-1" aria-hidden="true"></i><?= e($user['display_name']) ?> (<?= e($user['username']) ?>)</span>
      <form method="post" action="/logout" class="d-inline">
        <input type="hidden" name="_csrf" value="<?= e($csrf) ?>">
        <button class="btn btn-sm btn-outline-secondary" type="submit"><i class="fa-solid fa-right-from-bracket me-1" aria-hidden="true"></i>Sign out</button>
      </form>
    </div>
    <?php endif; ?>
  </div>
</nav>
<main class="container py-4">
<?php if (!empty($flash)): ?>
  <div class="alert alert-success" role="status"><i class="fa-solid fa-circle-check me-2" aria-hidden="true"></i><?= e($flash) ?></div>
<?php endif; ?>
<?= $content ?>
</main>
<footer class="container pb-4 small text-body-secondary d-flex flex-wrap justify-content-between align-items-center gap-2">
  <span>LinTune · all times UTC</span>
  <form method="post" action="/theme" class="d-flex align-items-center gap-2">
    <label class="visually-hidden" for="theme">Display</label>
    <select class="form-select form-select-sm w-auto" id="theme" name="theme">
      <?php foreach (['auto' => 'Follow my device', 'light' => 'Light', 'dark' => 'Dark', 'vt100' => 'Terminal (VT100)'] as $k => $l): ?>
      <option value="<?= e($k) ?>"<?= $theme === $k ? ' selected' : '' ?>><?= e($l) ?></option>
      <?php endforeach; ?>
    </select>
    <label class="visually-hidden" for="vt100_variant">Terminal colour</label>
    <select class="form-select form-select-sm w-auto" id="vt100_variant" name="vt100_variant">
      <?php foreach (['green' => 'Green phosphor', 'amber' => 'Amber phosphor', 'white' => 'White phosphor'] as $k => $l): ?>
      <option value="<?= e($k) ?>"<?= $variant === $k ? ' selected' : '' ?>><?= e($l) ?></option>
      <?php endforeach; ?>
    </select>
    <button class="btn btn-sm btn-outline-secondary" type="submit">Apply</button>
  </form>
</footer>
<script src="/assets/vendor/bootstrap/js/bootstrap.bundle.min.js"></script>
<script src="/assets/vendor/qrcode/qrcode.js"></script>
<script src="/assets/js/lintune.js"></script>
</body>
</html>
