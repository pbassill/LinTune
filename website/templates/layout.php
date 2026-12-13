<?php use LinTuneSite\Site; /** @var string $content */ ?><!DOCTYPE html>
<html lang="en-GB" data-theme="light" data-bs-theme="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><?= Site::e($title) ?></title>
<meta name="description" content="<?= Site::e($description) ?>">
<meta name="color-scheme" content="light dark">
<link rel="canonical" href="<?= Site::e($config['base_url'] . (parse_url((string) ($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH) ?: '/')) ?>">
<meta property="og:title" content="<?= Site::e($title) ?>">
<meta property="og:description" content="<?= Site::e($description) ?>">
<meta property="og:type" content="website">
<meta property="og:image" content="<?= Site::e($config['base_url']) ?>/assets/img/readiness.webp">
<link rel="icon" href="/assets/img/seal.svg" type="image/svg+xml">
<script src="/assets/js/theme.js"></script>
<link rel="stylesheet" href="/assets/vendor/bootstrap/css/bootstrap.min.css">
<link rel="stylesheet" href="/assets/vendor/fontawesome/css/all.min.css">
<link rel="stylesheet" href="/assets/css/site.css">
<script src="/assets/js/site.js" defer></script>
</head>
<body>
<a class="lt-skip" href="#main">Skip to the content</a>
<header class="lt-header">
  <div class="lt-wrap lt-header-inner">
    <a class="lt-brand" href="/" aria-label="LinTune home"><img src="/assets/img/seal.svg" alt="" width="28" height="28"><span>LinTune</span></a>
    <nav class="lt-nav" aria-label="Sections">
      <a href="/#manages">What it manages</a>
      <a href="/#how">How it works</a>
      <a href="/#run">Ways to run it</a>
      <a href="/#status">Progress</a>
    </nav>
    <div class="lt-theme" role="group" aria-label="Colour theme">
      <button type="button" data-theme-set="light" aria-pressed="true" title="Light"><i class="fa-solid fa-sun" aria-hidden="true"></i><span class="visually-hidden">Light</span></button>
      <button type="button" data-theme-set="dark" aria-pressed="false" title="Dark"><i class="fa-solid fa-moon" aria-hidden="true"></i><span class="visually-hidden">Dark</span></button>
      <button type="button" data-theme-set="vt100" aria-pressed="false" title="VT100 terminal"><i class="fa-solid fa-terminal" aria-hidden="true"></i><span class="visually-hidden">VT100 terminal</span></button>
    </div>
    <a class="lt-btn lt-btn-small" href="/#join">Join the list</a>
  </div>
</header>
<main id="main">
<?= $content ?>
</main>
<footer class="lt-footer">
  <div class="lt-wrap lt-footer-inner">
    <p class="mb-2">LinTune is developed by <?= Site::e($config['operator']['name']) ?>. The agent and protocol are published under the Apache Licence 2.0 and the server under the GNU Affero General Public Licence 3.0.</p>
    <p class="mb-2"><a href="<?= Site::e($config['github']) ?>"><i class="fa-brands fa-github me-1" aria-hidden="true"></i>Source code</a> <a href="/privacy">Privacy</a></p>
    <p class="lt-small mb-0">Ubuntu is a registered trademark of Canonical Ltd. Microsoft and Intune are trademarks of the Microsoft group of companies. LinTune is an independent project and is not affiliated with or endorsed by either.</p>
  </div>
</footer>
</body>
</html>
