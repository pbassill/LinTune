<?php
/** @var string $content */
$theme = $admin['theme'] ?? 'auto';
$variant = $admin['vt100_variant'] ?? 'green';
// The navigation, grouped so that it fits: each entry is a page, or a menu of pages.
$items = [
    'dashboard' => ['/', 'fa-gauge', 'Overview', 'view'],
    'estate' => [null, 'fa-server', 'Systems', 'view', [
        'systems' => ['/systems', 'fa-server', 'Systems', 'view'],
        'groups' => ['/groups', 'fa-layer-group', 'System groups', 'view'],
        'roles' => ['/roles', 'fa-id-card', 'Roles and standard tooling', 'view'],
        'printers' => ['/printers', 'fa-print', 'Printers', 'view'],
        'sessions' => ['/session-profiles', 'fa-user-gear', 'Sign-in, mail and shares', 'view'],
        'assets' => ['/asset-register', 'fa-barcode', 'Asset register', 'view'],
        'builds' => ['/builds', 'fa-compact-disc', 'Builds', 'tokens.manage'],
        'tokens' => ['/tokens', 'fa-key', 'Enrolment tokens', 'view'],
        'configuration' => ['/configuration', 'fa-sliders', 'Configuration profiles', 'view'],
        'catalogue' => ['/configuration/catalogue', 'fa-book', 'Settings catalogue', 'view'],
        'standards' => ['/configuration/standards', 'fa-clipboard-check', 'Standard configurations', 'view'],
        'exceptions' => ['/configuration/exceptions', 'fa-scale-balanced', 'Exceptions', 'view'],
        'disks' => ['/disk-encryption', 'fa-hard-drive', 'Disk encryption', 'view'],
        'support' => ['/support', 'fa-headset', 'Remote support', 'view'],
        'recordings' => ['/recordings', 'fa-video', 'Session recording', 'view'],
        'help' => ['/help-requests', 'fa-life-ring', 'Help requests', 'view'],
    ]],
    'software' => [null, 'fa-cubes', 'Applications', 'view', [
        'applications' => ['/applications', 'fa-cubes', 'Catalogue and assignments', 'view'],
        'app_config' => ['/app-config', 'fa-gears', 'Application configuration', 'view'],
        'variables' => ['/variables', 'fa-code', 'Variables and secrets', 'view'],
        'repositories' => ['/repositories', 'fa-box-archive', 'Repositories', 'view'],
        'patching' => ['/patching', 'fa-bandage', 'Patching', 'view'],
        'vulnerabilities' => ['/vulnerabilities', 'fa-shield-virus', 'Vulnerabilities', 'view'],
    ]],
    'people' => [null, 'fa-users', 'People', 'view', [
        'users' => ['/users', 'fa-users', 'People', 'view'],
        'user_groups' => ['/user-groups', 'fa-people-group', 'User groups and grants', 'view'],
        'sudo_roles' => ['/sudo-roles', 'fa-terminal', 'Sudo roles', 'view'],
        'security_keys' => ['/security-keys', 'fa-key', 'Security keys', 'view'],
        'approvals' => ['/approvals', 'fa-user-check', 'Approvals', 'view'],
    ]],
    'alerts' => ['/alerts', 'fa-bell', 'Alerts', 'view'],
    'health' => ['/health', 'fa-heart-pulse', 'Health', 'view'],
    'audit' => ['/audit', 'fa-scroll', 'Audit', 'audit.view'],
    'admins' => ['/admins', 'fa-user-shield', 'Administrators', 'admins.manage'],
];
$signedIn = $admin !== null && isset($auth) && $auth->fullyAuthenticated();
?><!DOCTYPE html>
<html lang="en-GB" data-theme-pref="<?= e($theme) ?>" data-bs-theme="<?= e($theme === 'auto' ? 'light' : $theme) ?>" data-vt100="<?= e($variant) ?>">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title><?= e($title) ?> · LinTune</title>
<link rel="icon" href="/assets/img/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/assets/vendor/bootstrap/css/bootstrap.min.css">
<link rel="stylesheet" href="/assets/vendor/fontawesome/css/all.min.css">
<link rel="stylesheet" href="/assets/css/lintune.css">
<script src="/assets/js/theme.js"></script>
</head>
<body>
<nav class="navbar navbar-expand-lg border-bottom lt-nav">
  <div class="container-fluid">
    <a class="navbar-brand fw-semibold" href="/"><i class="fa-brands fa-linux me-2" aria-hidden="true"></i>LinTune</a>
    <?php if ($signedIn): ?>
    <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#ltnav" aria-controls="ltnav" aria-expanded="false" aria-label="Show navigation">
      <span class="navbar-toggler-icon"></span>
    </button>
    <div class="collapse navbar-collapse" id="ltnav">
      <ul class="navbar-nav me-auto">
        <?php foreach ($items as $key => $item): [$href, $icon, $label, $perm] = $item; if (!$auth->can($perm)) { continue; } ?>
        <?php if ($href === null): $children = array_filter($item[4], fn($c) => $auth->can($c[3])); $here = isset($children[$nav]); ?>
        <li class="nav-item dropdown">
          <a class="nav-link dropdown-toggle<?= $here ? ' active' : '' ?>" href="#" role="button" data-bs-toggle="dropdown" aria-expanded="false"><i class="fa-solid <?= e($icon) ?> me-1" aria-hidden="true"></i><?= e($label) ?><?php if ($key === 'people' && !empty($pendingApprovals)): ?> <span class="badge rounded-pill text-bg-info"><?= e($pendingApprovals) ?><span class="visually-hidden"> waiting for approval</span></span><?php endif; ?><?php if ($key === 'estate' && !empty($openHelp)): ?> <span class="badge rounded-pill text-bg-info"><?= e($openHelp) ?><span class="visually-hidden"> requests for help waiting</span></span><?php endif; ?></a>
          <ul class="dropdown-menu">
            <?php foreach ($children as $ck => [$chref, $cicon, $clabel]): ?>
            <li><a class="dropdown-item<?= $nav === $ck ? ' active' : '' ?>"<?= $nav === $ck ? ' aria-current="page"' : '' ?> href="<?= e($chref) ?>"><i class="fa-solid <?= e($cicon) ?> fa-fw me-2" aria-hidden="true"></i><?= e($clabel) ?><?php if ($ck === 'approvals' && !empty($pendingApprovals)): ?> <span class="badge rounded-pill text-bg-info"><?= e($pendingApprovals) ?></span><?php endif; ?><?php if ($ck === 'help' && !empty($openHelp)): ?> <span class="badge rounded-pill text-bg-info"><?= e($openHelp) ?></span><?php endif; ?></a></li>
            <?php endforeach; ?>
          </ul>
        </li>
        <?php else: ?>
        <li class="nav-item"><a class="nav-link<?= $nav === $key ? ' active' : '' ?>"<?= $nav === $key ? ' aria-current="page"' : '' ?> href="<?= e($href) ?>"><i class="fa-solid <?= e($icon) ?> me-1" aria-hidden="true"></i><?= e($label) ?><?php if ($key === 'alerts' && !empty($alertCounts) && ($alertCounts['critical'] + $alertCounts['warning']) > 0): ?> <span class="badge rounded-pill <?= $alertCounts['critical'] > 0 ? 'text-bg-danger' : 'text-bg-warning' ?>"><?= e($alertCounts['critical'] + $alertCounts['warning']) ?><span class="visually-hidden"> unacknowledged alerts</span></span><?php endif; ?></a></li>
        <?php endif; ?>
        <?php endforeach; ?>
      </ul>
      <span class="navbar-text me-3 small text-nowrap"><i class="fa-solid fa-building me-1" aria-hidden="true"></i><?= e($admin['tenant_name']) ?></span>
      <a class="btn btn-sm btn-outline-secondary me-2" href="/profile"><i class="fa-solid fa-user me-1" aria-hidden="true"></i><?= e($admin['username']) ?></a>
      <form method="post" action="/logout" class="d-inline">
        <input type="hidden" name="_csrf" value="<?= e($csrf) ?>">
        <button class="btn btn-sm btn-outline-secondary" type="submit"><i class="fa-solid fa-right-from-bracket me-1" aria-hidden="true"></i>Sign out</button>
      </form>
    </div>
    <?php endif; ?>
  </div>
</nav>
<main class="container-fluid py-4 px-lg-5">
<?php if (!empty($flash)): ?>
  <div class="alert alert-success" role="status"><i class="fa-solid fa-circle-check me-2" aria-hidden="true"></i><?= e($flash) ?></div>
<?php endif; ?>
<?= $content ?>
</main>
<footer class="container-fluid px-lg-5 pb-4 small text-body-secondary">LinTune · all times UTC</footer>
<script src="/assets/vendor/bootstrap/js/bootstrap.bundle.min.js"></script>
<script src="/assets/vendor/qrcode/qrcode.js"></script>
<script src="/assets/js/lintune.js"></script>
</body>
</html>
