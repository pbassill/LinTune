<?php $host = $s['hostname'] ?: $s['id']; ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/systems">Systems</a></li><li class="breadcrumb-item"><a href="/systems/<?= e($s['id']) ?>"><?= e($host) ?></a></li><li class="breadcrumb-item active" aria-current="page">Sign-ins</li></ol></nav>
<h1 class="h3 mb-1"><i class="fa-solid fa-user-gear me-2" aria-hidden="true"></i>Sign-ins on <?= e($host) ?></h1>
<p class="lt-lede">What each person's session helper did here at login and logout: the mail account it set up, the shares it offered and the scripts it ran. What applies is set on the <a href="/session-profiles">sign-in, mail and shares</a> page.</p>
<?php $showSystem = false; require __DIR__ . '/_session_runs.php'; ?>
