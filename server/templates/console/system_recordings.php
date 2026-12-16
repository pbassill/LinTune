<?php $host = $s['hostname'] ?: $s['id']; ?>
<nav aria-label="breadcrumb"><ol class="breadcrumb"><li class="breadcrumb-item"><a href="/systems">Systems</a></li><li class="breadcrumb-item"><a href="/systems/<?= e($s['id']) ?>"><?= e($host) ?></a></li><li class="breadcrumb-item active" aria-current="page">Recordings</li></ol></nav>
<h1 class="h3 mb-1"><i class="fa-solid fa-video me-2" aria-hidden="true"></i>Recordings on <?= e($host) ?></h1>
<p class="lt-lede">What was done through sudo on this system while its group was recorded. Which groups are recorded is set on the <a href="/recordings">session recording</a> page.</p>
<?php $showSystem = false; require __DIR__ . '/_recording_rows.php'; ?>
